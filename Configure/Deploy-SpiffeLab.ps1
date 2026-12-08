#Requires -Version 7.0
<#
.SYNOPSIS
    Deploys the SPIFFE/SPIRE + TPM DevID "on-prem" lab (docs/spiffe-onprem.md): a SPIRE server, an
    internal DevID CA, on-prem hosts with a vTPM, and a storage static website that Microsoft Entra
    reads the SPIRE signing keys from.

.DESCRIPTION
    The lab is workload-centric: hosts are trusted because the CA issued them a TPM-bound DevID
    certificate carrying a role, and one registration entry (spiffe/registry/entries.json) gives
    every host of that role the same workload identity. Adding a host changes nothing in SPIRE or Entra.

    Order:
      1. .\Configure\Deploy-SpiffeLab.ps1 -NamePrefix <prefix> -AllowSshFrom <your-ip>/32
            Bicep (Configure/Bicep/spiffe-lab.bicep), the issuer's discovery document, the CA, SPIRE,
            the registry, and DevID provisioning of every on-prem host. Writes Configure/spiffe-lab.local.json.
      2. .\Configure\Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp
            The dedicated blueprint, its federated credential, the agent identity, and its PDP
            registration for the hosted Claims API. Writes claims-agent-spiffe/config.json (ids only).
      3. .\Configure\Deploy-SpiffeLab.ps1 -Run
            Pushes that config to every on-prem host and runs the workload once on each.

    The source of record (which hosts are ours, with which role) is NOT this script. The CA looks
    each host up itself, with its own managed identity (read-only):
      - Azure hosts: the VM's "spiffeRole" tag in ARM (set by Bicep from -Role; change it with
        az vm update --set tags.spiffeRole=<role>, then -ProvisionHost).
      - Hosts outside Azure (a Hyper-V VM): a row in the "hostregistry" table, keyed on the host's
        TPM endorsement key (EK), written by -RegisterHost as you (Entra RBAC: Table Data Contributor).

    Host lifecycle (a host is a number, as listed, or a name):
      -RegisterHost hyperv1 -Address <ip> -SshUser <user> [-Role <role>]
                                        read the host's EK over SSH, record it in the registry with
                                        the role, then install and provision it (re-run: new role)
      -UnregisterHost hyperv1           mark it revoked in the registry, ban its agent, delete its DevID
      -ProvisionHost 2                  (re)issue host 2's DevID with the role its record gives
      -RevokeHost 2                     ban host 2's agent and delete its DevID: it can no longer attest
      -ApplyRegistry                    make SPIRE's registry match spiffe/registry/entries.json

    Provisioning is relayed by this script: the host builds a request from its TPM, the CA checks the
    host's record and challenges it, the host answers with its TPM, the CA issues. Each step is one SSH
    session; the host and the CA never talk to each other, and the relay carries no ownership claim.

    VM1 (SPIRE server) is reachable by SSH from -AllowSshFrom only; the CA and the on-prem hosts have
    no public IP and are reached through VM1. Hosts outside Azure are reached directly, and reach the
    SPIRE server on its public IP (port 8081, from -AllowAgentFrom only). Nothing here is a secret except the SSH private key, which
    stays in your ~/.ssh folder. No tenant or object id is hard-coded.

    Needs the Azure CLI (az login, az bicep install), the OpenSSH client and tar (both ship with Windows).
    Cost while deployed: 2 + OnPremCount B2s VMs, a NAT gateway, two public IPs and two storage accounts.
    -Remove deletes the resource group.

.EXAMPLE
    .\Configure\Deploy-SpiffeLab.ps1 -NamePrefix contosolab1 -AllowSshFrom 203.0.113.7/32
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = "High")]
param(
    [string] $ResourceGroup = "rg-poc-agent-spiffe",
    [string] $Location      = "eastus2",
    # Lowercase letters and digits, 3-11 chars. Required on the first run; later it is read from the lab file.
    [string] $NamePrefix,
    # SPIFFE trust domain. A name, not a DNS record: nothing resolves it.
    [string] $TrustDomain   = "onprem.poc.example",
    # The one address allowed to SSH to VM1, as CIDR (for example 203.0.113.7/32). Required with infra.
    [string] $AllowSshFrom,
    [ValidateRange(1, 8)]
    [int]    $OnPremCount   = 2,
    # A role (the DevID certificate's OU; spiffe/registry/entries.json maps it to workloads): the
    # Azure hosts' spiffeRole tag at deploy, or the registry row's role with -RegisterHost.
    [ValidatePattern('^[a-z0-9-]+$')]
    [string] $Role          = "claims-agent-hosts",
    # The address (CIDR) hosts outside Azure reach the SPIRE server from. Defaults to -AllowSshFrom.
    [string] $AllowAgentFrom,
    # The hosted Claims API (claims-api-azure). Defaults to GatewayMcp:ClaimsApiUrl in appsettings.json.
    [string] $ClaimsApiUrl,
    [string] $SshKeyPath    = (Join-Path $HOME ".ssh/poc-spiffe-lab_ed25519"),
    [string] $SubscriptionId = "",
    [switch] $SkipInfra,
    [switch] $SkipSetup,
    # Lifecycle (each implies -SkipInfra -SkipSetup). Hosts by number or name.
    [string[]] $ProvisionHost,
    [string] $RevokeHost,
    [switch] $ApplyRegistry,
    # Record a host outside Azure in the source of record, then install and provision it.
    [ValidatePattern('(?-i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', ErrorMessage = 'A lowercase host name: letters, digits and hyphens, not starting or ending with a hyphen, at most 63 characters.')]
    [string] $RegisterHost,
    [string] $Address,
    [string] $SshUser,
    [ValidatePattern('(?-i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', ErrorMessage = 'A lowercase host name: letters, digits and hyphens, not starting or ending with a hyphen, at most 63 characters.')]
    [string] $UnregisterHost,
    # Run the workload once on every on-prem host and print its trace.
    [switch] $Run,
    # Delete the resource group and the local lab files.
    [switch] $Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true

$root       = Split-Path -Parent $PSScriptRoot
$bicepDir   = Join-Path $PSScriptRoot "Bicep"
$appsPath   = Join-Path $root "appsettings.json"
$labPath    = Join-Path $PSScriptRoot "spiffe-lab.local.json"
$sshConfig  = Join-Path $HOME ".ssh/poc-spiffe-lab.config"
$knownHosts = Join-Path $HOME ".ssh/poc-spiffe-lab.known_hosts"
$workloadConfig = Join-Path $root "claims-agent-spiffe/config.json"
$setup      = "/opt/lab/spiffe/setup"

# Read-JsonWithComments, Resolve-Setting, Set-JsonConfig
. (Join-Path $PSScriptRoot "GatewayConfigFiles.ps1")

$lab = if (Test-Path $labPath) { Get-Content $labPath -Raw | ConvertFrom-Json -AsHashtable } else { @{} }
if (-not $NamePrefix -and $lab.ContainsKey("namePrefix")) { $NamePrefix = $lab.namePrefix }
if (-not $PSBoundParameters.ContainsKey("ResourceGroup") -and $lab.ContainsKey("resourceGroup")) { $ResourceGroup = $lab.resourceGroup }
if (-not $PSBoundParameters.ContainsKey("TrustDomain") -and $lab.ContainsKey("trustDomain")) { $TrustDomain = $lab.trustDomain }
$lifecycle = $ProvisionHost -or $RevokeHost -or $ApplyRegistry -or $RegisterHost -or $UnregisterHost
if ($lifecycle -or $Run) { $SkipInfra = $true; $SkipSetup = $true }

if ($SubscriptionId) { az account set --subscription $SubscriptionId | Out-Null }
$account = az account show --query "{name:name, id:id, user:user.name}" -o json | ConvertFrom-Json
Write-Host "Subscription: $($account.name) ($($account.id)) as $($account.user)" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# -Remove
# ---------------------------------------------------------------------------
if ($Remove) {
    if ($PSCmdlet.ShouldProcess($ResourceGroup, "Delete the resource group and everything in it")) {
        az group delete --name $ResourceGroup --yes --no-wait
        Remove-Item $labPath, $sshConfig, $knownHosts -ErrorAction SilentlyContinue
        Write-Host "Deleting $ResourceGroup. The Entra objects and PDP rows stay: see docs/spiffe-onprem.md (clean up)." -ForegroundColor Yellow
    }
    return
}

if (-not $NamePrefix) { throw "Pass -NamePrefix (lowercase letters and digits, 3-11 chars) on the first run." }
$spiffeId = "spiffe://$TrustDomain/agents/claims-onprem"

# ssh against the lab-only config. Remote commands are one string, run by the remote shell.
# ssh exits 255 when it could not connect (the remote command did not run): a VM that is still
# booting, or a network that briefly drops SSH after several connections in a row. Retry those;
# any other exit code is the remote command's own failure. Every step below is ONE session per
# host (files travel as base64 on stdin/stdout) because bursts of connections trip that drop.
function Invoke-WithSshRetry([scriptblock] $Call, [string] $What) {
    $PSNativeCommandUseErrorActionPreference = $false
    for ($i = 0; ; $i++) {
        & $Call
        if ($LASTEXITCODE -eq 0) { return }
        if ($LASTEXITCODE -ne 255) { throw "$What failed (exit code $LASTEXITCODE)." }
        if ($i -ge 20) { throw "Cannot reach the lab over SSH ($What). Is -AllowSshFrom your current public address?" }
        Start-Sleep -Seconds 30
    }
}
function Invoke-Lab([string] $Target, [string] $Command, [string] $InputText) {
    if ($PSBoundParameters.ContainsKey("InputText")) {
        Invoke-WithSshRetry { $InputText | ssh -F $sshConfig -o ConnectTimeout=20 $Target $Command } "ssh $Target"
    }
    else { Invoke-WithSshRetry { ssh -F $sshConfig -o ConnectTimeout=20 $Target $Command } "ssh $Target" }
}
function Copy-ToLab([string] $LocalPath, [string] $Target, [string] $RemotePath) {
    Invoke-WithSshRetry { scp -F $sshConfig -o ConnectTimeout=20 -q $LocalPath "${Target}:$RemotePath" } "scp to $Target"
}
# Text piped from PowerShell arrives with CRLF line ends: strip them on the far side.
function Send-Text([string] $Text, [string] $Target, [string] $RemotePath, [string] $Mode = "0644") {
    Invoke-Lab $Target "tr -d '\r' | sudo tee $RemotePath >/dev/null && sudo chmod $Mode $RemotePath" $Text | Out-Null
}
function Join-Output($Lines) { (@($Lines) -join "`n").Trim() }

# ---------------------------------------------------------------------------
# 1. Infrastructure
# ---------------------------------------------------------------------------
$deploymentName = "poc-spiffe-lab"
if (-not $SkipInfra) {
    if (-not $AllowSshFrom) { throw "Pass -AllowSshFrom <your public IP>/32: the only address allowed to SSH to VM1." }
    if (-not (Test-Path $SshKeyPath)) {
        Write-Host "Creating SSH key $SshKeyPath"
        # Through cmd so the empty passphrase arrives as an empty argument on every PowerShell 7 version.
        cmd /c "ssh-keygen -t ed25519 -N `"`" -C poc-spiffe-lab -f `"$SshKeyPath`" -q"
    }
    Write-Host "`n[1] Resource group $ResourceGroup ($Location) and spiffe-lab.bicep" -ForegroundColor Cyan
    az group create --name $ResourceGroup --location $Location --tags purpose=poc-agent-identity-spiffe -o none

    # You approve hosts outside Azure: Table Data Contributor on the registry, by your Entra identity.
    $writer = ""
    try { $writer = az ad signed-in-user show --query id -o tsv 2>$null } catch { }
    if (-not $writer) { Write-Host "    not signed in as a user: nobody gets write access to the host registry" -ForegroundColor Yellow }
    $params = @{
        namePrefix                = @{ value = $NamePrefix }
        adminSshPublicKey         = @{ value = (Get-Content "$SshKeyPath.pub" -Raw).Trim() }
        allowSshFrom              = @{ value = $AllowSshFrom }
        allowAgentFrom            = @{ value = $(if ($AllowAgentFrom) { $AllowAgentFrom } else { $AllowSshFrom }) }
        onpremCount               = @{ value = $OnPremCount }
        onpremRole                = @{ value = $Role }
        registryWriterPrincipalId = @{ value = "$writer" }
    }
    $paramFile = New-TemporaryFile
    @{ '$schema' = "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"; contentVersion = "1.0.0.0"; parameters = $params } |
        ConvertTo-Json -Depth 5 | Set-Content $paramFile
    try {
        Write-Host "    deploying ($($OnPremCount + 2) VMs and a NAT gateway take a few minutes)..."
        az deployment group create --resource-group $ResourceGroup --name $deploymentName `
            --template-file (Join-Path $bicepDir "spiffe-lab.bicep") --parameters "@$paramFile" -o none
    }
    finally { Remove-Item $paramFile -ErrorAction SilentlyContinue }
    Remove-Item $knownHosts -ErrorAction SilentlyContinue   # new VMs, new host keys
}

$outputs = az deployment group show --resource-group $ResourceGroup --name $deploymentName --query properties.outputs -o json | ConvertFrom-Json
$out = @{}
$outputs.PSObject.Properties | ForEach-Object { $out[$_.Name] = $_.Value.value }
$issuer = $out.issuerUrl
Write-Host ("    issuer (storage static website): {0}" -f $issuer) -ForegroundColor Green

# Lab-only ssh config: only VM1 has a public IP; the CA and the on-prem hosts are reached through it.
$key = $SshKeyPath -replace '\\', '/'
$cfg = $sshConfig -replace '\\', '/'
$common = "  User $($out.adminUsername)`n  IdentityFile `"$key`"`n  IdentitiesOnly yes`n  BatchMode yes`n  StrictHostKeyChecking accept-new`n  UserKnownHostsFile `"$($knownHosts -replace '\\', '/')`"`n  LogLevel ERROR`n"
$jump = "  ProxyCommand ssh -F `"$cfg`" -W %h:%p poc-spire`n"
$sshText = "Host poc-spire`n  HostName $($out.spirePublicIp)`n$common" +
           "Host poc-ca`n  HostName $($out.caPrivateIp)`n$jump$common"
# The registry (the source of record for hosts outside Azure), read and written as you.
$registryAccount = if ($out.ContainsKey("registryAccountName")) { $out.registryAccountName } else { "" }
$registryTable   = if ($out.ContainsKey("registryTableName")) { $out.registryTableName } else { "hostregistry" }
function Get-RegisteredHosts {
    if (-not $registryAccount) { return @() }
    $PSNativeCommandUseErrorActionPreference = $false
    $json = az storage entity query --account-name $registryAccount --table-name $registryTable --auth-mode login `
        --filter "PartitionKey eq 'registered'" -o json 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "    cannot read the host registry as you (Table Data Contributor can take a few minutes to apply)" -ForegroundColor Yellow
        return @()
    }
    @(($json | ConvertFrom-Json).items | Sort-Object RowKey)
}

# Hosts: poc-onprem1..N (computer names onprem1..N, in the order of the Bicep outputs), then the
# registered hosts outside Azure as poc-<name>, reached directly with their own SSH user.
function Update-LabHosts {
    $text = $script:sshText
    $list = [System.Collections.Generic.List[object]]::new()
    $ips = @($out.onpremPrivateIps)
    for ($i = 0; $i -lt $ips.Count; $i++) {
        $list.Add([ordered] @{ target = "poc-onprem$($i + 1)"; name = "onprem$($i + 1)"; ip = $ips[$i]; external = $false; status = "active" })
    }
    foreach ($r in Get-RegisteredHosts) {
        $list.Add([ordered] @{ target = "poc-$($r.RowKey)"; name = $r.RowKey; ip = $r.address; external = $true; status = $r.status; sshUser = $r.sshUser })
    }
    $direct = "  IdentityFile `"$key`"`n  IdentitiesOnly yes`n  BatchMode yes`n  StrictHostKeyChecking accept-new`n  UserKnownHostsFile `"$($knownHosts -replace '\\', '/')`"`n  LogLevel ERROR`n"
    foreach ($h in $list) {
        if ($h.external) { $text += "Host $($h.target)`n  HostName $($h.ip)`n  User $($h.sshUser)`n$direct" }
        else { $text += "Host $($h.target)`n  HostName $($h.ip)`n$jump$common" }
    }
    [IO.File]::WriteAllText($sshConfig, $text)
    $script:hosts = @($list)
}
Update-LabHosts

# A host by number (as listed) or by name.
function Get-LabHost([string] $Ref) {
    $n = 0
    $h = if ([int]::TryParse($Ref, [ref] $n)) { if ($n -ge 1 -and $n -le $hosts.Count) { $hosts[$n - 1] } }
         else { $hosts | Where-Object name -eq $Ref | Select-Object -First 1 }
    if (-not $h) { throw "There is no host '$Ref'. The lab has: $(($hosts | ForEach-Object { $_.name }) -join ', ')." }
    $h
}
# One quick try (no retries): a host outside Azure may simply be switched off.
function Test-LabHost($h) {
    $PSNativeCommandUseErrorActionPreference = $false
    ssh -F $sshConfig -o ConnectTimeout=10 $h.target true 2>$null
    $LASTEXITCODE -eq 0
}

# ---------------------------------------------------------------------------
# DevID provisioning, relayed between one host and the CA (spiffe/setup/devid-host.sh, devid-ca.sh)
# ---------------------------------------------------------------------------
function Invoke-ProvisionDevId([string] $Ref) {
    $h = Get-LabHost $Ref
    Write-Host "    $($h.name): DevID provisioning (the CA looks up its record)"
    # 1. The host: AK (and Azure's AK certificate, on Azure), EK, a new DevID key and the AK's certify statement.
    #    First line: the SHA-1 of the DevID it holds now, if any (its current agent ID ends in it).
    $first = @(Invoke-Lab $h.target "C=/etc/spire/agent/devid/devid.crt.pem; if sudo test -f `$C; then sudo openssl x509 -in `$C -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'; else echo none; fi; sudo bash $setup/devid-host.sh request >/dev/null && sudo base64 -w0 /var/lib/devid-provisioning/request.tgz")
    $oldFingerprint = "$($first[0])".Trim()
    $request = Join-Output $first[1..($first.Count - 1)]
    # 2. The CA: finds the host's record (registry row or ARM tag) and checks the evidence against it,
    #    then encrypts a challenge to EK + AK. The CA's refusal (REFUSED: ...) ends the run here.
    $challenge = @(Invoke-Lab "poc-ca" "umask 077; tr -d '\r' | base64 -d > /tmp/request.tgz && r=`$(sudo bash $setup/devid-ca.sh challenge /tmp/request.tgz $($h.name) 2>&1) || { echo `"`$r`"; rm -f /tmp/request.tgz; exit 0; }; set -- `$r && echo `$1 && sudo base64 -w0 `$2; rm -f /tmp/request.tgz" $request)
    $requestId = $challenge[0].Trim()
    if ($requestId -notmatch '^[0-9]{14}-[0-9a-f]{8}$') { throw "The CA refused $($h.name): $(Join-Output $challenge)" }
    # 3. The host: only its TPM can recover the secret.
    $secret = Join-Output (Invoke-Lab $h.target "umask 077; tr -d '\r' | base64 -d > /tmp/credential.bin && p=`$(sudo bash $setup/devid-host.sh activate /tmp/credential.bin) && sudo base64 -w0 `$p; rm -f /tmp/credential.bin" (Join-Output $challenge[1..($challenge.Count - 1)]))
    # 4. The CA: secret matches, certify names the DevID key -> EK certificate + DevID certificate.
    $issued = Join-Output (Invoke-Lab "poc-ca" "umask 077; tr -d '\r' | base64 -d > /tmp/secret.bin && p=`$(sudo bash $setup/devid-ca.sh issue $requestId /tmp/secret.bin) && sudo base64 -w0 `$p; rm -f /tmp/secret.bin" $secret)
    # 5. The host: EK certificate into the TPM, DevID files for the agent, then (re)start the agent.
    $installed = Join-Output (Invoke-Lab $h.target "umask 077; tr -d '\r' | base64 -d > /tmp/issued.tgz && sudo bash $setup/devid-host.sh install /tmp/issued.tgz && rm -f /tmp/issued.tgz && sudo bash $setup/setup-onprem-host.sh --start" $issued)
    $subject = ($installed -split "`n" | Where-Object { $_ -like "installed:*" } | Select-Object -First 1)
    if ($subject) { Write-Host "    $($h.name): $subject" }
    # 6. Renewal or role change: the old agent ID (old DevID's SHA-1) is stale; evict it. A banned
    #    agent stays banned (evicting would lift the ban), so skip those.
    if ($oldFingerprint -match '^[0-9a-f]{40}$') {
        $old = "spiffe://$TrustDomain/spire/agent/tpm_devid/$oldFingerprint"
        $ss = "/opt/spire/bin/spire-server"; $sock = "-socketPath /run/spire/server/private/api.sock"
        # agent show prints "Banned : true" only for a banned agent.
        Invoke-Lab "poc-spire" "a=`$(sudo $ss agent show $sock -spiffeID $old 2>/dev/null); if [ -n `"`$a`" ] && ! echo `"`$a`" | grep -q 'Banned *: *true'; then sudo $ss agent evict $sock -spiffeID $old >/dev/null && echo '    evicted the previous agent ID'; fi; true"
    }
}

function Get-AgentList { Join-Output (Invoke-Lab "poc-spire" "sudo /opt/spire/bin/spire-server agent list -socketPath /run/spire/server/private/api.sock") }

# The lab files (spiffe/ and the workload) plus lab.env, as one tarball. The caller deletes it.
function New-LabTarball {
    $stage = Join-Path ([IO.Path]::GetTempPath()) ("poc-spiffe-" + [guid]::NewGuid().ToString("N"))
    $tarball = "$stage.tgz"
    try {
        New-Item -ItemType Directory -Path $stage | Out-Null
        foreach ($dir in "spiffe", "claims-agent-spiffe") {
            $dest = Join-Path $stage $dir
            Copy-Item (Join-Path $root $dir) $dest -Recurse
            # Same exclusions as Deploy-GatewayPoc.ps1: local config and dependencies never leave this machine.
            Get-ChildItem $dest -Recurse -Force -Include "node_modules", "test", "config.json", ".env", "*.local.json" | Remove-Item -Recurse -Force
        }
        $crlf = Get-ChildItem (Join-Path $stage "spiffe") -Recurse -File | Where-Object { [IO.File]::ReadAllText($_.FullName).Contains("`r") }
        if ($crlf) { throw "CRLF line endings in: $($crlf.Name -join ', '). Re-checkout with .gitattributes in place (git add --renormalize .)." }
        $tableUrl = if ($out.ContainsKey("registryTableUrl")) { $out.registryTableUrl } else { "" }
        $labEnv = @(
            "TRUST_DOMAIN=$TrustDomain", "ISSUER_URL=$issuer", "STORAGE_ACCOUNT=$($out.storageAccountName)",
            "SPIRE_SERVER_IP=$($out.spirePrivateIp)", "REGISTRY_TABLE_URL=$tableUrl", ""
        ) -join "`n"
        [IO.File]::WriteAllText((Join-Path $stage "lab.env"), $labEnv)
        tar -czf $tarball -C $stage .
    }
    finally { Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue }
    $tarball
}
$unpack = "sudo mkdir -p /opt/lab && sudo rm -rf /opt/lab/spiffe /opt/lab/claims-agent-spiffe && sudo tar xzf /tmp/lab.tgz -C /opt/lab && rm /tmp/lab.tgz"

# One host: files, SPIRE agent and workload, then its DevID. A host outside Azure reaches the SPIRE
# server on its public address (/opt/lab/host.env).
function Install-LabHost($h, [string] $Tarball) {
    Write-Host "    $($h.name): SPIRE agent and workload"
    Copy-ToLab $Tarball $h.target "/tmp/lab.tgz"
    Invoke-Lab $h.target $unpack
    $hostEnv = if ($h.external) { "SPIRE_SERVER_IP=$($out.spirePublicIp)`n" } else { "" }
    Send-Text $hostEnv $h.target "/opt/lab/host.env"
    $bootstrap = Join-Output (Invoke-Lab "poc-spire" "cat /opt/lab/bootstrap.crt")
    Invoke-Lab $h.target "tr -d '\r' | sudo tee /opt/lab/bootstrap.crt >/dev/null && sudo bash $setup/setup-onprem-host.sh" $bootstrap
    Invoke-ProvisionDevId $h.name
}

# Ban a host's agent and delete its DevID: it can no longer attest until it is provisioned again.
function Revoke-LabHost($h) {
    # The agent ID ends in the SHA-1 of the DevID certificate: ban that agent, then remove the DevID.
    $fp = Join-Output (Invoke-Lab $h.target "sudo openssl x509 -in /etc/spire/agent/devid/devid.crt.pem -noout -fingerprint -sha1 2>/dev/null | cut -d= -f2 | tr -d : | tr A-F a-f; sudo systemctl stop spire-agent; sudo bash $setup/devid-host.sh revoke >/dev/null")
    if ($fp -match '^[0-9a-f]{40}$') {
        Invoke-Lab "poc-spire" "sudo /opt/spire/bin/spire-server agent ban -socketPath /run/spire/server/private/api.sock -spiffeID spiffe://$TrustDomain/spire/agent/tpm_devid/$fp"
    }
}

function Set-RegistryRow([hashtable] $Entity) {
    if (-not $registryAccount) { throw "This deployment has no host registry: redeploy the infrastructure (Deploy-SpiffeLab.ps1 without -SkipInfra)." }
    $pairs = @("PartitionKey=registered") + @($Entity.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
    az storage entity insert --account-name $registryAccount --table-name $registryTable --auth-mode login `
        --if-exists replace --entity @pairs -o none
}

# ---------------------------------------------------------------------------
# Lifecycle switches
# ---------------------------------------------------------------------------
if ($ApplyRegistry) {
    Write-Host "`nRegistry (spiffe/registry/entries.json)" -ForegroundColor Cyan
    # One session: the file travels on stdin.
    $entries = (Get-Content (Join-Path $root "spiffe/registry/entries.json") -Raw) -replace "`r", ""
    Invoke-Lab "poc-spire" "sudo tee /opt/lab/spiffe/registry/entries.json >/dev/null && sudo bash $setup/apply-registry.sh" $entries
}
if ($RegisterHost) {
    if (-not $Address -or -not $SshUser) { throw "-RegisterHost needs -Address (the host's IP or DNS name) and -SshUser (its Ubuntu user, with the lab key)." }
    if ($hosts | Where-Object { -not $_.external -and $_.name -eq $RegisterHost }) { throw "$RegisterHost is an Azure host: its record is its spiffeRole tag." }
    Write-Host "`nRegistering $RegisterHost ($Address)" -ForegroundColor Cyan
    # Reach it before it has a row: a temporary entry in the lab's SSH config.
    $probe = [ordered] @{ target = "poc-$RegisterHost"; name = $RegisterHost; ip = $Address; external = $true; status = "new"; sshUser = $SshUser }
    $script:hosts = @($hosts | Where-Object name -ne $RegisterHost) + $probe
    $direct = "  IdentityFile `"$key`"`n  IdentitiesOnly yes`n  BatchMode yes`n  StrictHostKeyChecking accept-new`n  UserKnownHostsFile `"$($knownHosts -replace '\\', '/')`"`n  LogLevel ERROR`n"
    # Replace any entry an earlier, failed attempt left behind (ssh uses the first match).
    $existing = if (Test-Path $sshConfig) { [IO.File]::ReadAllText($sshConfig) } else { "" }
    $existing = [regex]::Replace($existing, "(?m)^Host $([regex]::Escape($probe.target))\r?\n(?:[ \t]+.*\r?\n)*", "")
    [IO.File]::WriteAllText($sshConfig, $existing + "Host $($probe.target)`n  HostName $Address`n  User $SshUser`n$direct")
    if (-not (Test-LabHost $probe)) { throw "Cannot SSH to $SshUser@$Address with the lab key ($SshKeyPath). Add its public key to ~/.ssh/authorized_keys on the host." }
    # Every lab step runs as root over a non-interactive SSH session: sudo must not ask for a password.
    $sudo = Join-Output (Invoke-Lab $probe.target "sudo -n true 2>&1 && echo sudo-ok || true")
    if ($sudo -notmatch 'sudo-ok') {
        throw ("$SshUser on $RegisterHost needs passwordless sudo (the lab runs its steps over non-interactive SSH). " +
               "On the host's console run:`n  echo '$SshUser ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/90-spiffe-lab && sudo chmod 440 /etc/sudoers.d/90-spiffe-lab`n" +
               "then run this command again. (sudo said: $($sudo.Trim()))")
    }

    # The record's key: the host's TPM endorsement key, read over SSH from the host you built.
    Copy-ToLab (Join-Path $root "spiffe/setup/devid-host.sh") $probe.target "/tmp/devid-host.sh"
    $ekOut = Join-Output (Invoke-Lab $probe.target "sudo bash /tmp/devid-host.sh show-ek; rm -f /tmp/devid-host.sh")
    $ek = @("$ekOut" -split "`n" | ForEach-Object Trim | Where-Object { $_ }) | Select-Object -Last 1
    if ("$ek" -notmatch '^[0-9a-f]{64}$') { throw "Could not read $RegisterHost's EK. The host said:`n$ekOut" }
    $me = az ad signed-in-user show --query userPrincipalName -o tsv
    Write-Host "    EK (SHA-256 of its public key): $ek"
    Write-Host "    record: role $Role, added by $me"
    if (-not $PSCmdlet.ShouldProcess("$RegisterHost (EK $($ek.Substring(0, 16))...)", "Record it in the host registry as ours, with role $Role")) { return }
    Set-RegistryRow @{ RowKey = $RegisterHost; ek = $ek; role = $Role; address = $Address; sshUser = $SshUser
                       status = "active"; addedBy = $me; addedAt = (Get-Date).ToUniversalTime().ToString("o") }
    Write-Host "    recorded in $registryAccount/$registryTable" -ForegroundColor Green

    Update-LabHosts
    $tarball = New-LabTarball
    try { Install-LabHost (Get-LabHost $RegisterHost) $tarball }
    finally { Remove-Item $tarball -ErrorAction SilentlyContinue }
}
if ($UnregisterHost) {
    $h = Get-LabHost $UnregisterHost
    if (-not $h.external) { throw "$UnregisterHost is an Azure host: remove its spiffeRole tag instead." }
    Write-Host "`nUnregistering $UnregisterHost" -ForegroundColor Cyan
    az storage entity merge --account-name $registryAccount --table-name $registryTable --auth-mode login `
        --entity PartitionKey=registered RowKey=$UnregisterHost status=revoked -o none
    Write-Host "    marked revoked in the host registry: the CA will refuse it"
    if (Test-LabHost $h) { Revoke-LabHost $h; Write-Host "    DevID removed, agent banned" }
    else { Write-Host "    host unreachable: ban its agent with spire-server agent ban if it is still attested" -ForegroundColor Yellow }
    Update-LabHosts
}
foreach ($n in @($ProvisionHost)) {
    if ($n) { Write-Host "`nProvisioning host $n" -ForegroundColor Cyan; Invoke-ProvisionDevId $n }
}
if ($RevokeHost) {
    $h = Get-LabHost $RevokeHost
    Write-Host "`nRevoking $($h.name)" -ForegroundColor Cyan
    Revoke-LabHost $h
    Write-Host "    $($h.name): DevID removed, agent banned. Re-provision with -ProvisionHost $RevokeHost." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# 2. The issuer: static website + discovery document. SPIRE publishes /keys itself.
# ---------------------------------------------------------------------------
if (-not $SkipInfra) {
    Write-Host "`n[2] Static website and OIDC discovery document" -ForegroundColor Cyan
    az storage blob service-properties update --account-name $out.storageAccountName --static-website true --auth-mode key -o none 2>$null
    $doc = (Get-Content (Join-Path $root "spiffe/conf/openid-configuration.json.tmpl") -Raw).Replace("@@ISSUER_URL@@", $issuer) -replace "`r", ""
    $docFile = New-TemporaryFile
    try {
        [IO.File]::WriteAllText($docFile, $doc)
        az storage blob upload --account-name $out.storageAccountName --auth-mode key --container-name '$web' `
            --name ".well-known/openid-configuration" --file $docFile --content-type "application/json" --overwrite -o none 2>$null
    }
    finally { Remove-Item $docFile -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------------------
# 3. CA, SPIRE server, registry, then every host: install, provision its DevID, attest
# ---------------------------------------------------------------------------
if (-not $SkipSetup) {
    Write-Host "`n[3] Staging files and setting up the VMs" -ForegroundColor Cyan
    $tarball = New-LabTarball
    foreach ($target in "poc-spire", "poc-ca") {
        Copy-ToLab $tarball $target "/tmp/lab.tgz"
        Invoke-Lab $target $unpack
    }

    Write-Host "    CA: POC DevID CA and POC vTPM EK CA"
    $caCerts = Join-Output (Invoke-Lab "poc-ca" "sudo bash $setup/setup-ca.sh >&2 && cat /opt/lab/devid-ca.pem && echo '#SPLIT#' && cat /opt/lab/ek-ca.pem")
    $devidCa, $ekCa = $caCerts -split "#SPLIT#"
    Send-Text $devidCa.Trim() "poc-spire" "/opt/lab/devid-ca.pem"
    Send-Text $ekCa.Trim() "poc-spire" "/opt/lab/ek-ca.pem"

    Write-Host "    VM1: SPIRE server (tpm_devid), key publisher, registry"
    Invoke-Lab "poc-spire" "sudo bash $setup/setup-spire-server.sh && sudo bash $setup/apply-registry.sh"

    Write-Host "    waiting for SPIRE to publish its keys to $issuer/keys"
    $keys = $null
    for ($i = 0; $i -lt 30 -and -not $keys; $i++) {
        try {
            $raw = (Invoke-WebRequest "$issuer/keys").Content
            if ($raw -is [byte[]]) { $raw = [Text.Encoding]::UTF8.GetString($raw) }
            $keys = @(($raw | ConvertFrom-Json).keys)
        } catch { Start-Sleep -Seconds 10 }
    }
    if (-not $keys) { throw "No key set at $issuer/keys. Check 'journalctl -u spire-server' on VM1 (managed identity role may still be propagating)." }
    if ($keys | Where-Object { $_.kty -ne "RSA" }) { throw "Non-RSA key published; Entra accepts RS256 only." }
    $discovery = Invoke-RestMethod "$issuer/.well-known/openid-configuration"
    if ($discovery.issuer -cne $issuer) { throw "Discovery document issuer '$($discovery.issuer)' is not '$issuer'." }
    Write-Host "    issuer is live: $($keys.Count) RSA key(s)" -ForegroundColor Green

    $installedHosts = 0
    try {
        foreach ($h in $hosts) {
            if ($h.status -ne "active") { Write-Host "    $($h.name): $($h.status) in the host registry, skipped"; continue }
            if ($h.external -and -not (Test-LabHost $h)) { Write-Host "    $($h.name): unreachable at $($h.ip), skipped" -ForegroundColor Yellow; continue }
            Install-LabHost $h $tarball
            $installedHosts++
        }
    }
    finally { Remove-Item $tarball -ErrorAction SilentlyContinue }

    $agents = Get-AgentList
    $attested = ([regex]::Matches($agents, "Attestation type\s*:\s*tpm_devid")).Count
    if ($attested -lt $installedHosts) { throw "Expected $installedHosts tpm_devid agents:`n$agents" }
    Write-Host "    attested: $attested host(s) by TPM DevID, each with the role its record gives" -ForegroundColor Green
}

$claimsApi = if ($ClaimsApiUrl) { $ClaimsApiUrl } elseif ($lab.ContainsKey("claimsApiUrl") -and $lab.claimsApiUrl -like "https://*") { $lab.claimsApiUrl }
             else { try { Resolve-Setting "" "ClaimsApiUrl" $appsPath "GatewayMcp:ClaimsApiUrl" } catch { "" } }
Set-JsonConfig $labPath @{
    resourceGroup = $ResourceGroup; namePrefix = $NamePrefix; issuerUrl = $issuer; trustDomain = $TrustDomain
    spiffeId = $spiffeId; storageAccount = $out.storageAccountName; claimsApiUrl = $claimsApi
    sshConfig = $sshConfig; caVm = "poc-ca"; role = $Role
    hosts = @($hosts | Where-Object status -eq "active" | ForEach-Object { [ordered] @{ target = $_.target; name = $_.name; external = $_.external } })
    registryAccount = $registryAccount; registryTable = $registryTable
}

# ---------------------------------------------------------------------------
# 4. Workload config (ids only) and an optional run on every host
# ---------------------------------------------------------------------------
# A config.json from an earlier lab or gateway: the hosts would call the old Claims API.
if ($claimsApi -and (Test-Path $workloadConfig)) {
    $configured = (Get-Content $workloadConfig -Raw | ConvertFrom-Json).CLAIMS_API_URL
    if ($configured -and $configured.TrimEnd('/') -ne $claimsApi.TrimEnd('/')) {
        Write-Warning ("claims-agent-spiffe/config.json calls $configured, but the lab's Claims API is $claimsApi. " +
            "Run .\Configure\Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp -Force, then .\Configure\Deploy-SpiffeLab.ps1 -Run.")
    }
}
if (Test-Path $workloadConfig) {
    if (-not $SkipSetup -or $Run) {
        $config = Get-Content $workloadConfig -Raw
        foreach ($h in @($hosts | Where-Object status -eq "active")) {
            if ($h.external -and -not (Test-LabHost $h)) { Write-Host "`n--- $($h.name): unreachable, skipped ---" -ForegroundColor Yellow; continue }
            if ($Run) {
                Write-Host "`n--- $($h.name) ---" -ForegroundColor Cyan
                # The remote line always exits 0; the unit's own result is printed as the last line.
                Invoke-Lab $h.target ('tr -d ''\r'' | sudo tee /opt/claims-agent-spiffe/config.json >/dev/null && T=$(date +%s); sudo systemctl start claims-agent-spiffe; R=$?; sudo journalctl -u claims-agent-spiffe --since "@$T" -o cat --no-pager; echo "unit exit code: $R"') $config
            }
            else { Send-Text $config $h.target "/opt/claims-agent-spiffe/config.json" }
        }
    }
}
elseif ($Run) { throw "No claims-agent-spiffe/config.json yet: run Configure-SpiffeEntra.ps1 -WriteConfig first." }

if (-not $lifecycle -and -not $Run) {
    Write-Host "`nIssuer:     $issuer"
    Write-Host "SPIFFE ID:  $spiffeId (every host whose record gives role $Role)"
    Write-Host "Claims API: $(if ($claimsApi) { $claimsApi } else { '(none: set GatewayMcp:ClaimsApiUrl or pass -ClaimsApiUrl)' })"
    Write-Host "SSH:        ssh -F `"$sshConfig`" poc-spire   (or poc-ca, $(($hosts | ForEach-Object target) -join ', '))"
    if (-not (Test-Path $workloadConfig)) {
        Write-Host "Next: .\Configure\Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp, then .\Configure\Deploy-SpiffeLab.ps1 -Run" -ForegroundColor Yellow
    }
}
