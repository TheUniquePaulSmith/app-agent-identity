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

    Host lifecycle:
      -ProvisionHost 2 [-Role <role>]   (re)issue host 2's DevID; the role (OU) decides its workloads
      -RevokeHost 2                     ban host 2's agent and delete its DevID: it can no longer attest
      -ApplyRegistry                    make SPIRE's registry match spiffe/registry/entries.json

    Provisioning is relayed by this script: the host builds a request from its TPM, the CA challenges
    it, the host answers with its TPM, the CA issues. Each step is one SSH session; the host and the
    CA never talk to each other.

    VM1 (SPIRE server) is reachable by SSH from -AllowSshFrom only; the CA and the on-prem hosts have
    no public IP and are reached through VM1. Nothing here is a secret except the SSH private key, which
    stays in your ~/.ssh folder. No tenant or object id is hard-coded.

    Needs the Azure CLI (az login, az bicep install), the OpenSSH client and tar (both ship with Windows).
    Cost while deployed: 2 + OnPremCount B2s VMs, a NAT gateway, two public IPs and a storage account.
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
    # The role every host gets at provisioning: the DevID certificate's OU. spiffe/registry/entries.json
    # maps it to workloads. Inventory's decision, not the host's.
    [ValidatePattern('^[a-z0-9-]+$')]
    [string] $Role          = "claims-agent-hosts",
    # The hosted Claims API (claims-api-azure). Defaults to GatewayMcp:ClaimsApiUrl in appsettings.json.
    [string] $ClaimsApiUrl,
    [string] $SshKeyPath    = (Join-Path $HOME ".ssh/poc-spiffe-lab_ed25519"),
    [string] $SubscriptionId = "",
    [switch] $SkipInfra,
    [switch] $SkipSetup,
    # Lifecycle (each implies -SkipInfra -SkipSetup).
    [int[]]  $ProvisionHost,
    [int]    $RevokeHost,
    [switch] $ApplyRegistry,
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
$lifecycle = $ProvisionHost -or $RevokeHost -or $ApplyRegistry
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

    $params = @{
        namePrefix        = @{ value = $NamePrefix }
        adminSshPublicKey = @{ value = (Get-Content "$SshKeyPath.pub" -Raw).Trim() }
        allowSshFrom      = @{ value = $AllowSshFrom }
        onpremCount       = @{ value = $OnPremCount }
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
# Hosts are poc-onprem1..N (computer names onprem1..N), in the order of the Bicep outputs.
$onpremIps = @($out.onpremPrivateIps)
$hosts = @(for ($i = 0; $i -lt $onpremIps.Count; $i++) {
    [ordered] @{ target = "poc-onprem$($i + 1)"; name = "onprem$($i + 1)"; ip = $onpremIps[$i] }
})
foreach ($h in $hosts) { $sshText += "Host $($h.target)`n  HostName $($h.ip)`n$jump$common" }
[IO.File]::WriteAllText($sshConfig, $sshText)

function Get-LabHost([int] $Number) {
    if ($Number -lt 1 -or $Number -gt $hosts.Count) { throw "There is no on-prem host $Number (the lab has $($hosts.Count))." }
    $hosts[$Number - 1]
}

# ---------------------------------------------------------------------------
# DevID provisioning, relayed between one host and the CA (spiffe/setup/devid-host.sh, devid-ca.sh)
# ---------------------------------------------------------------------------
function Invoke-ProvisionDevId([int] $Number, [string] $HostRole) {
    $h = Get-LabHost $Number
    Write-Host "    $($h.name): DevID provisioning, role $HostRole"
    # 1. The host: Azure's AK certificate, AK, EK, a new DevID key and the AK's certify statement.
    #    First line: the SHA-1 of the DevID it holds now, if any (its current agent ID ends in it).
    $first = @(Invoke-Lab $h.target "C=/etc/spire/agent/devid/devid.crt.pem; if sudo test -f `$C; then sudo openssl x509 -in `$C -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'; else echo none; fi; sudo bash $setup/devid-host.sh request >/dev/null && sudo base64 -w0 /var/lib/devid-provisioning/request.tgz")
    $oldFingerprint = "$($first[0])".Trim()
    $request = Join-Output $first[1..($first.Count - 1)]
    # 2. The CA: checks the chain to the Azure vTPM root, then encrypts a challenge to EK + AK.
    $challenge = @(Invoke-Lab "poc-ca" "umask 077; tr -d '\r' | base64 -d > /tmp/request.tgz && r=`$(sudo bash $setup/devid-ca.sh challenge /tmp/request.tgz) && set -- `$r && echo `$1 && sudo base64 -w0 `$2; rm -f /tmp/request.tgz" $request)
    $requestId = $challenge[0].Trim()
    if ($requestId -notmatch '^[0-9]{14}-[0-9a-f]{8}$') { throw "The CA refused $($h.name): $(Join-Output $challenge)" }
    # 3. The host: only its TPM can recover the secret.
    $secret = Join-Output (Invoke-Lab $h.target "umask 077; tr -d '\r' | base64 -d > /tmp/credential.bin && p=`$(sudo bash $setup/devid-host.sh activate /tmp/credential.bin) && sudo base64 -w0 `$p; rm -f /tmp/credential.bin" (Join-Output $challenge[1..($challenge.Count - 1)]))
    # 4. The CA: secret matches, certify names the DevID key -> EK certificate + DevID certificate.
    $issued = Join-Output (Invoke-Lab "poc-ca" "umask 077; tr -d '\r' | base64 -d > /tmp/secret.bin && p=`$(sudo bash $setup/devid-ca.sh issue $requestId /tmp/secret.bin $($h.name) $HostRole) && sudo base64 -w0 `$p; rm -f /tmp/secret.bin" $secret)
    # 5. The host: EK certificate into the TPM, DevID files for the agent, then (re)start the agent.
    Invoke-Lab $h.target "umask 077; tr -d '\r' | base64 -d > /tmp/issued.tgz && sudo bash $setup/devid-host.sh install /tmp/issued.tgz && rm -f /tmp/issued.tgz && sudo bash $setup/setup-onprem-host.sh --start" $issued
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

# ---------------------------------------------------------------------------
# Lifecycle switches
# ---------------------------------------------------------------------------
if ($ApplyRegistry) {
    Write-Host "`nRegistry (spiffe/registry/entries.json)" -ForegroundColor Cyan
    # One session: the file travels on stdin.
    $entries = (Get-Content (Join-Path $root "spiffe/registry/entries.json") -Raw) -replace "`r", ""
    Invoke-Lab "poc-spire" "sudo tee /opt/lab/spiffe/registry/entries.json >/dev/null && sudo bash $setup/apply-registry.sh" $entries
}
foreach ($n in @($ProvisionHost)) {
    if ($n) { Write-Host "`nProvisioning host $n" -ForegroundColor Cyan; Invoke-ProvisionDevId $n $Role }
}
if ($RevokeHost) {
    $h = Get-LabHost $RevokeHost
    Write-Host "`nRevoking $($h.name)" -ForegroundColor Cyan
    # The agent ID ends in the SHA-1 of the DevID certificate: ban that agent, then remove the DevID.
    $fp = Join-Output (Invoke-Lab $h.target "sudo openssl x509 -in /etc/spire/agent/devid/devid.crt.pem -noout -fingerprint -sha1 2>/dev/null | cut -d= -f2 | tr -d : | tr A-F a-f; sudo systemctl stop spire-agent; sudo bash $setup/devid-host.sh revoke >/dev/null")
    if ($fp -match '^[0-9a-f]{40}$') {
        Invoke-Lab "poc-spire" "sudo /opt/spire/bin/spire-server agent ban -socketPath /run/spire/server/private/api.sock -spiffeID spiffe://$TrustDomain/spire/agent/tpm_devid/$fp"
    }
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
    $stage = Join-Path ([IO.Path]::GetTempPath()) ("poc-spiffe-" + [guid]::NewGuid().ToString("N"))
    $tarball = "$stage.tgz"
    try {
        New-Item -ItemType Directory -Path $stage | Out-Null
        foreach ($dir in "spiffe", "claims-agent-spiffe") {
            $dest = Join-Path $stage $dir
            Copy-Item (Join-Path $root $dir) $dest -Recurse
            # Same exclusions as Deploy-GatewayPoc.ps1: local config and dependencies never leave this machine.
            Get-ChildItem $dest -Recurse -Force -Include "node_modules", "test", "config.json", ".env" | Remove-Item -Recurse -Force
        }
        $crlf = Get-ChildItem (Join-Path $stage "spiffe") -Recurse -File | Where-Object { [IO.File]::ReadAllText($_.FullName).Contains("`r") }
        if ($crlf) { throw "CRLF line endings in: $($crlf.Name -join ', '). Re-checkout with .gitattributes in place (git add --renormalize .)." }
        $labEnv = @(
            "TRUST_DOMAIN=$TrustDomain", "ISSUER_URL=$issuer", "STORAGE_ACCOUNT=$($out.storageAccountName)",
            "SPIRE_SERVER_IP=$($out.spirePrivateIp)", ""
        ) -join "`n"
        [IO.File]::WriteAllText((Join-Path $stage "lab.env"), $labEnv)
        tar -czf $tarball -C $stage .

        $unpack = "sudo mkdir -p /opt/lab && sudo rm -rf /opt/lab/spiffe /opt/lab/claims-agent-spiffe && sudo tar xzf /tmp/lab.tgz -C /opt/lab && rm /tmp/lab.tgz"
        foreach ($target in @("poc-spire", "poc-ca") + @($hosts | ForEach-Object target)) {
            Copy-ToLab $tarball $target "/tmp/lab.tgz"
            Invoke-Lab $target $unpack
        }
    }
    finally { Remove-Item $stage, $tarball -Recurse -Force -ErrorAction SilentlyContinue }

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

    $bootstrap = Join-Output (Invoke-Lab "poc-spire" "cat /opt/lab/bootstrap.crt")
    for ($n = 1; $n -le $hosts.Count; $n++) {
        $h = $hosts[$n - 1]
        Write-Host "    $($h.name): SPIRE agent and workload"
        Invoke-Lab $h.target "tr -d '\r' | sudo tee /opt/lab/bootstrap.crt >/dev/null && sudo bash $setup/setup-onprem-host.sh" $bootstrap
        Invoke-ProvisionDevId $n $Role
    }

    $agents = Get-AgentList
    $attested = ([regex]::Matches($agents, "Attestation type\s*:\s*tpm_devid")).Count
    if ($attested -lt $hosts.Count) { throw "Expected $($hosts.Count) tpm_devid agents:`n$agents" }
    Write-Host "    attested: $attested host(s) by TPM DevID, all of role $Role" -ForegroundColor Green
}

$claimsApi = if ($ClaimsApiUrl) { $ClaimsApiUrl } elseif ($lab.ContainsKey("claimsApiUrl") -and $lab.claimsApiUrl -like "https://*") { $lab.claimsApiUrl }
             else { try { Resolve-Setting "" "ClaimsApiUrl" $appsPath "GatewayMcp:ClaimsApiUrl" } catch { "" } }
Set-JsonConfig $labPath @{
    resourceGroup = $ResourceGroup; namePrefix = $NamePrefix; issuerUrl = $issuer; trustDomain = $TrustDomain
    spiffeId = $spiffeId; storageAccount = $out.storageAccountName; claimsApiUrl = $claimsApi
    sshConfig = $sshConfig; caVm = "poc-ca"; role = $Role
    hosts = @($hosts | ForEach-Object { [ordered] @{ target = $_.target; name = $_.name } })
}

# ---------------------------------------------------------------------------
# 4. Workload config (ids only) and an optional run on every host
# ---------------------------------------------------------------------------
if (Test-Path $workloadConfig) {
    if (-not $SkipSetup -or $Run) {
        $config = Get-Content $workloadConfig -Raw
        foreach ($h in $hosts) {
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
    Write-Host "SPIFFE ID:  $spiffeId (every host of role $Role)"
    Write-Host "Claims API: $(if ($claimsApi) { $claimsApi } else { '(none: set GatewayMcp:ClaimsApiUrl or pass -ClaimsApiUrl)' })"
    Write-Host "SSH:        ssh -F `"$sshConfig`" poc-spire   (or poc-ca, $(($hosts | ForEach-Object target) -join ', '))"
    if (-not (Test-Path $workloadConfig)) {
        Write-Host "Next: .\Configure\Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp, then .\Configure\Deploy-SpiffeLab.ps1 -Run" -ForegroundColor Yellow
    }
}
