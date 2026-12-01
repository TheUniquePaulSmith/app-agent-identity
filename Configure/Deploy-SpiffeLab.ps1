#Requires -Version 7.0
<#
.SYNOPSIS
    Deploys the SPIFFE/SPIRE + TPM "on-prem" lab (docs/spiffe-onprem.md): two Linux VMs and a storage
    static website that Microsoft Entra reads the SPIRE signing keys from.

.DESCRIPTION
    Order:
      1. .\Configure\Deploy-SpiffeLab.ps1 -NamePrefix <prefix> -AllowSshFrom <your-ip>/32
            Bicep (Configure/Bicep/spiffe-lab.bicep), the issuer's discovery document, SPIRE on both
            VMs, TPM enrollment of the on-prem host. Writes Configure/spiffe-lab.local.json.
      2. .\Configure\Configure-SpiffeEntra.ps1 -WriteConfig
            The dedicated blueprint, its federated credential and the agent identity. Writes
            claims-agent-spiffe/config.json (ids only).
      3. .\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -SkipSetup -Run
            Pushes that config to the on-prem host and runs the workload once.

    VM1 (SPIRE server) is reachable by SSH from -AllowSshFrom only; VM2 (the on-prem host) has no
    public IP and is reached through VM1. Nothing here is a secret except the SSH private key, which
    stays in your ~/.ssh folder. No tenant or object id is hard-coded: they come from appsettings.json.

    Needs the Azure CLI (az login, az bicep install), the OpenSSH client and tar (both ship with Windows).
    Cost while deployed: two B2s VMs, a NAT gateway, two public IPs and a storage account.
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
    # Ids default to the values in appsettings.json; pass them to override (nothing is hard-coded).
    [string] $TenantId,
    [string] $ClaimsApiAppId,
    # SPIFFE trust domain. A name, not a DNS record: nothing resolves it.
    [string] $TrustDomain   = "onprem.poc.example",
    # The one address allowed to SSH to VM1, as CIDR (for example 203.0.113.7/32). Required with infra.
    [string] $AllowSshFrom,
    [string] $SshKeyPath    = (Join-Path $HOME ".ssh/poc-spiffe-lab_ed25519"),
    [string] $SubscriptionId = "",
    [switch] $SkipInfra,
    [switch] $SkipSetup,
    # Run the workload once on the on-prem host and print its trace.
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

# Read-JsonWithComments, Resolve-Setting, Resolve-TenantGuid, Set-JsonConfig
. (Join-Path $PSScriptRoot "GatewayConfigFiles.ps1")

$lab = if (Test-Path $labPath) { Get-Content $labPath -Raw | ConvertFrom-Json -AsHashtable } else { @{} }
if (-not $NamePrefix -and $lab.ContainsKey("namePrefix")) { $NamePrefix = $lab.namePrefix }
if (-not $PSBoundParameters.ContainsKey("ResourceGroup") -and $lab.ContainsKey("resourceGroup")) { $ResourceGroup = $lab.resourceGroup }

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
        Write-Host "Deleting $ResourceGroup. The Entra objects stay: see docs/spiffe-onprem.md (clean up)." -ForegroundColor Yellow
    }
    return
}

if (-not $NamePrefix) { throw "Pass -NamePrefix (lowercase letters and digits, 3-11 chars) on the first run." }
$TenantId       = Resolve-Setting $TenantId       "TenantId"       $appsPath "HostApplication:TenantId", "AgentBlueprint:TenantId"
# Token validation (the mock Claims API) and tenant comparisons need the GUID, not a domain name.
$TenantId       = Resolve-TenantGuid $TenantId
$ClaimsApiAppId = Resolve-Setting $ClaimsApiAppId "ClaimsApiAppId" $appsPath "DownstreamApis:ClaimsApiAsAgent:Scopes:0"
$spiffeId = "spiffe://$TrustDomain/agents/claims-onprem"

# ssh/scp against the lab-only config. Remote commands are one string, run by the remote shell.
# ssh exits 255 when it could not connect (the remote command did not run): a VM that is still
# booting, or a network that briefly drops SSH after several connections in a row. Retry those;
# any other exit code is the remote command's own failure.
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
function Invoke-Lab([string] $Target, [string] $Command) {
    Invoke-WithSshRetry { ssh -F $sshConfig -o ConnectTimeout=20 $Target $Command } "ssh $Target"
}
function Copy-ToLab([string] $LocalPath, [string] $Target, [string] $RemotePath) {
    Invoke-WithSshRetry { scp -F $sshConfig -o ConnectTimeout=20 -q $LocalPath "${Target}:$RemotePath" } "scp to $Target"
}
# Text piped from PowerShell arrives with CRLF line ends: strip them on the far side.
function Send-Text([string] $Text, [string] $Target, [string] $RemotePath, [string] $Mode = "0644") {
    Invoke-WithSshRetry { $Text | ssh -F $sshConfig -o ConnectTimeout=20 $Target "tr -d '\r' | sudo tee $RemotePath >/dev/null && sudo chmod $Mode $RemotePath" } "send $RemotePath to $Target"
}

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
    }
    $paramFile = New-TemporaryFile
    @{ '$schema' = "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"; contentVersion = "1.0.0.0"; parameters = $params } |
        ConvertTo-Json -Depth 5 | Set-Content $paramFile
    try {
        Write-Host "    deploying (two VMs and a NAT gateway take a few minutes)..."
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

# Lab-only ssh config: VM2 has no public IP and is reached through VM1.
$key = $SshKeyPath -replace '\\', '/'
$cfg = $sshConfig -replace '\\', '/'
$common = "  User $($out.adminUsername)`n  IdentityFile `"$key`"`n  IdentitiesOnly yes`n  BatchMode yes`n  StrictHostKeyChecking accept-new`n  UserKnownHostsFile `"$($knownHosts -replace '\\', '/')`"`n  LogLevel ERROR`n"
$sshText = "Host poc-spire`n  HostName $($out.spirePublicIp)`n$common" +
           "Host poc-onprem`n  HostName $($out.onpremPrivateIp)`n  ProxyCommand ssh -F `"$cfg`" -W %h:%p poc-spire`n$common"
[IO.File]::WriteAllText($sshConfig, $sshText)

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
# 3. SPIRE on both VMs, TPM enrollment of the on-prem host
# ---------------------------------------------------------------------------
if (-not $SkipSetup) {
    Write-Host "`n[3] Staging files and setting up the VMs" -ForegroundColor Cyan
    $stage = Join-Path ([IO.Path]::GetTempPath()) ("poc-spiffe-" + [guid]::NewGuid().ToString("N"))
    $tarball = "$stage.tgz"
    try {
        New-Item -ItemType Directory -Path $stage | Out-Null
        foreach ($dir in "spiffe", "claims-api", "claims-agent-spiffe") {
            $dest = Join-Path $stage $dir
            Copy-Item (Join-Path $root $dir) $dest -Recurse
            # Same exclusions as Deploy-GatewayPoc.ps1: local config and dependencies never leave this machine.
            Get-ChildItem $dest -Recurse -Force -Include "node_modules", "test", "config.json", ".env" | Remove-Item -Recurse -Force
        }
        $crlf = Get-ChildItem (Join-Path $stage "spiffe") -Recurse -File | Where-Object { [IO.File]::ReadAllText($_.FullName).Contains("`r") }
        if ($crlf) { throw "CRLF line endings in: $($crlf.Name -join ', '). Re-checkout with .gitattributes in place (git add --renormalize .)." }
        $labEnv = @(
            "TRUST_DOMAIN=$TrustDomain", "ISSUER_URL=$issuer", "STORAGE_ACCOUNT=$($out.storageAccountName)",
            "SPIRE_SERVER_IP=$($out.spirePrivateIp)", "TENANT_ID=$TenantId", "CLAIMS_API_APP_ID=$ClaimsApiAppId", ""
        ) -join "`n"
        [IO.File]::WriteAllText((Join-Path $stage "lab.env"), $labEnv)
        tar -czf $tarball -C $stage .

        $unpack = "sudo mkdir -p /opt/lab && sudo rm -rf /opt/lab/spiffe /opt/lab/claims-api /opt/lab/claims-agent-spiffe && sudo tar xzf /tmp/lab.tgz -C /opt/lab && rm /tmp/lab.tgz"
        foreach ($target in "poc-spire", "poc-onprem") {
            Copy-ToLab $tarball $target "/tmp/lab.tgz"
            Invoke-Lab $target $unpack
        }
    }
    finally { Remove-Item $stage, $tarball -Recurse -Force -ErrorAction SilentlyContinue }

    Write-Host "    VM1: SPIRE server, TPM attestor, key publisher, mock Claims API"
    Invoke-Lab "poc-spire" "sudo bash /opt/lab/spiffe/setup/setup-spire-server.sh"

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

    Write-Host "    VM2: SPIRE agent and workload"
    Send-Text ((Invoke-Lab "poc-spire" "cat /opt/lab/bootstrap.crt") -join "`n") "poc-onprem" "/opt/lab/bootstrap.crt"
    Invoke-Lab "poc-onprem" "sudo bash /opt/lab/spiffe/setup/setup-onprem-host.sh"
    $identity = (Invoke-Lab "poc-onprem" "sudo bash /opt/lab/spiffe/setup/setup-onprem-host.sh --print-identity" | Select-Object -Last 1).Trim()
    $ekHash = $identity.Split(" ")[0]
    if ($ekHash -notmatch '^[0-9a-f]{64}$') { throw "Could not read the TPM endorsement key hash on the on-prem host: '$identity'" }
    Write-Host "    TPM endorsement key hash: $ekHash"
    Invoke-Lab "poc-spire" "sudo bash /opt/lab/spiffe/setup/enroll-node.sh enroll $identity"
    Invoke-Lab "poc-onprem" "sudo bash /opt/lab/spiffe/setup/setup-onprem-host.sh --start"
    $agents = (Invoke-Lab "poc-spire" "sudo /opt/spire/bin/spire-server agent list -socketPath /run/spire/server/private/api.sock") -join "`n"
    if ($agents -notmatch "/spire/agent/tpm/$ekHash") { throw "The on-prem host did not attest with its TPM:`n$agents" }
    Write-Host "    attested: spiffe://$TrustDomain/spire/agent/tpm/$ekHash" -ForegroundColor Green
}

Set-JsonConfig $labPath @{
    resourceGroup = $ResourceGroup; namePrefix = $NamePrefix; issuerUrl = $issuer; trustDomain = $TrustDomain
    spiffeId = $spiffeId; storageAccount = $out.storageAccountName; claimsApiUrl = "http://$($out.spirePrivateIp):5001"
    sshConfig = $sshConfig
}

# ---------------------------------------------------------------------------
# 4. Workload config (ids only) and an optional run
# ---------------------------------------------------------------------------
if (Test-Path $workloadConfig) {
    Write-Host "`n[4] Workload config -> on-prem host" -ForegroundColor Cyan
    Send-Text (Get-Content $workloadConfig -Raw) "poc-onprem" "/opt/claims-agent-spiffe/config.json"
    if ($Run) {
        # The remote line always exits 0; the unit's own result is printed as the last line.
        Invoke-Lab "poc-onprem" 'T=$(date +%s); sudo systemctl start claims-agent-spiffe; R=$?; sudo journalctl -u claims-agent-spiffe --since "@$T" -o cat --no-pager; echo "unit exit code: $R"'
    }
}
elseif ($Run) { throw "No claims-agent-spiffe/config.json yet: run Configure-SpiffeEntra.ps1 -WriteConfig first." }

Write-Host "`nIssuer:    $issuer"
Write-Host "SPIFFE ID: $spiffeId"
Write-Host "SSH:       ssh -F `"$sshConfig`" poc-spire   (or poc-onprem)"
if (-not (Test-Path $workloadConfig)) {
    Write-Host "Next: .\Configure\Configure-SpiffeEntra.ps1 -WriteConfig, then .\Configure\Deploy-SpiffeLab.ps1 -SkipInfra -SkipSetup -Run" -ForegroundColor Yellow
}
