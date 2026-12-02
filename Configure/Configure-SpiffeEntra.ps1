#Requires -Version 7.0
<#
.SYNOPSIS
    Entra objects for the SPIFFE/SPIRE "on-prem" lab (docs/spiffe-onprem.md): a dedicated, SECRETLESS
    agent identity blueprint whose only credential is a federated credential for one SPIFFE ID, plus
    one agent identity that may only analyze claims.

.DESCRIPTION
    Run after Deploy-SpiffeLab.ps1 (it needs the issuer URL from Configure/spiffe-lab.local.json).

      [1] Checks the issuer Entra will read: discovery document and RSA keys.
      [2] "POC Claims OnPrem Blueprint" + its principal. Stops if it has a secret or certificate.
      [3] Federated credential on the blueprint: issuer = the storage static website,
          subject = the workload's SPIFFE ID, audience = api://AzureADTokenExchange.
      [4] "POC Claims OnPrem Agent", created with YOUR delegated token (you own the blueprint), so the
          blueprint never needs a secret. Configure-Entra.ps1 uses the blueprint's secret instead.
      [5] Claims.Analyze.All on the Claims API for that agent. Not Claims.Archive.All.
      [6] Posture report; with -WriteConfig, writes claims-agent-spiffe/config.json (ids only).
      [7] With -RegisterPdp: registers the blueprint and agent in the gateway PDP's entity registry
          (table PdpEntities) with an autonomous limit, so the hosted Claims API's PDP lets the agent
          analyze (policy agent-direct-analyze). Needs GatewayMcp:* from Deploy-GatewayPoc.ps1.

    Why a blueprint of its own: a federated credential authenticates the BLUEPRINT, and a blueprint
    can act as any of its agent identities. On the shared POC blueprint the on-prem workload could
    become Agent1-4. Here one SPIFFE ID maps to one blueprint and one agent.

    Uses the Azure CLI sign-in (az rest) rather than Connect-MgGraph: the lab already needs az, so
    there is one sign-in. Needs Agent ID Administrator (or Agent ID Developer) and a role that can
    assign application permissions (for example Cloud Application Administrator).

.EXAMPLE
    .\Configure\Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = "High")]
param(
    # Ids default to the values in appsettings.json; pass them to override (nothing is hard-coded).
    [string] $TenantId,
    [string] $ClaimsApiAppId,
    # Default to the values Deploy-SpiffeLab.ps1 wrote to Configure/spiffe-lab.local.json.
    [string] $Issuer,
    [string] $SpiffeId,
    [string] $ClaimsApiUrl,
    [string] $BlueprintName = "POC Claims OnPrem Blueprint",
    [string] $AgentName     = "POC Claims OnPrem Agent",
    # Replace a federated credential that points at another issuer or subject (for example after a redeploy).
    [switch] $Force,
    # Write the ids into claims-agent-spiffe/config.json.
    [switch] $WriteConfig,
    # Register the blueprint and agent in the gateway PDP (hosted Claims API), with this autonomous limit.
    [switch] $RegisterPdp,
    [int]    $AutonomousLimit = 2000,
    # Delete the agent identity, the federated credential and the blueprint.
    [switch] $Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$graph     = "https://graph.microsoft.com/v1.0"
$root      = Split-Path -Parent $PSScriptRoot
$appsPath  = Join-Path $root "appsettings.json"
$labPath   = Join-Path $PSScriptRoot "spiffe-lab.local.json"
$workloadConfigPath = Join-Path $root "claims-agent-spiffe/config.json"
$ficName   = "spire-claims-onprem"

# Read-JsonWithComments, Resolve-Setting, Resolve-TenantGuid, Set-JsonConfig
. (Join-Path $PSScriptRoot "GatewayConfigFiles.ps1")

$TenantId       = Resolve-Setting $TenantId       "TenantId"       $appsPath "HostApplication:TenantId", "AgentBlueprint:TenantId"
# Tenant comparisons need the GUID, not a domain name.
$TenantId       = Resolve-TenantGuid $TenantId
$ClaimsApiAppId = Resolve-Setting $ClaimsApiAppId "ClaimsApiAppId" $appsPath "DownstreamApis:ClaimsApiAsAgent:Scopes:0"
$lab = if (Test-Path $labPath) { Get-Content $labPath -Raw | ConvertFrom-Json -AsHashtable } else { @{} }
if (-not $Issuer)       { $Issuer = $lab["issuerUrl"] }
if (-not $SpiffeId)     { $SpiffeId = $lab["spiffeId"] }
if (-not $ClaimsApiUrl) { $ClaimsApiUrl = $lab["claimsApiUrl"] }
# The hosted Claims API (claims-api-azure), from Deploy-GatewayPoc.ps1.
if (-not $ClaimsApiUrl) { $ClaimsApiUrl = try { Resolve-Setting "" "ClaimsApiUrl" $appsPath "GatewayMcp:ClaimsApiUrl" } catch { "" } }

# Microsoft Graph with the Azure CLI's signed-in user. Bodies go through a temp file (no shell quoting).
function Invoke-Graph([string] $Method, [string] $Uri, $Body) {
    $arguments = @("rest", "--method", $Method, "--uri", $Uri, "--headers", "OData-Version=4.0", "Content-Type=application/json", "-o", "json")
    $bodyFile = $null
    try {
        if ($Body) {
            $bodyFile = New-TemporaryFile
            [IO.File]::WriteAllText($bodyFile, ($Body | ConvertTo-Json -Depth 6))
            $arguments += @("--body", "@$bodyFile")
        }
        $text = (az @arguments 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) { throw "$Method $Uri failed: $($text.Trim())" }
        if ($text.Trim()) { return ($text | ConvertFrom-Json) }
    }
    finally { if ($bodyFile) { Remove-Item $bodyFile -ErrorAction SilentlyContinue } }
}
# A new object is not visible to every Graph replica at once: retry the step that depends on it.
function Invoke-WhenReplicated([scriptblock] $Action) {
    for ($i = 0; ; $i++) {
        try { return & $Action } catch { if ($i -ge 6) { throw }; Start-Sleep -Seconds 10 }
    }
}
function Find-ByName([string] $Uri, [string] $Name) {
    @((Invoke-Graph GET "$Uri`?`$filter=displayName eq '$Name'").value) | Select-Object -First 1
}

$signedInTenant = az account show --query tenantId -o tsv
if ($signedInTenant -ne $TenantId) { throw "The Azure CLI is signed in to another tenant than appsettings.json. Run: az login --tenant <tenant id>" }
$me = Invoke-Graph GET "$graph/me?`$select=id,userPrincipalName"
Write-Host "Signed in as $($me.userPrincipalName)" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# -Remove
# ---------------------------------------------------------------------------
if ($Remove) {
    $agent = Find-ByName "$graph/servicePrincipals" $AgentName
    $blueprint = Find-ByName "$graph/applications/microsoft.graph.agentIdentityBlueprint" $BlueprintName
    if ($PSCmdlet.ShouldProcess("$AgentName and $BlueprintName", "Delete from Entra")) {
        if ($agent) { Invoke-Graph DELETE "$graph/servicePrincipals/$($agent.id)" | Out-Null; Write-Host "deleted agent identity $AgentName" }
        if ($blueprint) { Invoke-Graph DELETE "$graph/applications/$($blueprint.id)" | Out-Null; Write-Host "deleted blueprint $BlueprintName (with its federated credential and principal)" }
        $table = Get-PdpTable $appsPath
        if ($table) {
            if ($agent) { Remove-PdpEntity $table "agent" ($agent.id.ToLower()) }
            if ($blueprint) { Remove-PdpEntity $table "blueprint" ($blueprint.appId.ToLower()) }
            Write-Host "removed the PDP registry rows (if any)"
        }
        Remove-Item $workloadConfigPath -ErrorAction SilentlyContinue
        Write-Host "Deleted applications stay in 'Deleted applications' for 30 days." -ForegroundColor Yellow
    }
    return
}

if (-not $Issuer -or -not $SpiffeId) { throw "No issuer or SPIFFE ID: run Deploy-SpiffeLab.ps1 first, or pass -Issuer and -SpiffeId." }

# ---------------------------------------------------------------------------
# [1] The issuer, as Entra will see it
# ---------------------------------------------------------------------------
Write-Host "`n[1] Issuer $Issuer" -ForegroundColor Cyan
$discovery = Invoke-RestMethod "$Issuer/.well-known/openid-configuration"
if ($discovery.issuer -cne $Issuer) { throw "Discovery document says issuer '$($discovery.issuer)'; the federated credential needs exactly '$Issuer'." }
$rawKeys = (Invoke-WebRequest $discovery.jwks_uri).Content
if ($rawKeys -is [byte[]]) { $rawKeys = [Text.Encoding]::UTF8.GetString($rawKeys) }
$keys = @(($rawKeys | ConvertFrom-Json).keys)
if (-not $keys -or ($keys | Where-Object { $_.kty -ne "RSA" })) { throw "The key set at $($discovery.jwks_uri) must hold RSA keys only (Entra accepts RS256)." }
Write-Host "    discovery document matches; $($keys.Count) RSA key(s) published" -ForegroundColor Green

# ---------------------------------------------------------------------------
# [2] Blueprint and its principal
# ---------------------------------------------------------------------------
Write-Host "`n[2] $BlueprintName" -ForegroundColor Cyan
$blueprint = Find-ByName "$graph/applications/microsoft.graph.agentIdentityBlueprint" $BlueprintName
if ($blueprint) { Write-Host "    found: appId $($blueprint.appId)" -ForegroundColor Green }
else {
    $blueprint = Invoke-Graph POST "$graph/applications/microsoft.graph.agentIdentityBlueprint" @{
        "@odata.type"         = "Microsoft.Graph.AgentIdentityBlueprint"
        displayName           = $BlueprintName
        "sponsors@odata.bind" = @("$graph/users/$($me.id)")
        "owners@odata.bind"   = @("$graph/users/$($me.id)")
    }
    Write-Host "    created: appId $($blueprint.appId) (sponsor and owner $($me.userPrincipalName))" -ForegroundColor Green
}
$principal = @((Invoke-Graph GET "$graph/servicePrincipals?`$filter=appId eq '$($blueprint.appId)'").value) | Select-Object -First 1
if (-not $principal) {
    $principal = Invoke-WhenReplicated { Invoke-Graph POST "$graph/servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal" @{ appId = $blueprint.appId } }
    Write-Host "    blueprint principal created"
}
$credentials = Invoke-Graph GET "$graph/applications/$($blueprint.id)?`$select=passwordCredentials,keyCredentials"
$secretCount = @($credentials.passwordCredentials).Count
$certCount   = @($credentials.keyCredentials).Count
if ($secretCount -or $certCount) { throw "$BlueprintName has $secretCount secret(s) and $certCount certificate(s). This blueprint must stay secretless: remove them." }

# ---------------------------------------------------------------------------
# [3] Federated credential: the only way to authenticate as this blueprint
# ---------------------------------------------------------------------------
Write-Host "`n[3] Federated credential '$ficName'" -ForegroundColor Cyan
$existing = @((Invoke-Graph GET "$graph/applications/$($blueprint.id)/federatedIdentityCredentials").value)
$others = @($existing | Where-Object { $_.name -ne $ficName })
if ($others) { throw "$BlueprintName has other federated credentials ($($others.name -join ', ')). Each one is another workload that can act as this blueprint's agents: remove them." }
$fic = $existing | Where-Object { $_.name -eq $ficName }
if ($fic -and ($fic.issuer -cne $Issuer -or $fic.subject -cne $SpiffeId)) {
    if (-not $Force) { throw "'$ficName' trusts issuer '$($fic.issuer)', subject '$($fic.subject)'. Pass -Force to replace it with '$Issuer', '$SpiffeId'." }
    Invoke-Graph DELETE "$graph/applications/$($blueprint.id)/federatedIdentityCredentials/$($fic.id)" | Out-Null
    $fic = $null
    Write-Host "    removed the credential for the previous issuer/subject"
}
if ($fic) { Write-Host "    found" -ForegroundColor Green }
else {
    Invoke-Graph POST "$graph/applications/$($blueprint.id)/federatedIdentityCredentials" @{
        name        = $ficName
        issuer      = $Issuer
        subject     = $SpiffeId
        audiences   = @("api://AzureADTokenExchange")
        description = "SPIRE JWT-SVID of the on-prem claims agent workload (docs/spiffe-onprem.md)"
    } | Out-Null
    Write-Host "    created. Entra needs a few minutes before it accepts it (AADSTS70021 until then)." -ForegroundColor Green
}
Write-Host "    issuer  : $Issuer"
Write-Host "    subject : $SpiffeId"

# ---------------------------------------------------------------------------
# [4] Agent identity, created with the signed-in user's token (no blueprint credential involved)
# ---------------------------------------------------------------------------
Write-Host "`n[4] $AgentName" -ForegroundColor Cyan
$agent = Find-ByName "$graph/servicePrincipals" $AgentName
if ($agent) { Write-Host "    found: $($agent.id)" -ForegroundColor Green }
else {
    $agent = Invoke-WhenReplicated {
        Invoke-Graph POST "$graph/servicePrincipals/microsoft.graph.agentIdentity" @{
            displayName              = $AgentName
            agentIdentityBlueprintId = $blueprint.appId
            "sponsors@odata.bind"    = @("$graph/users/$($me.id)")
        }
    }
    Write-Host "    created: $($agent.id) (sponsor $($me.userPrincipalName))" -ForegroundColor Green
}
# An agent identity's object id is also its client id.
$agentClientId = if ($agent.PSObject.Properties["appId"] -and $agent.appId) { $agent.appId } else { $agent.id }

# ---------------------------------------------------------------------------
# [5] Claims.Analyze.All on the Claims API (and nothing else)
# ---------------------------------------------------------------------------
Write-Host "`n[5] Application permission on the Claims API" -ForegroundColor Cyan
$api = @((Invoke-Graph GET "$graph/servicePrincipals?`$filter=appId eq '$ClaimsApiAppId'&`$select=id,appRoles").value) | Select-Object -First 1
if (-not $api) { throw "No service principal for the Claims API ($ClaimsApiAppId). Run Configure-Entra.ps1 -TestAppRegs first." }
$role = $api.appRoles | Where-Object { $_.value -eq "Claims.Analyze.All" }
$assignments = @((Invoke-Graph GET "$graph/servicePrincipals/$($agent.id)/appRoleAssignments").value)
if ($assignments | Where-Object { $_.appRoleId -eq $role.id -and $_.resourceId -eq $api.id }) { Write-Host "    Claims.Analyze.All already assigned" -ForegroundColor Green }
else {
    Invoke-WhenReplicated { Invoke-Graph POST "$graph/servicePrincipals/$($agent.id)/appRoleAssignments" @{ principalId = $agent.id; resourceId = $api.id; appRoleId = $role.id } } | Out-Null
    Write-Host "    Claims.Analyze.All assigned" -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# [6] Posture and local config
# ---------------------------------------------------------------------------
Write-Host "`n[6] Posture of $BlueprintName" -ForegroundColor Cyan
Write-Host "    client secrets        : $secretCount"
Write-Host "    certificates          : $certCount"
Write-Host "    federated credentials : 1 ($ficName)"
Write-Host "    agent identities      : $AgentName -> Claims.Analyze.All"

if ($WriteConfig) {
    $values = @{
        TENANT_ID                = $TenantId
        BLUEPRINT_CLIENT_ID      = $blueprint.appId
        AGENT_IDENTITY_CLIENT_ID = $agentClientId
        CLAIMS_API_SCOPE         = "api://$ClaimsApiAppId/.default"
        EXPECTED_SPIFFE_ID       = $SpiffeId
    }
    if ($ClaimsApiUrl) { $values.CLAIMS_API_URL = $ClaimsApiUrl }
    Set-JsonConfig $workloadConfigPath $values
    Write-Host "`nWrote claims-agent-spiffe/config.json (ids only, git-ignored)." -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# [7] PDP registry for the hosted Claims API
# ---------------------------------------------------------------------------
if ($RegisterPdp) {
    Write-Host "`n[7] Gateway PDP registry" -ForegroundColor Cyan
    $table = Get-PdpTable $appsPath
    if (-not $table) { throw "GatewayMcp:StorageConnectionString is not set in appsettings.json: run Configure/Deploy-GatewayPoc.ps1 first." }
    Set-PdpEntity $table "blueprint" $blueprint.appId.ToLower() @{ displayName = $BlueprintName }
    Set-PdpEntity $table "agent" $agentClientId.ToLower() @{ displayName = $AgentName; blueprint = $blueprint.appId.ToLower(); autonomousLimit = $AutonomousLimit }
    Write-Host "    blueprint and agent registered, autonomous limit $AutonomousLimit" -ForegroundColor Green
    $gw = (Read-JsonWithComments $appsPath)["GatewayMcp"]
    if ((Test-ConfiguredId $gw["PdpUrl"]) -and (Test-ConfiguredId $gw["InternalKey"])) {
        try {
            Invoke-RestMethod -Method Post -Uri "$($gw["PdpUrl"].TrimEnd('/'))/admin/reload" -Headers @{ "x-pdp-key" = $gw["InternalKey"] } | Out-Null
            Write-Host "    PDP reloaded" -ForegroundColor Green
        } catch { Write-Host "    PDP reload failed ($($_.Exception.Message)); it re-reads the registry within 30 seconds." -ForegroundColor Yellow }
    }
}

if ($WriteConfig -or $RegisterPdp) {
    Write-Host "Next: .\Configure\Deploy-SpiffeLab.ps1 -Run" -ForegroundColor Yellow
}
