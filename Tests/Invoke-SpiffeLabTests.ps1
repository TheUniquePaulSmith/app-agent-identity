#Requires -Version 7.0
<#
.SYNOPSIS
    Runs the checks and negative tests of the SPIFFE/SPIRE + TPM DevID lab (docs/spiffe-onprem.md,
    10G) against the deployed lab and prints PASS / FAIL per check.

.DESCRIPTION
    Needs the lab deployed (Configure/Deploy-SpiffeLab.ps1) and configured
    (Configure/Configure-SpiffeEntra.ps1 -WriteConfig -RegisterPdp). Reads
    Configure/spiffe-lab.local.json and the lab-only ssh config it points to.

      P1   the issuer serves the discovery document and RSA keys
      P2   every on-prem host is attested by its TPM-bound DevID (tpm_devid)
      P2b  the workload entry hangs off the node alias, not off a host
      P3.n the workload run on host n passes (analyze 200, archive 403 from the hosted Claims API)
           and prints no raw token
      P5   every host got the SAME SPIFFE ID: identity follows the workload, not the host
      P4.n host n has no managed identity (an Azure host's IMDS answers 400; a host outside Azure has no IMDS)
      N1.n another user gets no SVID
      N2.n the right user with another binary gets no SVID
      N3.n the right user and binary outside the systemd unit get no SVID
      N4   an SVID for a SPIFFE ID without a federated credential is refused by Entra
      N5   asking for an agent identity of another blueprint is refused by Entra
      N10  the relay cannot claim an identity: real TPM evidence sent to the CA under a name that is in
           no source of record is refused

    -IncludeDisruptive adds (a few minutes; everything is restored):
      N6   on the last Azure host: revoke its DevID and ban its agent: it can no longer attest, the
           other hosts still pass
      N7   on the last Azure host: change its spiffeRole tag in ARM (its source of record) and
           re-provision: it attests, but gets no claims identity
      N8   remove the agent from the PDP registry: the hosted Claims API refuses analyze
           (agent-must-be-registered). Needs GatewayMcp:* in appsettings.json.
      N9   take a host out of its source of record (a registered host's row marked revoked, or, with
           none, an Azure host's tag removed): the CA refuses to renew its DevID

.EXAMPLE
    .\Tests\Invoke-SpiffeLabTests.ps1 -IncludeDisruptive
#>
[CmdletBinding()]
param(
    # Agent identity of the OTHER blueprint for N5; defaults to appsettings.json AgentIdentity:ClientId.
    [string] $OtherBlueprintAgentId,
    [switch] $IncludeDisruptive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root    = Split-Path -Parent $PSScriptRoot
$labPath = Join-Path $root "Configure/spiffe-lab.local.json"
$deploy  = Join-Path $root "Configure/Deploy-SpiffeLab.ps1"
$appsPath = Join-Path $root "appsettings.json"
if (-not (Test-Path $labPath)) { throw "No Configure/spiffe-lab.local.json: deploy the lab first (Configure/Deploy-SpiffeLab.ps1)." }
$lab = Get-Content $labPath -Raw | ConvertFrom-Json
$sshConfig = $lab.sshConfig
$hosts = @($lab.hosts)
. (Join-Path $root "Configure/GatewayConfigFiles.ps1")
if (-not $OtherBlueprintAgentId) {
    $OtherBlueprintAgentId = (Read-JsonWithComments $appsPath)["AgentIdentity"]["ClientId"]
}

$results = [System.Collections.Generic.List[object]]::new()
function Add-Result([string] $Id, [string] $Check, [bool] $Passed, [string] $Detail) {
    $results.Add([pscustomobject]@{ Id = $Id; Check = $Check; Result = $(if ($Passed) { "PASS" } else { "FAIL" }); Detail = $Detail })
    Write-Host ("{0,-5} {1,-4} {2}" -f $Id, $(if ($Passed) { "PASS" } else { "FAIL" }), $Check) -ForegroundColor $(if ($Passed) { "Green" } else { "Red" })
    if ($Detail) { Write-Host "           $Detail" -ForegroundColor DarkGray }
}
# Ids are the reader's own; keep them out of pasted output anyway.
function Hide-Ids([string] $Text) { $Text -replace '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '<id>' }

# Runs a bash script as root on a lab VM (ONE SSH session per call). ssh exits 255 when it could not
# connect; some networks drop SSH for a few minutes after several connections, so retry those.
function Invoke-Remote([string] $Target, [string] $Script) {
    for ($i = 0; ; $i++) {
        $out = $Script | ssh -F $sshConfig -o ConnectTimeout=20 $Target "tr -d '\r' | sudo bash -s" 2>&1 | ForEach-Object { "$_" }
        if ($LASTEXITCODE -ne 255) { return ($out -join "`n") }
        if ($i -ge 20) { throw "Cannot reach $Target over SSH." }
        Write-Host "    (SSH to $Target not reachable, retrying in 30 s)" -ForegroundColor DarkGray
        Start-Sleep -Seconds 30
    }
}
# "##KEY value..." lines of a remote script, as a hashtable.
function Get-Marks([string] $Text) {
    $marks = @{}
    foreach ($m in [regex]::Matches($Text, '(?m)^##(\w+) ?(.*)$')) { $marks[$m.Groups[1].Value] = $m.Groups[2].Value.Trim() }
    return $marks
}
function Invoke-Deploy([hashtable] $Arguments) { & $deploy @Arguments -Confirm:$false *>&1 | Out-Null }
# The same, for a call that should fail: returns the error, or nothing if it succeeded.
function Invoke-DeployError([hashtable] $Arguments) {
    try { & $deploy @Arguments -Confirm:$false *>&1 | Out-Null; return "" } catch { return "$_" }
}
function Set-RoleTag([string] $HostName, [string] $Value) {
    $vm = "$($lab.namePrefix)-$HostName"
    if ($Value) { az vm update -g $lab.resourceGroup -n $vm --set "tags.spiffeRole=$Value" -o none }
    else { az vm update -g $lab.resourceGroup -n $vm --remove tags.spiffeRole -o none }
}
function Get-RoleTag([string] $HostName) { az vm show -g $lab.resourceGroup -n "$($lab.namePrefix)-$HostName" --query tags.spiffeRole -o tsv }

$preamble = @'
A=/opt/spire/bin/spire-agent; SS=/opt/spire/bin/spire-server
ASOCK=/run/spire/agent/public/api.sock; SSOCK=/run/spire/server/private/api.sock
AUD=api://AzureADTokenExchange
run_workload() { T=$(date +%s); timeout 90 systemctl start claims-agent-spiffe >/dev/null 2>&1; journalctl -u claims-agent-spiffe --since "@$T" -o cat --no-pager; }
'@
# A host whose agent just restarted syncs its entries every 5 s: give it 20 s before the run.
$settleScript = "sleep 20"
# One workload run on a host: result line, raw-token count, SPIFFE ID it got.
$runScript = $preamble + @'

OUT=$(run_workload)
echo "##RESULT $(echo "$OUT" | grep RESULT | head -1)"
echo "##TOKENS $(echo "$OUT" | grep -c -E 'eyJ[A-Za-z0-9_-]{20,}\.')"
echo "##SUB $(echo "$OUT" | grep -o 'spiffe://[^ "]*/agents/[a-z0-9-]*' | head -1)"
echo "##DENY $(echo "$OUT" | grep -i -m1 -E 'policy|reason|403' | cut -c1-200)"
'@
$alias = "spiffe://$($lab.trustDomain)/nodes/$(if ($lab.PSObject.Properties['role']) { $lab.role } else { 'claims-agent-hosts' })"

# --- P1: the issuer, from this machine ---------------------------------------------------------
try {
    $discovery = Invoke-RestMethod "$($lab.issuerUrl)/.well-known/openid-configuration"
    $raw = (Invoke-WebRequest "$($lab.issuerUrl)/keys").Content
    if ($raw -is [byte[]]) { $raw = [Text.Encoding]::UTF8.GetString($raw) }
    $keys = @(($raw | ConvertFrom-Json).keys)
    $ok = ($discovery.issuer -ceq $lab.issuerUrl) -and $keys.Count -gt 0 -and -not ($keys | Where-Object { $_.kty -ne "RSA" })
    Add-Result "P1" "issuer serves the discovery document and RSA keys" $ok "$($keys.Count) key(s) at $($lab.issuerUrl)/keys"
} catch { Add-Result "P1" "issuer serves the discovery document and RSA keys" $false "$_" }

# --- P2, P2b: on VM1 ---------------------------------------------------------------------------
$server = Invoke-Remote "poc-spire" ($preamble + @'

$SS agent list -socketPath $SSOCK
echo "##PARENT $($SS entry show -socketPath $SSOCK -spiffeID spiffe://__TD__/agents/claims-onprem | awk -F': ' '/^Parent ID/ {print $2; exit}')"
'@.Replace("__TD__", $lab.trustDomain))
$agentIds = @([regex]::Matches($server, 'spiffe://\S+/spire/agent/tpm_devid/[0-9a-f]{40}') | ForEach-Object Value | Select-Object -Unique)
Add-Result "P2" "every on-prem host is attested by its TPM DevID" ($agentIds.Count -ge $hosts.Count) "$($agentIds.Count) tpm_devid agent(s) for $($hosts.Count) host(s)"
$m = Get-Marks $server
Add-Result "P2b" "the workload entry hangs off the node alias, not a host" ($m["PARENT"] -eq $alias) "parent: $($m["PARENT"])"

# --- per host: P3, P4, N1, N2, N3 (N5 on the first host) ---------------------------------------
$subs = @()
for ($n = 1; $n -le $hosts.Count; $n++) {
    $h = $hosts[$n - 1]
    $script = $runScript + @'

echo "##P4 $(curl -s -o /dev/null -m 10 -w '%{http_code}' -H Metadata:true 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/')"
echo "##N1 $(sudo -u nobody $A api fetch jwt -audience $AUD -socketPath $ASOCK -timeout 5s 2>&1 | head -1)"
echo "##N2 $(sudo -u svc-claims-agent $A api fetch jwt -audience $AUD -socketPath $ASOCK -timeout 5s 2>&1 | head -1)"
echo "##N3 $(cd /opt/claims-agent-spiffe && sudo -u svc-claims-agent env SPIFFE_ENDPOINT_SOCKET=unix://$ASOCK /opt/node/bin/node agent.mjs 2>&1 | grep -i -m1 'no identity' | cut -c1-120)"
'@
    if ($n -eq 1) {
        $script += @'

D=/run/systemd/system/claims-agent-spiffe.service.d; mkdir -p $D
printf '[Service]\nExecStart=\nExecStart=/opt/node/bin/node /opt/claims-agent-spiffe/agent.mjs --fmi-path __OTHER__\n' > $D/n5.conf
systemctl daemon-reload; OUT=$(run_workload); rm -rf $D; systemctl daemon-reload
echo "##N5 $(echo "$OUT" | grep -E 'FAILED|error_codes' | tr '\n' ' ' | cut -c1-260)"
'@.Replace("__OTHER__", $OtherBlueprintAgentId)
    }
    $m = Get-Marks (Invoke-Remote $h.target $script)
    $subs += $m["SUB"]
    Add-Result "P3.$n" "$($h.name): workload run passes against the hosted Claims API, no raw token" (($m["RESULT"] -match 'RESULT: PASS') -and $m["TOKENS"] -eq "0") "$($m["RESULT"]) $($m["DENY"])"
    $external = $h.PSObject.Properties['external'] -and $h.external
    Add-Result "P4.$n" "$($h.name): no managed identity ($(if ($external) { 'no IMDS outside Azure' } else { 'IMDS answers 400' }))" ($m["P4"] -eq "400" -or ($external -and $m["P4"] -eq "000")) "HTTP $($m["P4"])"
    Add-Result "N1.$n" "$($h.name): another user gets no SVID" ($m["N1"] -match 'no identity issued') $m["N1"]
    Add-Result "N2.$n" "$($h.name): right user, another binary: no SVID" ($m["N2"] -match 'no identity issued') $m["N2"]
    Add-Result "N3.$n" "$($h.name): right user and binary, outside the systemd unit: no SVID" ($m["N3"] -match 'no identity issued') $m["N3"]
    if ($n -eq 1) {
        $n5 = Hide-Ids $m["N5"]
        if ($m["N5"] -match '700016') { $n5 = "AgentIdentity:ClientId does not exist in this tenant (AADSTS700016): run Configure\Configure-Entra.ps1 -TestAgents, or pass -OtherBlueprintAgentId" }
        Add-Result "N5" "agent identity of another blueprint is refused by Entra (token request 2)" ($m["N5"] -match 'Token request 2.*FAILED' -and $m["N5"] -match '7002134') $n5
    }
}
$distinct = @($subs | Where-Object { $_ } | Select-Object -Unique)
Add-Result "P5" "every host got the same workload identity" ($distinct.Count -eq 1 -and @($subs | Where-Object { $_ }).Count -eq $hosts.Count) ($distinct -join ", ")

# --- N10: the relay carries evidence, not ownership --------------------------------------------
# Genuine TPM evidence from the first host, presented to the CA under a name no source of record has.
$req = Invoke-Remote $hosts[0].target "bash /opt/lab/spiffe/setup/devid-host.sh request >/dev/null && base64 -w0 /var/lib/devid-provisioning/request.tgz; echo"
$n10 = Invoke-Remote "poc-ca" "echo '$($req.Trim())' | base64 -d > /tmp/n10.tgz; bash /opt/lab/spiffe/setup/devid-ca.sh challenge /tmp/n10.tgz not-in-any-record 2>&1 | tail -1; rm -f /tmp/n10.tgz"
Add-Result "N10" "evidence relayed under a name in no source of record is refused by the CA" ($n10 -match 'REFUSED: .*not in the source of record') $n10.Trim()

# --- N4: a SPIFFE ID that has no federated credential ------------------------------------------
# A second registration entry under the same node alias, for user nobody. SPIRE issues its SVID;
# Entra must not accept it.
$unfederated = "spiffe://$($lab.trustDomain)/agents/not-federated"
Invoke-Remote "poc-spire" ($preamble + "`n" + "`$SS entry create -socketPath `$SSOCK -parentID '$alias' -spiffeID '$unfederated' -selector unix:user:nobody >/dev/null 2>&1; echo created") | Out-Null
try {
    $n4 = Invoke-Remote $hosts[0].target ($preamble + @'

for i in $(seq 1 12); do
  OUT=$(sudo -u nobody $A api fetch jwt -audience $AUD -spiffeID __SPIFFE__ -socketPath $ASOCK -timeout 5s 2>&1)
  echo "$OUT" | grep -q '^token' && break; sleep 5
done
SVID=$(echo "$OUT" | awk 'f{print $1; exit} /^token/{f=1}')
if [ -z "$SVID" ]; then echo "##N4SVID none"; exit 0; fi
echo "##N4SVID issued"
CFG=/opt/claims-agent-spiffe/config.json
V() { python3 -c "import json,sys; print(json.load(open('$CFG'))[sys.argv[1]])" "$1"; }
R=$(curl -s -m 30 -X POST "https://login.microsoftonline.com/$(V TENANT_ID)/oauth2/v2.0/token" \
  --data-urlencode "client_id=$(V BLUEPRINT_CLIENT_ID)" --data-urlencode "scope=api://AzureADTokenExchange/.default" \
  --data-urlencode "fmi_path=$(V AGENT_IDENTITY_CLIENT_ID)" --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" --data-urlencode "client_assertion=$SVID")
echo "##N4 $(echo "$R" | python3 -c "import json,sys; d=json.load(sys.stdin); print('token issued' if d.get('access_token') else 'refused: %s %s' % (d.get('error'), d.get('error_codes')))")"
'@.Replace("__SPIFFE__", $unfederated))
    $m = Get-Marks $n4
    Add-Result "N4" "SVID without a federated credential is refused by Entra (token request 1)" ($m["N4SVID"] -eq "issued" -and $m["N4"] -match '^refused') "SPIRE: SVID $($m["N4SVID"]); Entra: $($m["N4"])"
}
finally {
    Invoke-Remote "poc-spire" ($preamble + "`n" + "ID=`$(`$SS entry show -socketPath `$SSOCK -spiffeID '$unfederated' | awk '/^Entry ID/ {print `$4; exit}'); [ -z `"`$ID`" ] || `$SS entry delete -socketPath `$SSOCK -entryID `$ID >/dev/null") | Out-Null
}

# --- Disruptive: N6 revoke, N7 role from the source of record, N8 PDP registry, N9 no record ----
if ($IncludeDisruptive) {
    # N6 and N7 run on the last Azure host (its role is an ARM tag); N9 prefers a registered host.
    $h = @($hosts | Where-Object { -not ($_.PSObject.Properties['external'] -and $_.external) })[-1]
    $last = $h.name
    $check = $preamble + @'

echo "##HEALTH $($A healthcheck -socketPath $ASOCK 2>&1 | head -1)"
echo "##FETCH $(sudo -u svc-claims-agent $A api fetch jwt -audience $AUD -socketPath $ASOCK -timeout 5s 2>&1 | head -1)"
OUT=$(run_workload); echo "##RUN $(echo "$OUT" | grep -c 'RESULT: PASS')"
'@
    # N6: revoke
    Invoke-Deploy @{ RevokeHost = $last }
    try {
        $m = Get-Marks (Invoke-Remote $h.target ("systemctl start spire-agent; sleep 20`n" + $check))
        $other = if ($last -gt 1) { Get-Marks (Invoke-Remote $hosts[0].target $runScript) } else { @{ RESULT = "RESULT: PASS (single host)" } }
        Add-Result "N6" "$($h.name) revoked: no attestation, no SVID; other hosts unaffected" ($m["HEALTH"] -notmatch 'is healthy' -and $m["RUN"] -eq "0" -and $other["RESULT"] -match 'RESULT: PASS') "$($h.name): $($m["HEALTH"]); $($hosts[0].name): $($other["RESULT"])"
    }
    finally {
        Invoke-Deploy @{ ProvisionHost = $last }
        $m = Get-Marks (Invoke-Remote $h.target ($settleScript + "`n" + $runScript))
        Add-Result "N6r" "$($h.name) provisioned again: workload run passes" ($m["RESULT"] -match 'RESULT: PASS') $m["RESULT"]
    }

    # N7: right TPM, right CA, another role, set where roles live: the VM's tag in ARM.
    $role = Get-RoleTag $last
    Set-RoleTag $last "billing-hosts"
    try {
        Invoke-Deploy @{ ProvisionHost = $last }
        $m = Get-Marks (Invoke-Remote $h.target $check)
        Add-Result "N7" "$($h.name) tagged billing-hosts in ARM: attested, but no claims identity" ($m["HEALTH"] -match 'is healthy' -and $m["FETCH"] -match 'no identity issued' -and $m["RUN"] -eq "0") "$($m["HEALTH"]); $($m["FETCH"])"
    }
    finally {
        Set-RoleTag $last $role
        Invoke-Deploy @{ ProvisionHost = $last }
        $m = Get-Marks (Invoke-Remote $h.target ($settleScript + "`n" + $runScript))
        Add-Result "N7r" "$($h.name) back to claims-agent-hosts: workload run passes" ($m["RESULT"] -match 'RESULT: PASS') $m["RESULT"]
    }

    # N8: the PDP still decides. Remove the agent's registry row; the hosted API must refuse.
    $table = Get-PdpTable $appsPath
    $config = Get-Content (Join-Path $root "claims-agent-spiffe/config.json") -Raw | ConvertFrom-Json
    if ($table) {
        $agentId = $config.AGENT_IDENTITY_CLIENT_ID.ToLower()
        $row = Get-PdpEntity $table "agent" $agentId
        $gw = (Read-JsonWithComments $appsPath)["GatewayMcp"]
        $reload = { try { Invoke-RestMethod -Method Post -Uri "$($gw["PdpUrl"].TrimEnd('/'))/admin/reload" -Headers @{ "x-pdp-key" = $gw["InternalKey"] } | Out-Null } catch { Start-Sleep -Seconds 35 } }
        Remove-PdpEntity $table "agent" $agentId | Out-Null; & $reload
        try {
            $m = Get-Marks (Invoke-Remote $hosts[0].target $runScript)
            Add-Result "N8" "agent removed from the PDP registry: hosted Claims API refuses analyze" ($m["RESULT"] -notmatch 'RESULT: PASS' -and "$($m["RESULT"]) $($m["DENY"])" -match '403|registered') "$($m["RESULT"]) $($m["DENY"])"
        }
        finally {
            if ($row) {
                Set-PdpEntity $table "agent" $agentId @{ displayName = $row.displayName; blueprint = $row.blueprint; autonomousLimit = [int] $row.autonomousLimit } | Out-Null
                & $reload
            }
        }
    }
    else { Add-Result "N8" "agent removed from the PDP registry: hosted Claims API refuses analyze" $false "skipped: GatewayMcp:StorageConnectionString not set" }

    # N9: out of the source of record, so no renewal. Its current DevID is untouched (a refused
    # request never replaces it); in production it lapses at expiry, or is banned at once (N6).
    $registered = @($hosts | Where-Object { $_.PSObject.Properties['external'] -and $_.external })
    if ($registered -and $lab.PSObject.Properties['registryAccount'] -and $lab.registryAccount) {
        $r = $registered[0].name
        $entity = @("--account-name", $lab.registryAccount, "--table-name", $lab.registryTable, "--auth-mode", "login", "-o", "none")
        az storage entity merge @entity --entity PartitionKey=registered RowKey=$r status=revoked
        try {
            $err = Invoke-DeployError @{ ProvisionHost = $r }
            Add-Result "N9" "$r marked revoked in the host registry: the CA refuses its DevID" ($err -match 'REFUSED: .*revoked') (Hide-Ids $err)
        }
        finally { az storage entity merge @entity --entity PartitionKey=registered RowKey=$r status=active }
    }
    else {
        Set-RoleTag $last ""
        try {
            $err = Invoke-DeployError @{ ProvisionHost = $last }
            Add-Result "N9" "$last without a spiffeRole tag: the CA refuses its DevID" ($err -match 'REFUSED: .*spiffeRole') (Hide-Ids $err)
        }
        finally { Set-RoleTag $last $role }
    }
}

$failed = @($results | Where-Object Result -eq "FAIL")
Write-Host ("`n{0} passed, {1} failed" -f ($results.Count - $failed.Count), $failed.Count) -ForegroundColor $(if ($failed) { "Red" } else { "Green" })
if ($failed) { exit 1 }
