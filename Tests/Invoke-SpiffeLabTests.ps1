#Requires -Version 7.0
<#
.SYNOPSIS
    Runs the checks and negative tests of the SPIFFE/SPIRE + TPM lab (docs/spiffe-onprem.md, 10G)
    against the deployed lab and prints PASS / FAIL per check.

.DESCRIPTION
    Needs the lab deployed (Configure/Deploy-SpiffeLab.ps1) and configured
    (Configure/Configure-SpiffeEntra.ps1 -WriteConfig). Reads Configure/spiffe-lab.local.json and
    the lab-only ssh config it points to. Nothing is changed in Entra.

      P1  the issuer serves the discovery document and RSA keys
      P2  the on-prem host is attested by its TPM
      P3  the workload run passes (analyze 200, archive 403) and prints no raw token
      P4  the on-prem host has no managed identity
      N1  another uid gets no SVID
      N2  the right uid with another binary gets no SVID
      N3  the right uid and binary outside the systemd unit get no SVID
      N4  an SVID for a SPIFFE ID without a federated credential is refused by Entra
      N5  asking for an agent identity of another blueprint is refused by Entra

    -IncludeDisruptive adds N6: un-enroll the host's TPM, show that attestation is refused, then
    enroll it again and re-run the workload. It interrupts the lab for about two minutes.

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
if (-not (Test-Path $labPath)) { throw "No Configure/spiffe-lab.local.json: deploy the lab first (Configure/Deploy-SpiffeLab.ps1)." }
$lab = Get-Content $labPath -Raw | ConvertFrom-Json
$sshConfig = $lab.sshConfig
if (-not $OtherBlueprintAgentId) {
    $OtherBlueprintAgentId = (Get-Content (Join-Path $root "appsettings.json") -Raw | ConvertFrom-Json).AgentIdentity.ClientId
}

$results = [System.Collections.Generic.List[object]]::new()
function Add-Result([string] $Id, [string] $Check, [bool] $Passed, [string] $Detail) {
    $results.Add([pscustomobject]@{ Id = $Id; Check = $Check; Result = $(if ($Passed) { "PASS" } else { "FAIL" }); Detail = $Detail })
    Write-Host ("{0,-3} {1,-4} {2}" -f $Id, $(if ($Passed) { "PASS" } else { "FAIL" }), $Check) -ForegroundColor $(if ($Passed) { "Green" } else { "Red" })
    if ($Detail) { Write-Host "         $Detail" -ForegroundColor DarkGray }
}
# Ids are the reader's own; keep them out of pasted output anyway.
function Hide-Ids([string] $Text) { $Text -replace '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '<id>' }

# Runs a bash script as root on a lab VM (one SSH connection per call). ssh exits 255 when it could
# not connect; some networks drop SSH for a few minutes after several connections, so retry those.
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

$preamble = @'
A=/opt/spire/bin/spire-agent; SS=/opt/spire/bin/spire-server
ASOCK=/run/spire/agent/public/api.sock; SSOCK=/run/spire/server/private/api.sock
AUD=api://AzureADTokenExchange
run_workload() { T=$(date +%s); timeout 90 systemctl start claims-agent-spiffe >/dev/null 2>&1; journalctl -u claims-agent-spiffe --since "@$T" -o cat --no-pager; }
'@

# --- P1: the issuer, from this machine ---------------------------------------------------------
try {
    $discovery = Invoke-RestMethod "$($lab.issuerUrl)/.well-known/openid-configuration"
    $raw = (Invoke-WebRequest "$($lab.issuerUrl)/keys").Content
    if ($raw -is [byte[]]) { $raw = [Text.Encoding]::UTF8.GetString($raw) }
    $keys = @(($raw | ConvertFrom-Json).keys)
    $ok = ($discovery.issuer -ceq $lab.issuerUrl) -and $keys.Count -gt 0 -and -not ($keys | Where-Object { $_.kty -ne "RSA" })
    Add-Result "P1" "issuer serves the discovery document and RSA keys" $ok "$($keys.Count) key(s) at $($lab.issuerUrl)/keys"
} catch { Add-Result "P1" "issuer serves the discovery document and RSA keys" $false "$_" }

# --- P2: TPM attestation, on VM1 ---------------------------------------------------------------
$agents = Invoke-Remote "poc-spire" ($preamble + "`n" + '$SS agent list -socketPath $SSOCK')
$agentId = [regex]::Match($agents, 'spiffe://\S+/spire/agent/tpm/[0-9a-f]{64}').Value
Add-Result "P2" "on-prem host is attested by its TPM" ([bool]$agentId -and $agents -match 'Attestation type\s*:\s*tpm') $agentId

# --- P3, P4, N1, N2, N3, N5: on the on-prem host -----------------------------------------------
$onprem = Invoke-Remote "poc-onprem" ($preamble + @'

OUT=$(run_workload)
echo "##P3 $(echo "$OUT" | grep RESULT | head -1)"
echo "##P3TOKENS $(echo "$OUT" | grep -c -E 'eyJ[A-Za-z0-9_-]{20,}\.')"
echo "##P4 $(curl -s -o /dev/null -m 10 -w '%{http_code}' -H Metadata:true 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/')"
echo "##N1 $(sudo -u nobody $A api fetch jwt -audience $AUD -socketPath $ASOCK -timeout 5s 2>&1 | head -1)"
echo "##N2 $(sudo -u svc-claims-agent $A api fetch jwt -audience $AUD -socketPath $ASOCK -timeout 5s 2>&1 | head -1)"
echo "##N3 $(cd /opt/claims-agent-spiffe && sudo -u svc-claims-agent env SPIFFE_ENDPOINT_SOCKET=unix://$ASOCK /opt/node/bin/node agent.mjs 2>&1 | grep -i -m1 'no identity' | cut -c1-120)"
D=/run/systemd/system/claims-agent-spiffe.service.d; mkdir -p $D
printf '[Service]\nExecStart=\nExecStart=/opt/node/bin/node /opt/claims-agent-spiffe/agent.mjs --fmi-path __OTHER__\n' > $D/n5.conf
systemctl daemon-reload; OUT=$(run_workload); rm -rf $D; systemctl daemon-reload
echo "##N5 $(echo "$OUT" | grep -E 'FAILED|error_codes' | tr '\n' ' ' | cut -c1-260)"
'@.Replace("__OTHER__", $OtherBlueprintAgentId))
$m = Get-Marks $onprem
Add-Result "P3" "workload run: analyze 200, archive 403, no raw token printed" (($m["P3"] -match 'RESULT: PASS') -and $m["P3TOKENS"] -eq "0") $m["P3"]
Add-Result "P4" "on-prem host has no managed identity (IMDS answers 400)" ($m["P4"] -eq "400") "HTTP $($m["P4"])"
Add-Result "N1" "another uid gets no SVID" ($m["N1"] -match 'no identity issued') $m["N1"]
Add-Result "N2" "right uid, another binary: no SVID" ($m["N2"] -match 'no identity issued') $m["N2"]
Add-Result "N3" "right uid and binary, outside the systemd unit: no SVID" ($m["N3"] -match 'no identity issued') $m["N3"]
Add-Result "N5" "agent identity of another blueprint is refused by Entra (token request 2)" ($m["N5"] -match 'Token request 2.*FAILED' -and $m["N5"] -match '7002134') (Hide-Ids $m["N5"])

# --- N4: a SPIFFE ID that has no federated credential ------------------------------------------
# A second registration entry for uid nobody; SPIRE issues its SVID, Entra must not accept it.
$unfederated = "spiffe://$($lab.trustDomain)/agents/not-federated"
if ($agentId) {
    Invoke-Remote "poc-spire" ($preamble + "`n" + "`$SS entry create -socketPath `$SSOCK -parentID '$agentId' -spiffeID '$unfederated' -selector unix:uid:65534 >/dev/null 2>&1; echo created") | Out-Null
    try {
        $n4 = Invoke-Remote "poc-onprem" ($preamble + @'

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
}
else { Add-Result "N4" "SVID without a federated credential is refused by Entra" $false "skipped: no attested agent (P2)" }

# --- N6 (disruptive): un-enroll the TPM, then restore ------------------------------------------
if ($IncludeDisruptive -and $agentId) {
    $identity = (Invoke-Remote "poc-onprem" "bash /opt/lab/spiffe/setup/setup-onprem-host.sh --print-identity").Trim().Split("`n")[-1].Trim()
    $ekHash = $identity.Split(" ")[0]
    if ($ekHash -notmatch '^[0-9a-f]{64}$') { throw "Could not read the on-prem host's identity: '$identity'" }
    Invoke-Remote "poc-spire" "bash /opt/lab/spiffe/setup/enroll-node.sh unenroll $ekHash" | Out-Null
    try {
        $n6 = Invoke-Remote "poc-onprem" ($preamble + @'

systemctl restart spire-agent; sleep 20
echo "##N6HEALTH $($A healthcheck -socketPath $ASOCK 2>&1 | head -1)"
echo "##N6LOG $(journalctl -u spire-agent --since '-25s' --no-pager -o cat | grep -i -E 'attest|denied|permission' | tail -1 | cut -c1-220)"
echo "##N6RUN $(run_workload | grep -c 'RESULT: PASS')"
'@)
        $m = Get-Marks $n6
        Add-Result "N6" "un-enrolled TPM: attestation refused, no SVIDs" ($m["N6HEALTH"] -notmatch 'is healthy' -and $m["N6RUN"] -eq "0") $m["N6LOG"]
    }
    finally {
        Invoke-Remote "poc-spire" "bash /opt/lab/spiffe/setup/enroll-node.sh enroll $identity" | Out-Null
        $restored = Invoke-Remote "poc-onprem" ($preamble + @'

bash /opt/lab/spiffe/setup/setup-onprem-host.sh --start >/dev/null 2>&1
for i in $(seq 1 12); do OUT=$(run_workload); echo "$OUT" | grep -q 'RESULT: PASS' && break; sleep 10; done
echo "##RESTORED $(echo "$OUT" | grep RESULT | head -1)"
'@)
        $m = Get-Marks $restored
        Add-Result "N6r" "TPM enrolled again: workload run passes" ($m["RESTORED"] -match 'RESULT: PASS') $m["RESTORED"]
    }
}

$failed = @($results | Where-Object Result -eq "FAIL")
Write-Host ("`n{0} passed, {1} failed" -f ($results.Count - $failed.Count), $failed.Count) -ForegroundColor $(if ($failed) { "Red" } else { "Green" })
if ($failed) { exit 1 }
