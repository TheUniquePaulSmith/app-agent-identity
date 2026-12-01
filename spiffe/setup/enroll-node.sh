#!/bin/bash
# VM1: enroll or un-enroll an on-prem node and its workload.
#   sudo bash enroll-node.sh enroll   <EK public key hash> <workload uid> <node executable path>
#   sudo bash enroll-node.sh unenroll <EK public key hash>
# enroll   = allow that TPM to attest (allowlist file) + registration entry for the workload.
# unenroll = remove both and evict the agent, so the node can no longer obtain SVIDs.
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

SOCK=/run/spire/server/private/api.sock
SS="/opt/spire/bin/spire-server"
HASHES=/etc/spire/server/tpm-ek-hashes
WORKLOAD_ID="spiffe://$TRUST_DOMAIN/agents/claims-onprem"

EK="${2:-}"
case "$EK" in "" | *[!0-9a-f]*) echo "EK hash must be lowercase hex"; exit 1 ;; esac
AGENT_ID="spiffe://$TRUST_DOMAIN/spire/agent/tpm/$EK"

entry_id() { $SS entry show -socketPath $SOCK -spiffeID "$WORKLOAD_ID" 2>/dev/null | awk '/^Entry ID/ {print $4; exit}'; }

case "${1:-}" in
enroll)
    [ -n "${3:-}" ] && [ -n "${4:-}" ] || { echo "usage: enroll <ek-hash> <uid> <node-path>"; exit 1; }
    install -m 0640 -o root -g spire /dev/null "$HASHES/$EK"
    if [ -z "$(entry_id)" ]; then
        # The workload is: this uid, running this node binary, inside this systemd unit, on this TPM.
        $SS entry create -socketPath $SOCK \
            -parentID "$AGENT_ID" -spiffeID "$WORKLOAD_ID" \
            -selector "unix:uid:$3" -selector "unix:path:$4" \
            -selector "systemd:id:claims-agent-spiffe.service" \
            -jwtSVIDTTL 300 -x509SVIDTTL 3600 >/dev/null
    fi
    echo "enrolled $AGENT_ID -> $WORKLOAD_ID"
    ;;
unenroll)
    rm -f "$HASHES/$EK"
    ID=$(entry_id); [ -z "$ID" ] || $SS entry delete -socketPath $SOCK -entryID "$ID" >/dev/null
    $SS agent evict -socketPath $SOCK -spiffeID "$AGENT_ID" >/dev/null 2>&1 || true
    echo "unenrolled $AGENT_ID"
    ;;
*) echo "usage: enroll-node.sh enroll|unenroll ..."; exit 1 ;;
esac
