#!/bin/bash
# VM2, the "on-prem" host: SPIRE agent attested by this machine's TPM, plus the agent workload.
# Run by Configure/Deploy-SpiffeLab.ps1 as: sudo bash /opt/lab/spiffe/setup/setup-onprem-host.sh [mode]
#   (no mode)          install everything, start nothing
#   --print-identity   print "<EK public key hash> <workload uid> <node executable path>" for enroll-node.sh
#   --start            start the SPIRE agent (needs /opt/lab/bootstrap.crt from VM1 and the EK hash enrolled)
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

case "${1:-install}" in
--print-identity)
    echo "$(/opt/spire/plugins/get_tpm_pubhash | tail -1) $(id -u svc-claims-agent) $(readlink -f /opt/node/bin/node)"
    ;;
--start)
    install -d -m 0755 /etc/spire/agent
    install -m 0644 "$LAB/bootstrap.crt" /etc/spire/agent/bootstrap.crt
    systemctl enable spire-agent >/dev/null 2>&1
    systemctl restart spire-agent
    SOCK=/run/spire/agent/public/api.sock
    for _ in $(seq 1 30); do /opt/spire/bin/spire-agent healthcheck -socketPath $SOCK >/dev/null 2>&1 && break; sleep 2; done
    /opt/spire/bin/spire-agent healthcheck -socketPath $SOCK || { journalctl -u spire-agent -n 20 --no-pager; exit 1; }
    ;;
install)
    install_spire
    install_tpm_binary "$TPM_AGENT_TGZ" "$TPM_AGENT_SHA256" tpm_attestor_agent
    install_tpm_binary "$TPM_PUBHASH_TGZ" "$TPM_PUBHASH_SHA256" get_tpm_pubhash
    install_node
    ensure_system_user svc-claims-agent

    TPM_AGENT_PLUGIN_SHA256=$(sha256sum /opt/spire/plugins/tpm_attestor_agent | cut -d' ' -f1)
    render_template "$LAB/spiffe/conf/agent.conf.tmpl" /etc/spire/agent/agent.conf

    # Root-owned and read-only for the workload user: the identity is the uid, the node binary and the unit.
    install_app claims-agent-spiffe /opt/claims-agent-spiffe

    install_unit spire-agent.service
    install_unit claims-agent-spiffe.service
    systemctl daemon-reload
    echo "on-prem host installed"
    ;;
*) echo "unknown mode $1"; exit 1 ;;
esac
