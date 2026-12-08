#!/bin/bash
# An "on-prem" host: SPIRE agent attested by this machine's TPM-bound DevID, plus the agent workload.
# Run by Configure/Deploy-SpiffeLab.ps1 as: sudo bash /opt/lab/spiffe/setup/setup-onprem-host.sh [mode]
#   (no mode)   install everything, start nothing
#   --start     start (or restart) the SPIRE agent. Needs /opt/lab/bootstrap.crt from VM1 and a DevID
#               installed by devid-host.sh.
#   --show      the DevID certificate and the agent's health
# Every host is installed the same way: the same user name, binary path and unit, so one registration
# entry covers them all.
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

SOCK=/run/spire/agent/public/api.sock
case "${1:-install}" in
--start)
    install -d -m 0755 /etc/spire/agent
    install -m 0644 "$LAB/bootstrap.crt" /etc/spire/agent/bootstrap.crt
    # A new DevID means a new agent identity: start from a clean agent state.
    rm -rf /var/lib/spire/agent/*
    systemctl enable spire-agent >/dev/null 2>&1
    systemctl restart spire-agent
    for _ in $(seq 1 30); do /opt/spire/bin/spire-agent healthcheck -socketPath $SOCK >/dev/null 2>&1 && break; sleep 2; done
    /opt/spire/bin/spire-agent healthcheck -socketPath $SOCK || { journalctl -u spire-agent -n 20 --no-pager; exit 1; }
    ;;
--show)
    bash "$LAB/spiffe/setup/devid-host.sh" show
    /opt/spire/bin/spire-agent healthcheck -socketPath $SOCK 2>&1 | tail -1 || true
    ;;
install)
    install_spire
    apt_install tpm2-tools
    install_node
    ensure_system_user svc-claims-agent

    # A TPM whose EK certificate index belongs to the platform (Hyper-V): the agent sends the lab EK
    # CA's certificate from a file instead (devid-host.sh install writes it), which needs
    # endorsement_cert_path and so the agent built with it.
    EK_CERT_LINE=""
    if ek_index_is_platform; then
        install_spire_agent_ekcert
        EK_CERT_LINE='endorsement_cert_path = "/etc/spire/agent/devid/ek.crt.pem"'
    fi
    render_template "$LAB/spiffe/conf/agent.conf.tmpl" /etc/spire/agent/agent.conf

    # Root-owned and read-only for the workload user: the identity is the user, the node binary and the unit.
    install_app claims-agent-spiffe /opt/claims-agent-spiffe

    install_unit spire-agent.service
    install_unit claims-agent-spiffe.service
    systemctl daemon-reload
    echo "on-prem host installed"
    ;;
*) echo "unknown mode $1"; exit 1 ;;
esac
