#!/bin/bash
# VM1: SPIRE server (private, its own CA), TPM node attestor, JWKS publisher, mock Claims API.
# Run by Configure/Deploy-SpiffeLab.ps1 as: sudo bash /opt/lab/spiffe/setup/setup-spire-server.sh
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

install_spire
install_tpm_binary "$TPM_SERVER_TGZ" "$TPM_SERVER_SHA256" tpm_attestor_server
install_node

ensure_system_user spire
ensure_system_user svc-claims-api

# The TPM allowlist: one empty file per enrolled endorsement key hash (see enroll-node.sh).
install -d -m 0750 -o root -g spire /etc/spire/server /etc/spire/server/tpm-ek-hashes

TPM_SERVER_PLUGIN_SHA256=$(sha256sum /opt/spire/plugins/tpm_attestor_server | cut -d' ' -f1)
render_template "$LAB/spiffe/conf/server.conf.tmpl" /etc/spire/server/server.conf
chown root:spire /etc/spire/server/server.conf; chmod 0640 /etc/spire/server/server.conf

install_app claims-api /opt/claims-api

install_unit spire-server.service
install_unit claims-api.service
systemctl daemon-reload
systemctl enable spire-server claims-api >/dev/null 2>&1
systemctl restart spire-server claims-api

SOCK=/run/spire/server/private/api.sock
for _ in $(seq 1 30); do /opt/spire/bin/spire-server healthcheck -socketPath $SOCK >/dev/null 2>&1 && break; sleep 2; done
/opt/spire/bin/spire-server healthcheck -socketPath $SOCK || { journalctl -u spire-server -n 20 --no-pager; exit 1; }

# The trust bundle agents bootstrap with (public certificates only).
/opt/spire/bin/spire-server bundle show -socketPath $SOCK -format pem > "$LAB/bootstrap.crt"
chmod 0644 "$LAB/bootstrap.crt"
echo "spire-server ready: trust domain $TRUST_DOMAIN, issuer $ISSUER_URL"
