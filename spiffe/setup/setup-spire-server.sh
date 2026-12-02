#!/bin/bash
# VM1: SPIRE server (private, its own CA), DevID node attestor, JWKS publisher.
# Run by Configure/Deploy-SpiffeLab.ps1 as: sudo bash /opt/lab/spiffe/setup/setup-spire-server.sh
# Needs /opt/lab/devid-ca.pem and /opt/lab/ek-ca.pem: the CA VM's public certificates (setup-ca.sh),
# which the deploy script copies here first.
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

for f in devid-ca.pem ek-ca.pem; do [ -s "$LAB/$f" ] || { echo "missing $LAB/$f (run setup-ca.sh on the CA VM first)"; exit 1; }; done

install_spire
apt_install jq
ensure_system_user spire

install -d -m 0750 -o root -g spire /etc/spire/server
# The two CAs this server trusts for node attestation: public certificates only.
install -m 0644 "$LAB/devid-ca.pem" /etc/spire/server/devid-ca.pem
install -m 0644 "$LAB/ek-ca.pem" /etc/spire/server/ek-ca.pem
render_template "$LAB/spiffe/conf/server.conf.tmpl" /etc/spire/server/server.conf
chown root:spire /etc/spire/server/server.conf; chmod 0640 /etc/spire/server/server.conf

install_unit spire-server.service
systemctl daemon-reload
systemctl enable spire-server >/dev/null 2>&1
systemctl restart spire-server

SOCK=/run/spire/server/private/api.sock
for _ in $(seq 1 30); do /opt/spire/bin/spire-server healthcheck -socketPath $SOCK >/dev/null 2>&1 && break; sleep 2; done
/opt/spire/bin/spire-server healthcheck -socketPath $SOCK || { journalctl -u spire-server -n 20 --no-pager; exit 1; }

# The trust bundle agents bootstrap with (public certificates only).
/opt/spire/bin/spire-server bundle show -socketPath $SOCK -format pem > "$LAB/bootstrap.crt"
chmod 0644 "$LAB/bootstrap.crt"
echo "spire-server ready: trust domain $TRUST_DOMAIN, issuer $ISSUER_URL"
