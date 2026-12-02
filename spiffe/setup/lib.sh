#!/bin/bash
# Shared helpers for the SPIFFE lab setup scripts. Sourced, not run.
# Expects the staged files under /opt/lab (put there by Configure/Deploy-SpiffeLab.ps1):
#   /opt/lab/spiffe/            this directory tree
#   /opt/lab/lab.env            TRUST_DOMAIN, ISSUER_URL, STORAGE_ACCOUNT, SPIRE_SERVER_IP
#                               (names only, nothing secret)
set -euo pipefail

LAB=/opt/lab
# shellcheck disable=SC1091
. "$LAB/spiffe/versions.env"
# shellcheck disable=SC1091
. "$LAB/lab.env"
export PATH="/opt/node/bin:$PATH"

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo bash $0)"; exit 1; }

# fetch_verified <url> <sha256> <dest>: download once, always verify.
fetch_verified() {
    mkdir -p "$(dirname "$3")"
    [ -f "$3" ] || curl -fsSL --retry 3 -o "$3" "$1"
    echo "$2  $3" | sha256sum -c --quiet - || { echo "checksum mismatch: $3"; rm -f "$3"; exit 1; }
}

# render_template <src> <dest>: replace @@NAME@@ tokens from the environment; fail if any is left.
render_template() {
    local out
    out=$(sed \
        -e "s|@@TRUST_DOMAIN@@|${TRUST_DOMAIN}|g" \
        -e "s|@@ISSUER_URL@@|${ISSUER_URL}|g" \
        -e "s|@@STORAGE_ACCOUNT@@|${STORAGE_ACCOUNT}|g" \
        -e "s|@@SPIRE_SERVER_IP@@|${SPIRE_SERVER_IP}|g" \
        -e "s|@@NODE_PATH@@|/opt/node-${NODE_VERSION}-linux-x64/bin/node|g" \
        "$1")
    if echo "$out" | grep -q '@@[A-Z0-9_]*@@'; then echo "unresolved token in $1"; exit 1; fi
    mkdir -p "$(dirname "$2")"
    printf '%s\n' "$out" > "$2"
}

install_spire() {
    fetch_verified "$SPIRE_URL" "$SPIRE_SHA256" "$LAB/dl/spire.tar.gz"
    mkdir -p /opt/spire/bin
    tar xzf "$LAB/dl/spire.tar.gz" -C "$LAB/dl"
    install -m 0755 "$LAB/dl/spire-$SPIRE_VERSION/bin/spire-server" "$LAB/dl/spire-$SPIRE_VERSION/bin/spire-agent" /opt/spire/bin/
}

# apt_install <package>...: install what is missing (Ubuntu archive packages only).
apt_install() {
    local missing=() p
    for p in "$@"; do dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p"); done
    [ ${#missing[@]} -eq 0 ] && return 0
    apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y "${missing[@]}" >/dev/null
}

install_node() {
    fetch_verified "$NODE_URL" "$NODE_SHA256" "$LAB/dl/node.tar.xz"
    local dir="/opt/node-$NODE_VERSION-linux-x64"
    [ -d "$dir" ] || tar xJf "$LAB/dl/node.tar.xz" -C /opt
    ln -sfn "$dir" /opt/node
}

ensure_system_user() { id "$1" >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin "$1"; }

# install_app <staged dir name> <dest>: copy a Node app (no node_modules) and install its dependencies.
install_app() {
    rm -rf "$2"; mkdir -p "$2"
    cp -r "$LAB/$1/." "$2/"
    (cd "$2" && npm ci --omit=dev --no-audit --no-fund >/dev/null)
    chown -R root:root "$2"; chmod -R a+rX,go-w "$2"
}

install_unit() { render_template "$LAB/spiffe/systemd/$1" "/etc/systemd/system/$1"; }
