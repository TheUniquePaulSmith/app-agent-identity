#!/bin/bash
# The "ca" VM: two small CAs (openssl) and the tools to check TPM evidence. Idempotent: existing CA
# keys are kept, so re-running setup does not invalidate issued certificates.
#   /etc/devid-ca/devid/   "POC DevID CA"   signs host DevID certificates  -> SPIRE devid_ca_path
#   /etc/devid-ca/ek/      "POC vTPM EK CA" signs vTPM EK certificates     -> SPIRE endorsement_ca_path
#   /etc/devid-ca/azure-vtpm-root.pem       pinned Azure Virtual TPM root (verifies Azure's AK certificates)
#   /etc/devid-ca/registry.env              where the source of record's host registry table is
# Lab simplification: single-tier CAs with keys on disk. In production: an offline root (or Managed
# HSM) and issuing CAs whose keys never sit on a disk (docs/spiffe-at-scale.md, section 9).
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

apt_install tpm2-tools python3 curl jq

CA=/etc/devid-ca
install -d -m 0700 "$CA" "$CA/devid" "$CA/ek" /var/lib/devid-ca

new_ca() {  # new_ca <dir> <common name>
    [ -f "$1/ca.key" ] && return 0
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1/ca.key" -out "$1/ca.crt" \
        -days 730 -subj "/O=POC Agent Identity/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    chmod 0600 "$1/ca.key"; chmod 0644 "$1/ca.crt"
}
new_ca "$CA/devid" "POC DevID CA"
new_ca "$CA/ek" "POC vTPM EK CA"

fetch_verified "$AZURE_VTPM_ROOT_URL" "$AZURE_VTPM_ROOT_SHA256" "$LAB/dl/azure-vtpm-root.crt"
openssl x509 -inform DER -in "$LAB/dl/azure-vtpm-root.crt" -out "$CA/azure-vtpm-root.pem" 2>/dev/null ||
    openssl x509 -in "$LAB/dl/azure-vtpm-root.crt" -out "$CA/azure-vtpm-root.pem"

# The source of record for hosts outside Azure. Read with this VM's managed identity (devid-ca.sh).
[ -n "${REGISTRY_TABLE_URL:-}" ] || { echo "lab.env has no REGISTRY_TABLE_URL" >&2; exit 1; }
printf 'REGISTRY_TABLE_URL=%s
' "$REGISTRY_TABLE_URL" > "$CA/registry.env"; chmod 0644 "$CA/registry.env"

# The public CA certificates, for the deploy script to hand to the SPIRE server.
cp "$CA/devid/ca.crt" "$LAB/devid-ca.pem"; cp "$CA/ek/ca.crt" "$LAB/ek-ca.pem"; chmod 0644 "$LAB"/*-ca.pem
echo "devid-ca ready: $(openssl x509 -in "$CA/devid/ca.crt" -noout -subject -nameopt RFC2253), $(openssl x509 -in "$CA/ek/ca.crt" -noout -subject -nameopt RFC2253)"
