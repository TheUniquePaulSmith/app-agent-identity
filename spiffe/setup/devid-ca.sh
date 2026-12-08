#!/bin/bash
# The "ca" VM: the lab's enrollment authority. It checks a host's record in the source of record
# and its TPM evidence, then issues it two certificates.
#   EK certificate     from the "POC vTPM EK CA". An Azure vTPM ships with none, and a Hyper-V vTPM's
#                      own cannot be read, verified or pinned by SPIRE; SPIRE's tpm_devid attestor
#                      needs one. It says "a TPM we confirmed", not "a TPM a manufacturer made".
#   DevID certificate  from the "POC DevID CA": CN = host, OU = role. The role comes from the source
#                      of record, never from the host or the operator running the relay.
# Run by Configure/Deploy-SpiffeLab.ps1, which relays the TPM evidence between the host
# (devid-host.sh) and here. The relay carries no ownership claim: this script looks the host up
# itself, with the VM's managed identity (read-only).
#
#   sudo bash devid-ca.sh challenge <request.tgz> <host>   -> "<request id> <credential file>"
#   sudo bash devid-ca.sh issue <request id> <secret>      -> path of issued.tgz
#   sudo bash devid-ca.sh show                             -> CAs, the source of record, issuance log
#
# The source of record (who is ours, with which role), looked up by host name:
#   registered  a row in the "hostregistry" table (Entra RBAC decides who may write it):
#               the EK the host presents must be the one recorded there.
#   azure       otherwise, a VM in this resource group whose computer name is <host> and which has
#               a "spiffeRole" tag (ARM). Its vTPM must be a genuine Azure vTPM:
#                 Azure's AK certificate chains to the pinned Azure Virtual TPM root, is for the AK
#                 the host presents, and (when the certificate names a VM id) names that VM.
#   neither     refused.
# Then the TPM proofs, the same for every host:
#   a. the AK and EK are restricted keys fixed to the TPM
#   b. a secret encrypted to the EK, bound to the AK's name, comes back      (AK and EK share a TPM)
#   c. the AK signed a TPM certify statement naming the DevID key            (DevID key is in that TPM)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }

CA=/etc/devid-ca            # devid/ and ek/ (ca.key 0600, ca.crt), azure-vtpm-root.pem
STATE=/var/lib/devid-ca     # pending/<id>/, aia-cache/, issued.log
CERT_DAYS=30                # short-lived: renewal, not revocation, is how a host drops out
# REGISTRY_TABLE_URL, written by setup-ca.sh
[ -f "$CA/registry.env" ] && . "$CA/registry.env"

die() { echo "REFUSED: $*" >&2; exit 2; }
# TPM object name = nameAlg 0x000b (SHA-256) || SHA-256(TPMT_PUBLIC). Blobs are TPM2B (2-byte size first).
tpm_name() { printf '000b%s' "$(tail -c +3 "$1" | sha256sum | cut -d' ' -f1)"; }
attrs() { tpm2_print -t TPM2B_PUBLIC "$1" | awk '/^attributes:/{f=1} f && /value:/ && !d {print $2; d=1}'; }
need_attrs() {  # need_attrs <blob> <what> <attr>...
    local a; a="$(attrs "$1")"; local what="$2"; shift 2
    for x in "$@"; do case "|$a|" in *"|$x|"*) ;; *) die "$what lacks $x ($a)" ;; esac; done
}
spki() { openssl pkey -pubin -in "$1" -outform DER | sha256sum | cut -d' ' -f1; }

# ---- The source of record, read with this VM's managed identity -------------------------------
imds() { curl -fsS --max-time 10 -H Metadata:true "http://169.254.169.254/metadata/$1"; }
token() {  # token <resource>
    imds "identity/oauth2/token?api-version=2018-02-01&resource=$1" | jq -r .access_token ||
        die "no managed-identity token for $1"
}
# registry_get <url-suffix> <out file>: prints the HTTP status. Entra auth only (no shared keys).
registry_get() {
    [ -n "${REGISTRY_TABLE_URL:-}" ] || die "no REGISTRY_TABLE_URL in $CA/registry.env (re-run setup-ca.sh)"
    curl -sS --max-time 15 -o "$2" -w '%{http_code}' -H "Authorization: Bearer $(token https://storage.azure.com/)" \
        -H "x-ms-version: 2020-12-06" -H "Accept: application/json;odata=nometadata" "$REGISTRY_TABLE_URL$1"
}
# registry_row <host>: the host's row as JSON, or nothing.
registry_row() {
    local f code; f="$(mktemp)"
    code="$(registry_get "(PartitionKey='registered',RowKey='$1')" "$f")"
    case "$code" in
        200) cat "$f" ;;
        404) ;;
        *) die "cannot read the host registry (HTTP $code): $(head -c 300 "$f")" ;;
    esac
    rm -f "$f"
}
registry_rows() {
    local f code; f="$(mktemp)"
    code="$(registry_get "()?\$filter=PartitionKey%20eq%20'registered'" "$f")"
    [ "$code" = 200 ] || die "cannot read the host registry (HTTP $code): $(head -c 300 "$f")"
    jq -c '.value[]' "$f"; rm -f "$f"
}
# arm_vms: the VMs in this resource group, as {name, computer, vmId, role} (role = spiffeRole tag).
arm_vms() {
    local c sub rg
    c="$(imds 'instance/compute?api-version=2021-02-01')" || die "cannot read instance metadata"
    sub="$(jq -r .subscriptionId <<<"$c")"; rg="$(jq -r .resourceGroupName <<<"$c")"
    curl -fsS --max-time 20 -H "Authorization: Bearer $(token https://management.azure.com/)" \
        "https://management.azure.com/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01" |
        jq -c '.value[] | {name, computer: .properties.osProfile.computerName, vmId: .properties.vmId, role: (.tags.spiffeRole // "")}' ||
        die "cannot list the VMs in $rg (does the CA's identity have Reader on it?)"
}

# Intermediates are regional and change; fetch them by the certificate's AIA, from Microsoft PKI hosts only.
aia_chain() {  # aia_chain <cert.pem> <out bundle>
    local cur="$1" i url f
    : > "$2"
    for i in 1 2 3 4; do
        url="$(openssl x509 -in "$cur" -noout -ext authorityInfoAccess 2>/dev/null | grep -o 'URI:http[^ ]*' | head -1 | cut -d: -f2-)"
        [ -n "$url" ] || return 0
        case "$url" in
            http://*.pki.core.windows.net/*|http://crl.microsoft.com/*|http://www.microsoft.com/pkiops/*) ;;
            *) die "unexpected AIA location $url" ;;
        esac
        f="$STATE/aia-cache/$(printf '%s' "$url" | sha256sum | cut -c1-16).pem"
        if [ ! -s "$f" ]; then
            curl -fsS --max-time 20 -o "$f.der" "$url" || die "cannot fetch $url"
            openssl x509 -inform DER -in "$f.der" -out "$f" 2>/dev/null || openssl x509 -in "$f.der" -out "$f"
            rm -f "$f.der"
        fi
        # Stop at the pinned root; never add it to the untrusted bundle.
        [ "$(openssl x509 -in "$f" -noout -fingerprint -sha256)" = "$(openssl x509 -in "$CA/azure-vtpm-root.pem" -noout -fingerprint -sha256)" ] && return 0
        cat "$f" >> "$2"; cur="$f"
    done
}

# TPMS_ATTEST: magic, type, qualifiedSigner, extraData, clockInfo (17), firmwareVersion (8), then
# for a certify: the certified object's name. tpm2-tools 5.6 cannot print type 0x8017, so parse it here.
attest_fields() {
    python3 - "$1" <<'EOF'
import struct, sys
d = open(sys.argv[1], "rb").read()
p = 6
def b():
    global p
    n = struct.unpack(">H", d[p:p + 2])[0]; v = d[p + 2:p + 2 + n]; p += 2 + n; return v
b(); b(); p += 17 + 8
print(d[0:4].hex(), d[4:6].hex(), b().hex())
EOF
}

case "${1:-}" in
challenge)
    [ -f "${2:-}" ] && [ -n "${3:-}" ] || { echo "usage: challenge <request.tgz> <host>"; exit 1; }
    HOST="$3"
    case "$HOST" in *[!a-z0-9-]*|"") die "host: lowercase letters, digits and dashes only" ;; esac
    ID="$(date +%Y%m%d%H%M%S)-$(openssl rand -hex 4)"
    D="$STATE/pending/$ID"; install -d -m 0700 "$D" "$STATE/aia-cache"
    # A refused request leaves nothing behind.
    trap '[ -f "$D/credential.bin" ] || rm -rf "$D"' EXIT
    tar -xzf "$2" -C "$D"; cd "$D"
    tpm2_print -t TPM2B_PUBLIC ak.pub -f pem > ak.pem
    tpm2_print -t TPM2B_PUBLIC ek.pub -f pem > ek.pem

    # The source of record: is this host ours, and with which role? Looked up here, not relayed.
    ROW="$(registry_row "$HOST")"
    if [ -n "$ROW" ]; then
        SOURCE=registered
        STATUS="$(jq -r '.status // ""' <<<"$ROW")"; ROLE="$(jq -r '.role // ""' <<<"$ROW")"
        [ "$STATUS" = active ] || die "$HOST is $STATUS in the host registry"
        # The EK is the record's key: the host must hold exactly the EK that was registered.
        [ "$(spki ek.pem)" = "$(jq -r '.ek // ""' <<<"$ROW" | tr 'A-F' 'a-f')" ] ||
            die "the EK $HOST presents is not the one registered for it"
        RECORD="registry:$HOST added by $(jq -r '.addedBy // "?"' <<<"$ROW")"
    else
        VM="$(arm_vms | jq -c --arg h "$HOST" 'select(.computer == $h)' | head -1)"
        [ -n "$VM" ] || die "$HOST is not in the source of record (no registry row, no VM with that computer name)"
        ROLE="$(jq -r .role <<<"$VM")"; VMID="$(jq -r .vmId <<<"$VM" | tr 'A-F' 'a-f')"
        [ -n "$ROLE" ] || die "$HOST ($(jq -r .name <<<"$VM")) has no spiffeRole tag: not approved for any role"
        SOURCE=azure; RECORD="arm:$(jq -r .name <<<"$VM") vmId=$VMID"
        # Genuine Azure vTPM: the AK certificate chains to the pinned root...
        [ -s akcert.raw ] || die "$HOST is an Azure VM but sent no Azure AK certificate"
        openssl x509 -inform DER -in akcert.raw -out akcert.pem 2>/dev/null || die "AK certificate is not DER X.509"
        aia_chain akcert.pem intermediates.pem
        openssl verify -purpose any -CAfile "$CA/azure-vtpm-root.pem" -untrusted intermediates.pem akcert.pem >/dev/null 2>verify.err ||
            die "AK certificate does not chain to the Azure Virtual TPM root: $(cat verify.err)"
        openssl x509 -in akcert.pem -noout -ext extendedKeyUsage | grep -q '2\.23\.133\.8\.3' || die "not an AK certificate (EKU 2.23.133.8.3)"
        # ...is for the AK the host presents...
        openssl x509 -in akcert.pem -pubkey -noout > akcert.pub.pem
        [ "$(spki ak.pem)" = "$(spki akcert.pub.pem)" ] || die "AK public key does not match Azure's AK certificate"
        # ...and, when it names a VM id, names this VM: the evidence comes from the VM in the record.
        CERT_ID="$(openssl x509 -in akcert.pem -noout -subject -nameopt RFC2253 | grep -oiE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' | head -1 | tr 'A-F' 'a-f' || true)"
        if [ -n "$CERT_ID" ]; then
            [ "$CERT_ID" = "$VMID" ] || die "Azure's AK certificate is for VM $CERT_ID, not $HOST ($VMID)"
            RECORD="$RECORD (AK certificate names it)"
        fi
    fi
    case "$ROLE" in *[!a-z0-9-]*|"") die "the role recorded for $HOST is not a valid role: '$ROLE'" ;; esac
    printf 'HOST=%s\nROLE=%s\nSOURCE=%s\nRECORD=%q\n' "$HOST" "$ROLE" "$SOURCE" "$RECORD" > record.env

    # a. The AK and EK are restricted keys fixed to the TPM.
    need_attrs ak.pub AK fixedtpm fixedparent sensitivedataorigin restricted sign
    need_attrs ek.pub EK fixedtpm fixedparent sensitivedataorigin restricted decrypt
    # b. Challenge: only the TPM holding this EK, with this AK loaded, can recover the secret.
    openssl rand 32 > secret.bin
    tpm2_makecredential -T none -u ek.pub -s secret.bin -n "$(tpm_name ak.pub)" -o credential.bin >/dev/null 2>&1
    echo "$ID $D/credential.bin"
    ;;
issue)
    ID="${2:-}"; RESP="${3:-}"
    [ -n "$ID" ] && [ -f "$RESP" ] || { echo "usage: issue <id> <secret>"; exit 1; }
    case "$ID" in *[!0-9a-f-]*) die "bad request id" ;; esac
    D="$STATE/pending/$ID"; [ -d "$D" ] || die "unknown request $ID"; cd "$D"
    # Host and role as the source of record gave them at challenge time.
    . ./record.env

    cmp -s secret.bin "$RESP" || die "credential activation failed: the AK is not in the TPM that owns the EK"
    # c. The AK (restricted: it signs only TPM-generated structures) certified the DevID key.
    openssl dgst -sha256 -verify ak.pem -signature certify.sig certify.attest >/dev/null || die "certify signature does not verify with the AK"
    read -r magic type name < <(attest_fields certify.attest)
    [ "$magic" = "ff544347" ] || die "not a TPM-generated attestation"
    [ "$type" = "8017" ] || die "not a certify attestation (type $type)"
    [ "$name" = "$(tpm_name devid.pub.blob)" ] || die "the certify statement names another key"
    need_attrs devid.pub.blob "DevID key" fixedtpm fixedparent sensitivedataorigin sign
    case "|$(attrs devid.pub.blob)|" in *"|restricted|"*) die "the DevID key must not be restricted" ;; esac

    # Issue. Possession was proven by the TPM, so both certificates are made from public keys.
    tpm2_print -t TPM2B_PUBLIC devid.pub.blob -f pem > devid.pem
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyEncipherment\nextendedKeyUsage=2.23.133.8.1\n' > ek.ext
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > devid.ext
    openssl x509 -new -force_pubkey ek.pem -subj "/O=POC Agent Identity/CN=$HOST EK" \
        -CA "$CA/ek/ca.crt" -CAkey "$CA/ek/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -days 365 -extfile ek.ext -outform DER -out ekcert.der
    openssl x509 -new -force_pubkey devid.pem -subj "/O=POC Agent Identity/OU=$ROLE/CN=$HOST/serialNumber=$HOST" \
        -CA "$CA/devid/ca.crt" -CAkey "$CA/devid/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
        -days "$CERT_DAYS" -extfile devid.ext -out devid.crt.pem
    fp="$(openssl x509 -in devid.crt.pem -noout -fingerprint -sha1 | cut -d= -f2 | tr -d : | tr 'A-F' 'a-f')"
    akcert="none (registered EK)"
    [ -f akcert.pem ] && akcert="$(openssl x509 -in akcert.pem -noout -subject -nameopt RFC2253 | cut -d= -f2-)"
    printf '%s\thost=%s\trole=%s\tsource=%s\trecord=%s\tdevid_sha1=%s\tek_spki_sha256=%s\tak_cert=%s\n' "$(date -u +%FT%TZ)" \
        "$HOST" "$ROLE" "$SOURCE" "$RECORD" "$fp" "$(spki ek.pem)" "$akcert" >> "$STATE/issued.log"
    tar -czf "$STATE/issued-$HOST.tgz" ekcert.der devid.crt.pem
    rm -rf "$D"
    echo "$STATE/issued-$HOST.tgz"
    ;;
show)
    for c in devid ek; do openssl x509 -in "$CA/$c/ca.crt" -noout -subject -enddate -nameopt RFC2253; done
    echo "--- source of record: registered hosts (hostregistry table)"
    registry_rows | jq -r '"registered\t\(.RowKey)\trole=\(.role // "")\tstatus=\(.status // "")\tek=\((.ek // "")[0:16])…\tadded_by=\(.addedBy // "")"'
    echo "--- source of record: Azure VMs (spiffeRole tag)"
    arm_vms | jq -r 'select(.role != "") | "azure\t\(.computer)\trole=\(.role)\tvm=\(.name)"'
    echo "--- issued"; cat "$STATE/issued.log" 2>/dev/null || true
    ;;
*) echo "usage: devid-ca.sh challenge|issue|show"; exit 1 ;;
esac
