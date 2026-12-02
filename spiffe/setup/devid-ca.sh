#!/bin/bash
# The "ca" VM: checks a host's TPM evidence and issues it two certificates.
#   EK certificate     from the "POC vTPM EK CA". An Azure vTPM ships without one; SPIRE's tpm_devid
#                      attestor needs one. Hardware TPMs carry a manufacturer EK certificate and
#                      would skip this. Trust still roots in Microsoft: it is issued only after
#                      Azure's own AK certificate checks out and the AK is bound to the EK.
#   DevID certificate  from the "POC DevID CA": CN = host, OU = role. The role is the operator's
#                      (inventory) decision, passed on the command line, never the host's.
# Run by Configure/Deploy-SpiffeLab.ps1, which relays files between the host (devid-host.sh) and
# here. Nothing reaches this VM over the network except SSH from the jump host.
#
#   sudo bash devid-ca.sh challenge <request.tgz>                     -> "<request id> <credential file>"
#   sudo bash devid-ca.sh issue <request id> <secret> <host> <role>   -> path of issued.tgz
#   sudo bash devid-ca.sh show                                        -> CA certificates and issuance log
#
# The checks, in order:
#   1. Azure's AK certificate chains to the pinned Azure Virtual TPM root    (genuine Azure vTPM)
#   2. that certificate is for the AK the host presents, a restricted signing key fixed to the TPM
#   3. a secret encrypted to the EK, bound to the AK's name, comes back      (AK and EK share a TPM)
#   4. the AK signed a TPM certify statement naming the DevID key            (DevID key is in that TPM)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }

CA=/etc/devid-ca            # devid/ and ek/ (ca.key 0600, ca.crt), azure-vtpm-root.pem
STATE=/var/lib/devid-ca     # pending/<id>/, aia-cache/, issued.log
CERT_DAYS=30                # short-lived: renewal, not revocation, is how a host drops out

die() { echo "REFUSED: $*" >&2; exit 2; }
# TPM object name = nameAlg 0x000b (SHA-256) || SHA-256(TPMT_PUBLIC). Blobs are TPM2B (2-byte size first).
tpm_name() { printf '000b%s' "$(tail -c +3 "$1" | sha256sum | cut -d' ' -f1)"; }
attrs() { tpm2_print -t TPM2B_PUBLIC "$1" | awk '/^attributes:/{f=1} f && /value:/ && !d {print $2; d=1}'; }
need_attrs() {  # need_attrs <blob> <what> <attr>...
    local a; a="$(attrs "$1")"; local what="$2"; shift 2
    for x in "$@"; do case "|$a|" in *"|$x|"*) ;; *) die "$what lacks $x ($a)" ;; esac; done
}
spki() { openssl pkey -pubin -in "$1" -outform DER | sha256sum | cut -d' ' -f1; }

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
    [ -f "${2:-}" ] || { echo "usage: challenge <request.tgz>"; exit 1; }
    ID="$(date +%Y%m%d%H%M%S)-$(openssl rand -hex 4)"
    D="$STATE/pending/$ID"; install -d -m 0700 "$D" "$STATE/aia-cache"; tar -xzf "$2" -C "$D"; cd "$D"

    # 1. Genuine Azure vTPM: the AK certificate chains to the pinned root.
    openssl x509 -inform DER -in akcert.raw -out akcert.pem 2>/dev/null || die "AK certificate is not DER X.509"
    aia_chain akcert.pem intermediates.pem
    openssl verify -purpose any -CAfile "$CA/azure-vtpm-root.pem" -untrusted intermediates.pem akcert.pem >/dev/null 2>verify.err ||
        die "AK certificate does not chain to the Azure Virtual TPM root: $(cat verify.err)"
    openssl x509 -in akcert.pem -noout -ext extendedKeyUsage | grep -q '2\.23\.133\.8\.3' || die "not an AK certificate (EKU 2.23.133.8.3)"
    # 2. It certifies the AK the host presents, and that AK is a restricted signing key fixed to the TPM.
    tpm2_print -t TPM2B_PUBLIC ak.pub -f pem > ak.pem
    openssl x509 -in akcert.pem -pubkey -noout > akcert.pub.pem
    [ "$(spki ak.pem)" = "$(spki akcert.pub.pem)" ] || die "AK public key does not match Azure's AK certificate"
    need_attrs ak.pub AK fixedtpm fixedparent sensitivedataorigin restricted sign
    need_attrs ek.pub EK fixedtpm fixedparent sensitivedataorigin restricted decrypt
    # 3. Challenge: only the TPM holding this EK, with this AK loaded, can recover the secret.
    openssl rand 32 > secret.bin
    tpm2_makecredential -T none -u ek.pub -s secret.bin -n "$(tpm_name ak.pub)" -o credential.bin >/dev/null 2>&1
    echo "$ID $D/credential.bin"
    ;;
issue)
    ID="${2:-}"; RESP="${3:-}"; HOST="${4:-}"; ROLE="${5:-}"
    [ -n "$ID" ] && [ -f "$RESP" ] && [ -n "$HOST" ] && [ -n "$ROLE" ] || { echo "usage: issue <id> <secret> <host> <role>"; exit 1; }
    case "$HOST$ROLE" in *[!a-z0-9-]*) die "host and role: lowercase letters, digits and dashes only" ;; esac
    case "$ID" in *[!0-9a-f-]*) die "bad request id" ;; esac
    D="$STATE/pending/$ID"; [ -d "$D" ] || die "unknown request $ID"; cd "$D"

    cmp -s secret.bin "$RESP" || die "credential activation failed: the AK is not in the TPM that owns the EK"
    # 4. The AK (restricted: it signs only TPM-generated structures) certified the DevID key.
    openssl dgst -sha256 -verify ak.pem -signature certify.sig certify.attest >/dev/null || die "certify signature does not verify with the AK"
    read -r magic type name < <(attest_fields certify.attest)
    [ "$magic" = "ff544347" ] || die "not a TPM-generated attestation"
    [ "$type" = "8017" ] || die "not a certify attestation (type $type)"
    [ "$name" = "$(tpm_name devid.pub.blob)" ] || die "the certify statement names another key"
    need_attrs devid.pub.blob "DevID key" fixedtpm fixedparent sensitivedataorigin sign
    case "|$(attrs devid.pub.blob)|" in *"|restricted|"*) die "the DevID key must not be restricted" ;; esac

    # Issue. Possession was proven by the TPM, so both certificates are made from public keys.
    tpm2_print -t TPM2B_PUBLIC ek.pub -f pem > ek.pem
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
    printf '%s\thost=%s\trole=%s\tdevid_sha1=%s\tek_spki_sha256=%s\tak_cert=%s\n' "$(date -u +%FT%TZ)" "$HOST" "$ROLE" "$fp" \
        "$(spki ek.pem)" "$(openssl x509 -in akcert.pem -noout -subject -nameopt RFC2253 | cut -d= -f2-)" >> "$STATE/issued.log"
    tar -czf "$STATE/issued-$HOST.tgz" ekcert.der devid.crt.pem
    rm -rf "$D"
    echo "$STATE/issued-$HOST.tgz"
    ;;
show)
    for c in devid ek; do openssl x509 -in "$CA/$c/ca.crt" -noout -subject -enddate -nameopt RFC2253; done
    echo "--- issued"; cat "$STATE/issued.log" 2>/dev/null || true
    ;;
*) echo "usage: devid-ca.sh challenge|issue|show"; exit 1 ;;
esac
