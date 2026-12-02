#!/bin/bash
# On-prem host: the TPM side of DevID provisioning. Run by Configure/Deploy-SpiffeLab.ps1, which
# relays each step's output to the CA VM (devid-ca.sh) and back. The host never talks to the CA.
#
#   sudo bash devid-host.sh request              -> path of request.tgz
#   sudo bash devid-host.sh activate <cred.bin>  -> path of the decrypted secret
#   sudo bash devid-host.sh install  <issued.tgz>   EK certificate -> NV 0x01c00002, DevID -> SPIRE agent
#   sudo bash devid-host.sh revoke                  delete the DevID files and the EK certificate
#   sudo bash devid-host.sh show                    the installed certificates
#
# Azure vTPM handles used (fixed by Azure Trusted Launch):
#   0x81010001  endorsement key (EK), TCG default RSA template
#   0x81000003  Azure's attestation key (AK): restricted signing key
#   0x01C101D0  Azure's certificate for that AK (chains to Azure Virtual TPM Root CA 2023)
# The DevID key follows SPIRE's TPM deployment walkthrough: ECC P-256, ECDSA/SHA-256, under the H-2
# ECC primary in the owner hierarchy, which the SPIRE agent recreates when it loads the key.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }

WORK=/var/lib/devid-provisioning
DEST=/etc/spire/agent/devid
EK=0x81010001
AK=0x81000003
AK_CERT_NV=0x01C101D0
EK_CERT_NV=0x01c00002     # where tpm_devid reads the EK certificate (TCG RSA EK certificate index)

case "${1:-}" in
request)
    command -v tpm2_certify >/dev/null || { apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y tpm2-tools >/dev/null; }
    rm -rf "$WORK"; install -d -m 0700 "$WORK"; cd "$WORK"
    tpm2_nvread "$AK_CERT_NV" -o akcert.raw 2>/dev/null
    tpm2_readpublic -c "$AK" -o ak.pub >/dev/null
    tpm2_readpublic -c "$EK" -o ek.pub >/dev/null
    tpm2_createprimary -C o -g sha256 -G ecc256:aes128cfb \
        -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt|noda" -c primary.ctx >/dev/null
    tpm2_create -C primary.ctx -G ecc:ecdsa-sha256 -u devid.pub.blob -r devid.priv.blob \
        -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign|noda" >/dev/null
    tpm2_load -C primary.ctx -u devid.pub.blob -r devid.priv.blob -c devid.ctx >/dev/null
    # Azure's AK states that the DevID key is resident in this TPM.
    tpm2_certify -c devid.ctx -C "$AK" -g sha256 -o certify.attest -s certify.sig -f plain >/dev/null
    tpm2_flushcontext -t >/dev/null 2>&1 || true
    tar -czf request.tgz akcert.raw ak.pub ek.pub devid.pub.blob certify.attest certify.sig
    echo "$WORK/request.tgz"
    ;;
activate)
    [ -f "${2:-}" ] || { echo "usage: activate <credential file>"; exit 1; }
    cd "$WORK"
    # The EK's default policy is PolicySecret on the endorsement hierarchy.
    tpm2_startauthsession --policy-session -S session.ctx >/dev/null
    tpm2_policysecret -S session.ctx -c e >/dev/null
    tpm2_activatecredential -c "$AK" -C "$EK" -i "$2" -o secret.bin -P "session:session.ctx" >/dev/null 2>&1
    tpm2_flushcontext session.ctx >/dev/null
    echo "$WORK/secret.bin"
    ;;
install)
    [ -f "${2:-}" ] || { echo "usage: install <issued.tgz>"; exit 1; }
    cd "$WORK"; tar -xzf "$2"
    # EK certificate into the index tpm_devid reads (owner writes; anyone may read, as SPIRE does).
    tpm2_nvundefine "$EK_CERT_NV" -C o >/dev/null 2>&1 || true
    tpm2_nvdefine "$EK_CERT_NV" -C o -s "$(stat -c %s ekcert.der)" -a "ownerwrite|ownerread|authread|no_da" >/dev/null
    tpm2_nvwrite "$EK_CERT_NV" -C o -i ekcert.der
    install -d -m 0700 "$DEST"
    install -m 0644 devid.crt.pem "$DEST/devid.crt.pem"
    # tpm2_create writes TPM2B blobs (2-byte size prefix); the SPIRE agent wants the bare TPMT structures.
    tail -c +3 devid.pub.blob  > "$DEST/devid.pub.blob"
    tail -c +3 devid.priv.blob > "$DEST/devid.priv.blob"
    chmod 0600 "$DEST/devid.pub.blob" "$DEST/devid.priv.blob"
    rm -rf "$WORK"
    echo "installed: $(openssl x509 -in "$DEST/devid.crt.pem" -noout -subject -nameopt RFC2253)"
    ;;
revoke)
    rm -rf "$DEST" "$WORK"
    tpm2_nvundefine "$EK_CERT_NV" -C o >/dev/null 2>&1 || true
    echo "removed the DevID and the EK certificate"
    ;;
show)
    if [ -f "$DEST/devid.crt.pem" ]; then
        openssl x509 -in "$DEST/devid.crt.pem" -noout -subject -issuer -enddate -fingerprint -sha1 -nameopt RFC2253
    else
        echo "no DevID certificate"
    fi
    ;;
*) echo "usage: devid-host.sh request|activate|install|revoke|show"; exit 1 ;;
esac
