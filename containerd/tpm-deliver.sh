#!/usr/bin/env bash
# Deliver a customer key into the TPM of a node, wrapped, and expose it
# as a PKCS#11 token through tpm2-pkcs11. The TPM's storage key, a primary
# key persisted at 0x81000001, never leaves it; only its public part goes to
# the issuer. The issuer duplicates the customer key to it offline, with
# tpm2-tools and no TPM (tcti=none): the key is encrypted under a seed that
# only the storage key decrypts. The TPM imports the blob, and tpm2_ptool
# links the imported key into the token "poc" of the tpm2-pkcs11 store. The
# customer key is never in plaintext on the node.
#
# usage: tpm-deliver.sh <node shell> <issuer image> <pin> <private key file> <label>
#   node shell    runs a root shell reading its script from stdin on the
#                 node, e.g. "docker exec -i <node> sh" or "vm.sh ssh sudo sh"
#   issuer image  an image with tpm2-tools, run without network or devices
#   Does nothing when the token already holds a private key <label>.

set -eu

read -r -a NODE <<<"${1:?node shell}"
ISSUER="${2:?issuer image}"
PIN="${3:?pin}"
KEY="${4:?private key file}"
LABEL="${5:?label}"
on() { "${NODE[@]}" <<<"set -e; P='tpm2_ptool'; S='--path /etc/tpm2_pkcs11'; $1"; }

# Site side, once: the storage key and the token. The scripts expand on the
# node.
# shellcheck disable=SC2016
on 'tpm2_readpublic -c 0x81000001 >/dev/null 2>&1 || {
        tpm2_createprimary -Q -C o -c /tmp/poc-srk.ctx; tpm2_evictcontrol -Q -C o -c /tmp/poc-srk.ctx 0x81000001
        rm -f /tmp/poc-srk.ctx; }
    $P listprimaries $S 2>/dev/null | grep -q "id: 1" || $P init $S --primary-handle=0x81000001 >/dev/null'
on "\$P listtokens \$S --pid=1 2>/dev/null | grep -q 'label: poc\$' ||
    \$P addtoken \$S --pid=1 --label=poc --userpin=${PIN} --sopin=${PIN} >/dev/null"
if on "\$P listobjects \$S --label=poc 2>/dev/null | grep -q 'CKA_LABEL: ${LABEL}\$'"; then
    exit 0
fi

# Issuer side: duplicate the key to the storage key's public part.
work="$(mktemp -d)"
trap 'rm -f "${work}"/*; rmdir "${work}"' EXIT
on 'tpm2_readpublic -Q -c 0x81000001 -o /tmp/poc-srk.pub; base64 -w0 /tmp/poc-srk.pub; rm -f /tmp/poc-srk.pub' |
    base64 -d >"${work}/srk.pub"
install -m 644 "${KEY}" "${work}/key.pem"
docker run --rm --network none --user "$(id -u):$(id -g)" -v "${work}:/w" --entrypoint tpm2_duplicate \
    "${ISSUER}" --tcti=none -U /w/srk.pub -G rsa -k /w/key.pem -u /w/dup.pub -r /w/dup.priv -s /w/dup.seed \
    2>/dev/null
rm -f "${work}/key.pem"

# Site side: import into the TPM, link into the token.
rc=0
out="$(on "$(for f in pub priv seed; do echo "echo $(base64 -w0 "${work}/dup.${f}") | base64 -d >/tmp/poc-dup.${f}"; done)
    trap 'rm -f /tmp/poc-dup.pub /tmp/poc-dup.priv /tmp/poc-dup.seed /tmp/poc-imported.priv' EXIT
    tpm2_import -Q -C 0x81000001 -G rsa -u /tmp/poc-dup.pub -i /tmp/poc-dup.priv -s /tmp/poc-dup.seed \
        -r /tmp/poc-imported.priv 2>&1
    \$P link \$S --label=poc --userpin=${PIN} --key-label=${LABEL} /tmp/poc-dup.pub /tmp/poc-imported.priv 2>&1")" ||
    rc=$?
if [[ "${rc}" != 0 ]]; then
    echo "[FAIL] ${LABEL}: wrapped delivery into the TPM: ${out}" >&2
    exit "${rc}"
fi
echo "OK: ${KEY##*/} delivered wrapped into the TPM, token poc"
