#!/usr/bin/env bash
# Deliver a customer key into the SoftHSM2 token "poc" on a kind node,
# wrapped, as HSMs import keys. The token generates the delivery key pair,
# whose private half never leaves it. The issuer wraps a one-time AES-256
# transport key to the delivery public key, and the customer key under the
# transport key with AES key wrap with padding (RFC 5649); the token unwraps
# both and keeps the customer key sensitive. The customer key is never in
# plaintext on the node.
#
# The transport key is wrapped with RSA PKCS#1 v1.5: pkcs11-tool 0.26 sends no
# OAEP parameters on unwrap, which SoftHSM2 rejects. A real HSM takes both in
# one step, CKM_RSA_AES_KEY_WRAP, which SoftHSM2 2.6 lacks. pkcs11-tool 0.26
# cannot unwrap an RSA 4096 key, see key-change-tests in the Makefile.
#
# usage: hsm-deliver.sh <node> <pin> <private key file> <label> <id>
#   Does nothing when the token already holds a private key <label>.

set -eu

NODE="${1:?node}"
PIN="${2:?pin}"
KEY="${3:?private key file}"
LABEL="${4:?label}"
ID="${5:?id}"
p11() {
    docker exec "${NODE}" pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
        --token-label poc --login --pin "${PIN}" "$@" 2>&1
}

docker exec "${NODE}" softhsm2-util --show-slots 2>/dev/null | grep -q 'Label: *poc *$' ||
    docker exec "${NODE}" softhsm2-util --init-token --free --label poc \
        --pin "${PIN}" --so-pin "${PIN}" >/dev/null
p11 --list-objects --type privkey | grep -q 'label: *import$' ||
    p11 --keypairgen --key-type rsa:3072 --label import --id ff --usage-wrap >/dev/null
if p11 --list-objects --type privkey | grep -q "label: *${LABEL}$"; then
    exit 0
fi

# Issuer side: only the import public key leaves the token.
pub="$(docker exec "${NODE}" pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
    --read-object --type pubkey --id ff 2>/dev/null | openssl pkey -pubin -inform DER)"
kek="$(openssl rand -hex 32)"
for ((i = 0; i < ${#kek}; i += 2)); do printf '%b' "\\x${kek:i:2}"; done |
    openssl pkeyutl -encrypt -pubin -inkey <(echo "${pub}") -pkeyopt rsa_padding_mode:pkcs1 |
    docker exec -i "${NODE}" sh -c 'cat > /tmp/poc-transport'
openssl pkcs8 -topk8 -nocrypt -in "${KEY}" -outform DER |
    openssl enc -id-aes256-wrap-pad -iv A65959A6 -K "${kek}" |
    docker exec -i "${NODE}" sh -c 'cat > /tmp/poc-wrapped'

# Site side: the token unwraps both, then drops the transport key.
rc=0
out="$(p11 --unwrap --mechanism RSA-PKCS --id ff -i /tmp/poc-transport --key-type AES: \
    --application-label transport --application-id fe --usage-wrap)" &&
    out="$(p11 --unwrap --mechanism AES-KEY-WRAP-PAD --id fe -i /tmp/poc-wrapped --key-type RSA: \
        --application-label "${LABEL}" --application-id "${ID}" --usage-decrypt --sensitive)" ||
    rc=$?
p11 --delete-object --type secrkey --id fe >/dev/null || true
docker exec "${NODE}" rm -f /tmp/poc-transport /tmp/poc-wrapped
if [[ "${rc}" != 0 ]]; then
    echo "[FAIL] ${LABEL}: wrapped delivery into ${NODE}: ${out}" >&2
    exit "${rc}"
fi
echo "OK: ${KEY##*/} delivered wrapped into the SoftHSM2 token on ${NODE}"
