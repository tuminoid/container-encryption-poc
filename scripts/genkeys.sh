#!/usr/bin/env bash
# Generate all POC key material into the given directory, once.
#
# Encryption (ocicrypt recipients):
#   enc.key, enc.pub  RSA 4096 encryption key pair. RSA because the ocicrypt
#                     PKCS#11 path supports only RSA-OAEP.
#   enc.crt           same public key in an X.509 certificate, for the pkcs7
#                     recipient type. ocicrypt never validates it, so it is
#                     self-signed.
#   alt.key, alt.pub  second recipient, for multi-recipient tests
#   wrong.key         unrelated key, for negative tests
#   next.key, next.pub  image key of the next key period, RSA 3072: SoftHSM2
#                     2.6.1 cannot take an RSA 4096 key wrapped

set -eu

OUT="${1:?usage: genkeys.sh <dir>}"

umask 077
mkdir -p "${OUT}"
cd "${OUT}"

# rsa <name> <bits>: a key pair, the public half from an existing private key.
rsa() {
    [[ -f "$1.key" ]] || openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:$2" -out "$1.key" 2>/dev/null
    [[ -f "$1.pub" ]] || openssl pkey -in "$1.key" -pubout -out "$1.pub"
}

# Added after the first release of this script: an existing directory gains it.
rsa next 3072

if [[ -f enc.crt ]]; then
    exit 0
fi

for k in enc alt wrong; do
    rsa "${k}" 4096
done

openssl req -x509 -new -key enc.key -days 365 -subj "/CN=encryption@example.com" \
    -addext "keyUsage=critical,keyEncipherment" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -out enc.crt

echo "OK: key material generated in ${OUT}"
