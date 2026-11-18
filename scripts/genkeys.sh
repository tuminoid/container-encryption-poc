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

set -eu

OUT="${1:?usage: genkeys.sh <dir>}"

if [[ -f "${OUT}/enc.crt" ]]; then
    exit 0
fi

umask 077
mkdir -p "${OUT}"
cd "${OUT}"

for k in enc alt wrong; do
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "${k}.key" 2>/dev/null
    openssl pkey -in "${k}.key" -pubout -out "${k}.pub"
done

openssl req -x509 -new -key enc.key -days 365 -subj "/CN=encryption@example.com" \
    -addext "keyUsage=critical,keyEncipherment" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -out enc.crt

echo "OK: key material generated in ${OUT}"
