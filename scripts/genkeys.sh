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
#
# Signing (Cosign BYO-PKI), separate from the encryption keys:
#   ca.crt            root CA, the only trust anchor
#   sub-ca.crt        intermediate, travels in the signature bundle
#   leaf.key/leaf.crt signing leaf, ECDSA P-256: the legacy Cosign signature
#                     format verifies ECDSA with SHA-256 only, a P-384 leaf
#                     fails there with "invalid signature when validating
#                     ASN.1 encoded signature"

set -eu

OUT="${1:?usage: genkeys.sh <dir>}"

if [[ -f "${OUT}/leaf.crt" ]]; then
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

openssl ecparam -name secp384r1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -days 365 -subj "/CN=root@example.com" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out ca.crt

openssl ecparam -name secp384r1 -genkey -noout -out sub-ca.key
openssl req -new -key sub-ca.key -subj "/CN=sub@example.com" -out sub-ca.csr
openssl x509 -req -in sub-ca.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 365 -out sub-ca.crt 2>/dev/null \
    -extfile <(printf '%s\n' \
        "basicConstraints=critical,CA:TRUE,pathlen:0" \
        "keyUsage=critical,keyCertSign,cRLSign" \
        "subjectKeyIdentifier=hash" \
        "authorityKeyIdentifier=keyid:always")

openssl ecparam -name prime256v1 -genkey -noout -out leaf.key
openssl req -new -key leaf.key -subj "/CN=signing@example.com" -out leaf.csr
openssl x509 -req -in leaf.csr -CA sub-ca.crt -CAkey sub-ca.key -CAcreateserial \
    -days 365 -out leaf.crt 2>/dev/null \
    -extfile <(printf '%s\n' \
        "basicConstraints=critical,CA:FALSE" \
        "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=critical,codeSigning" \
        "subjectKeyIdentifier=hash" \
        "authorityKeyIdentifier=keyid:always" \
        "subjectAltName=URI:https://signing.example.com")

echo "OK: key material generated in ${OUT}"
