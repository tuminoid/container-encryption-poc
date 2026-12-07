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
#   signing.crt       alt.pub in a certificate unfit for encryption: key usage
#                     digitalSignature only, and expired in 2021. signing-ca/
#                     holds the openssl ca state that backdates it.
#   wrong.key         unrelated key, for negative tests
#   next.key, next.pub  customer key that replaces enc.key, RSA 3072: pkcs11-tool
#                     0.26 and the software TPM cannot take an RSA 4096 key
#                     wrapped
#
# Key service TLS, kp-tls/, a CA of its own:
#   ca.crt            CA of the server and of the node client certificates
#   server.crt        keyprovider.example.com, the name nodes verify
#   client.crt        node client certificate
#   rogue.crt         self-signed client certificate the service must refuse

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

# issue <name> <CA name> <subject> <extension>...: an ECDSA P-256 key and a
# certificate, from the CA or self-signed when the CA name is "-".
issue() {
    local name="$1" ca="$2" subj="$3"
    shift 3
    openssl ecparam -name prime256v1 -genkey -noout -out "${name}.key"
    if [[ "${ca}" == - ]]; then
        local ext=()
        for e in "$@"; do ext+=(-addext "${e}"); done
        openssl req -x509 -new -key "${name}.key" -days 365 -subj "${subj}" "${ext[@]}" -out "${name}.crt"
    else
        openssl req -new -key "${name}.key" -subj "${subj}" -out "${name}.csr"
        openssl x509 -req -in "${name}.csr" -CA "${ca}.crt" -CAkey "${ca}.key" -CAcreateserial \
            -days 365 -out "${name}.crt" -extfile <(printf '%s\n' "$@") 2>/dev/null
    fi
}

for k in enc alt wrong; do
    rsa "${k}" 4096
done
rsa next 3072

[[ -f enc.crt ]] || openssl req -x509 -new -key enc.key -days 365 -subj "/CN=encryption@example.com" \
    -addext "keyUsage=critical,keyEncipherment" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -out enc.crt

if [[ ! -f signing.crt ]]; then
    mkdir -p signing-ca
    touch signing-ca/index
    openssl req -new -key alt.key -subj "/CN=signing@example.com" -out signing-ca/signing.csr
    openssl ca -batch -selfsign -notext -keyfile alt.key -in signing-ca/signing.csr -out signing.crt \
        -startdate 20200101000000Z -enddate 20210101000000Z -config <(printf '%s\n' \
            '[ca]' 'default_ca = signing' \
            '[signing]' 'database = signing-ca/index' 'new_certs_dir = signing-ca' 'rand_serial = yes' \
            'default_md = sha256' 'policy = any' 'x509_extensions = leaf' \
            '[any]' 'commonName = supplied' \
            '[leaf]' 'keyUsage = critical,digitalSignature' 'basicConstraints = critical,CA:FALSE') 2>/dev/null
fi

[[ -f kp-tls/rogue.crt ]] && exit 0
mkdir -p kp-tls
cd kp-tls
issue ca - "/CN=keyprovider-ca@example.com" \
    "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign"
issue server ca "/CN=keyprovider.example.com" \
    "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
    "extendedKeyUsage=serverAuth" "subjectAltName=DNS:keyprovider.example.com"
for c in client rogue; do
    issue "${c}" "$([[ "${c}" == client ]] && echo ca || echo -)" "/CN=node@example.com" \
        "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
        "extendedKeyUsage=clientAuth"
done
echo "OK: key material generated in ${OUT}"
