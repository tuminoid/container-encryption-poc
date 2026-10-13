#!/usr/bin/env bash
# Assert that every layer of an image is encrypted and carries a wrapped key
# for each given recipient scheme. skopeo does not warn when it leaves an image
# unencrypted, so every encrypt step is followed by this check.
#
# usage: assert-encrypted.sh <docker://ref> <scheme>...   (scheme: jwe, pkcs7, pkcs11, provider.<name>)

set -eu

REF="${1:?usage: assert-encrypted.sh <ref> <scheme>...}"
shift

manifest="$(skopeo inspect --raw --tls-verify=false "${REF}")"

# Every layer media type ends in +encrypted and has pubopts.
bad="$(jq '[.layers[] | select((.mediaType | endswith("+encrypted") | not)
    or (.annotations["org.opencontainers.image.enc.pubopts"] == null))] | length' <<<"${manifest}")"
if [[ "${bad}" != "0" ]]; then
    echo "[FAIL] ${REF}: ${bad} layer(s) not encrypted"
    exit 1
fi

for scheme in "$@"; do
    missing="$(jq --arg a "org.opencontainers.image.enc.keys.${scheme}" \
        '[.layers[] | select(.annotations[$a] == null)] | length' <<<"${manifest}")"
    if [[ "${missing}" != "0" ]]; then
        echo "[FAIL] ${REF}: ${missing} layer(s) without a ${scheme} recipient"
        exit 1
    fi
done

echo "[OK] ${REF}: all layers encrypted, recipients: $*"
