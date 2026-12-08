#!/usr/bin/env bash
# Assert that every layer of an image is encrypted and carries a wrapped key
# for each given recipient scheme. skopeo is reported to leave an image
# unencrypted without a warning, so every encrypt step is followed by this
# check. For an image
# index, every platform image is checked; the index itself is never encrypted.
#
# usage: assert-encrypted.sh <docker://ref> <scheme>...   (scheme: jwe, pkcs7, pkcs11, provider.<name>)

set -eu

REF="${1:?usage: assert-encrypted.sh <ref> <scheme>...}"
shift

# check <ref> <manifest> <scheme>...
check() {
    local ref="$1" manifest="$2" bad missing scheme
    shift 2
    # Every layer media type ends in +encrypted and has pubopts.
    bad="$(jq '[.layers[] | select((.mediaType | endswith("+encrypted") | not)
        or (.annotations["org.opencontainers.image.enc.pubopts"] == null))] | length' <<<"${manifest}")"
    if [[ "${bad}" != "0" ]]; then
        echo "[FAIL] ${ref}: ${bad} layer(s) not encrypted"
        exit 1
    fi
    for scheme in "$@"; do
        missing="$(jq --arg a "org.opencontainers.image.enc.keys.${scheme}" \
            '[.layers[] | select(.annotations[$a] == null)] | length' <<<"${manifest}")"
        if [[ "${missing}" != "0" ]]; then
            echo "[FAIL] ${ref}: ${missing} layer(s) without a ${scheme} recipient"
            exit 1
        fi
    done
}

manifest="$(skopeo inspect --raw --tls-verify=false "${REF}")"
if jq -e '.manifests' <<<"${manifest}" >/dev/null; then
    n=0
    for d in $(jq -r '.manifests[].digest' <<<"${manifest}"); do
        check "${REF%:*}@${d}" "$(skopeo inspect --raw --tls-verify=false "${REF%:*}@${d}")" "$@"
        n=$((n + 1))
    done
    echo "[OK] ${REF}: index, all layers of its ${n} platform images encrypted, recipients: $*"
else
    check "${REF}" "${manifest}" "$@"
    echo "[OK] ${REF}: all layers encrypted, recipients: $*"
fi
