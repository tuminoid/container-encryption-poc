#!/usr/bin/env bash
# The checks of encrypt/, one function per check; the Makefile makes the
# images first and runs a check by name. A check prints an [OK] line per
# assertion and a FINDING: line before the behaviour it asserts, and stops
# with [FAIL] at the first assertion that does not hold.
#
# usage: cases.sh <check>
#
# environment, exported by the Makefile: REGISTRY, REPO, REGISTRY_NAME,
#   KEYS, BUILD, ASSERT, BUILD_REPO,
#   RELEASE_REPO, SITE_RELEASE, CHART_REF, CHART_LAYER, SRC_IMAGE,
#   SRC_IMAGE_ARM64, KMS_KEY, SITE_KEY

set -euo pipefail

: "${REGISTRY:?}" "${REPO:?}" "${REGISTRY_NAME:?}" "${KEYS:?}" "${BUILD:?}" "${ASSERT:?}" \
    "${BUILD_REPO:?}" "${RELEASE_REPO:?}" \
    "${SITE_RELEASE:?}" "${CHART_REF:?}" "${CHART_LAYER:?}" "${SRC_IMAGE:?}" "${SRC_IMAGE_ARM64:?}" "${KMS_KEY:?}" \
    "${SITE_KEY:?}"
TLS=(--src-tls-verify=false --dest-tls-verify=false)
ERR=

ok() { echo "[OK] $*"; }
fail() {
    echo "[FAIL] $*"
    exit 1
}
# ref <tag>: an image in the POC repository
ref() { echo "docker://${REGISTRY}/${REPO}:$1"; }
copy() { skopeo copy -q "${TLS[@]}" "$@"; }
digest() { skopeo inspect --tls-verify=false --format '{{.Digest}}' "$1"; }
manifest() { skopeo inspect --raw --tls-verify=false "$1"; }
blobs() { manifest "$1" | jq -c '[.layers[].digest]'; }
stored() { manifest "$1" >/dev/null 2>&1; }
# same_layers <decrypted> <plaintext>: the layer blobs are identical. The
# config, and its diff IDs, are the same encrypted or not, so only the blobs
# show the layers decrypted.
same_layers() {
    local a
    a="$(blobs "$1")" && [[ -n "${a}" && "${a}" == "$(blobs "$2")" ]]
}
# refused <pattern> <command...>: the command fails with the pattern, a
# basic regular expression, in its error output, which is left in ERR
refused() {
    local pattern="$1"
    shift
    if ERR="$("$@" 2>&1 >/dev/null)"; then fail "succeeded: $*"; fi
    grep -q "${pattern}" <<<"${ERR}" || fail "unexpected error: ${ERR}"
}
# message: the message of a skopeo error in ERR
message() { sed 's/.*msg="//; s/"$//' <<<"${ERR}"; }

# Round trip through the provider, then a KMS outage at build time: skopeo
# must fail rather than push an image, encrypted or not.
provider() {
    copy --decryption-key provider:poc "$(ref enc-provider)" "$(ref dec-provider)"
    same_layers "$(ref dec-provider)" "$(ref plain)" || fail "dec-provider differs from plaintext"
    ok "dec-provider matches plaintext layers"
    refused 'KMS unavailable' copy --encryption-key provider:poc:absent "$(ref plain)" "$(ref enc-provider-nokms)"
    ! stored "$(ref enc-provider-nokms)" || fail "an image was pushed despite the KMS outage"
    ok "KMS unavailable at encryption: skopeo fails, nothing pushed"
}

# enc-signing is encrypted for signing.crt, which is expired and allows
# digital signatures only.
recipient_cert() {
    local crt="${KEYS}/signing.crt"
    ! openssl x509 -in "${crt}" -noout -checkend 0 >/dev/null || fail "signing.crt has not expired"
    [[ "$(openssl x509 -in "${crt}" -noout -ext keyUsage | tail -1 | tr -d ' ')" == "DigitalSignature" ]] ||
        fail "signing.crt allows more than digital signatures"
    copy --decryption-key "${KEYS}/alt.key" --decryption-key "${crt}" "$(ref enc-signing)" "$(ref dec-signing)"
    same_layers "$(ref dec-signing)" "$(ref plain)" || fail "dec-signing differs from plaintext"
    ok "enc-signing: encrypted for an expired signing-only certificate, decrypts with its key"
}

multi_recipient() {
    local k
    for k in enc alt; do
        copy --decryption-key "${KEYS}/${k}.key" "$(ref enc-multi)" "$(ref "dec-multi-${k}")"
        ok "enc-multi decrypts with ${k}.key"
    done
}

# The jwe annotation is a JWE in general JSON serialization, one recipient
# entry per public key.
jwe_recipient() {
    local jwe="${BUILD}/jwe.json" headers protected bytes
    echo "FINDING: a jwe recipient entry does not identify its key:"
    manifest "$(ref enc-multi)" |
        jq -r '.layers[0].annotations["org.opencontainers.image.enc.keys.jwe"] | @base64d | fromjson' >"${jwe}"
    headers="$(jq -c '[.recipients[].header]' "${jwe}")"
    protected="$(jq -r '.protected | @base64d' "${jwe}")"
    # Only the algorithm and the wrapped key: no unprotected header, no kid.
    if [[ "${headers}" != '[{"alg":"RSA-OAEP"},{"alg":"RSA-OAEP"}]' || "${protected}" != '{"enc":"A256GCM"}' ]] ||
        ! jq -e '.unprotected == null and
            (.recipients | all(keys == ["encrypted_key", "header"]))' "${jwe}" >/dev/null; then
        fail "jwe recipients: ${headers}, protected ${protected}"
    fi
    bytes="$(jq '.recipients[0].encrypted_key | length * 3 / 4 | floor' "${jwe}")"
    ok "enc-multi: recipient headers ${headers}, protected ${protected}, no kid;" \
        "a ${bytes}-byte wrapped key, RSA $((bytes * 8))"
}

# Vulnerability scanning without the key. trivy builds the package inventory
# that vulnerability matching runs on; the inventory alone needs no
# vulnerability database, which changes daily. The cache starts empty.
TRIVY_IMAGE=docker.io/aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
trivy() {
    docker run --rm --network host --user "$(id -u):$(id -g)" -v "${BUILD}/trivy:/cache" "${TRIVY_IMAGE}" \
        image --cache-dir /cache --insecure --quiet --format cyclonedx "${REGISTRY}/${REPO}:$1"
}
packages() { jq -r '[.components[] | select(.type == "library") | .name] | sort | join(",")'; }

scan() {
    local t plain enc
    rm -rf "${BUILD}/trivy"
    mkdir -p "${BUILD}/trivy"
    echo "FINDING: trivy cannot analyse an encrypted layer, the scan fails:"
    for t in enc-jwe app-enc-top; do
        refused 'failed to extract the archive' trivy "${t}"
        ok "trivy on ${t}: fails, failed to extract the archive"
    done
    plain="$(trivy plain 2>/dev/null | packages)"
    [[ -n "${plain}" ]] || fail "no packages in the plaintext image"
    echo "FINDING: after a scan of the plaintext image, trivy reports its packages for the encrypted"
    echo "         one: its layer cache is keyed by the diff IDs of the unencrypted image config:"
    enc="$(trivy enc-jwe 2>/dev/null | packages)"
    [[ "${enc}" == "${plain}" ]] || fail "enc-jwe after plain: '${enc}'"
    ok "trivy on enc-jwe after plain: exit 0, the $(tr ',' '\n' <<<"${plain}" | wc -l) alpine packages" \
        "of the plaintext image"
}

# pkcs7 unwrap needs the certificate next to the private key.
decrypt() {
    local t
    copy --decryption-key "${KEYS}/enc.key" "$(ref enc-jwe)" "$(ref dec-jwe)"
    copy --decryption-key "${KEYS}/enc.key" --decryption-key "${KEYS}/enc.crt" "$(ref enc-pkcs7)" "$(ref dec-pkcs7)"
    for t in dec-jwe dec-pkcs7; do
        same_layers "$(ref "${t}")" "$(ref plain)" || fail "${t} differs from plaintext"
        ok "${t} matches plaintext layers"
    done
}

# Wrong key: skopeo fails. No key: skopeo copies the image still encrypted,
# which is the documented behaviour.
decrypt_expect_fail() {
    refused 'none of the private keys could be used' \
        copy --decryption-key "${KEYS}/wrong.key" "$(ref enc-jwe)" "$(ref dec-wrong)"
    ok "wrong key rejected: none of the private keys could be used"
    copy "$(ref enc-jwe)" "$(ref copy-nokey)"
    "${ASSERT}" "$(ref copy-nokey)" jwe >/dev/null
    ok "copy without key stays encrypted"
}

# Disconnected hand-off: registry, oci-archive, another repository. The
# manifest digest must survive, or references by digest break.
transport() {
    local tar="${BUILD}/enc-jwe.oci.tar" moved="docker://${REGISTRY}/transported:enc-jwe"
    rm -f "${tar}"
    copy "$(ref enc-jwe)" "oci-archive:${tar}:enc-jwe"
    copy "oci-archive:${tar}:enc-jwe" "${moved}"
    [[ "$(digest "$(ref enc-jwe)")" == "$(digest "${moved}")" ]] || fail "digest changed in transport"
    ok "oci-archive transport keeps digest $(digest "${moved}")"
    "${ASSERT}" "${moved}" jwe
}

# docker-archive has no place for encrypted media types or annotations.
transport_docker_archive() {
    rm -f "${BUILD}/enc-jwe.docker.tar"
    refused 'encryption required' copy "$(ref enc-jwe)" "docker-archive:${BUILD}/enc-jwe.docker.tar:enc-jwe"
    ok "docker-archive refused: $(message)"
}

rewrap() {
    echo "FINDING: skopeo cannot add a recipient to an encrypted image:"
    refused 'cannot be specified together' copy --decryption-key "${KEYS}/enc.key" \
        --encryption-key "jwe:${KEYS}/alt.pub" "$(ref enc-jwe)" "$(ref enc-rewrap-inplace)"
    ok "in-place re-wrap refused: $(message)"
}

# enc-rewrap: enc-jwe decrypted and encrypted again for two recipients
rewrap_new() {
    local a b
    a="$(digest "$(ref enc-jwe)")"
    b="$(digest "$(ref enc-rewrap)")"
    [[ -n "${a}" && -n "${b}" && "${a}" != "${b}" ]] || fail "new recipients kept the digest"
    [[ "$(blobs "$(ref enc-jwe)")" != "$(blobs "$(ref enc-rewrap)")" ]] || fail "re-encryption kept the layer blobs"
    ok "new recipients: new layer blobs, digest ${a} -> ${b}"
}

# A release of several encrypted images in one OCI layout, archived with tar
# and loaded into another repository, as a site would: skopeo reads each
# image from the tar by name, while writing to an oci-archive replaces it.
# skopeo warns about the compression of encrypted blobs; the warnings go to
# layout.err.
LAYOUT_IMAGES=(enc-jwe enc-pkcs7 app-enc-all app-enc-top)
layout() {
    local dir="${BUILD}/layout" site="docker://${REGISTRY}/site/${REPO}" t plain names base pub copies
    lcopy() { skopeo copy -q --multi-arch all "${TLS[@]}" "$@" 2>>"${dir}/layout.err" || fail "$(cat "${dir}/layout.err")"; }
    rm -rf "${dir}"
    mkdir -p "${dir}"

    echo "FINDING: every copy to an oci-archive destination replaces the archive:"
    for t in enc-jwe app-enc-all; do lcopy "$(ref "${t}")" "oci-archive:${dir}/two.tar:${t}"; done
    names="$(tar -xOf "${dir}/two.tar" index.json |
        jq -r '[.manifests[].annotations["org.opencontainers.image.ref.name"]] | join(",")')"
    [[ "${names}" == app-enc-all ]] || fail "oci-archive holds ${names}"
    ok "oci-archive after two writes holds only app-enc-all"

    for t in "${LAYOUT_IMAGES[@]}"; do lcopy "$(ref "${t}")" "oci:${dir}/release:${t}"; done
    tar -C "${dir}/release" -cf "${dir}/release.tar" .
    for t in "${LAYOUT_IMAGES[@]}"; do
        lcopy "oci-archive:${dir}/release.tar:${t}" "${site}:${t}"
        [[ "$(digest "$(ref "${t}")")" == "$(digest "${site}:${t}")" ]] || fail "${t} digest changed"
    done
    ok "${#LAYOUT_IMAGES[@]} encrypted images in one layout, loaded from the tar: digests kept"

    for t in "${LAYOUT_IMAGES[@]}"; do
        case "${t}" in app-*) plain=app-plain ;; *) plain=plain ;; esac
        lcopy --decryption-key "${KEYS}/enc.key" --decryption-key "${KEYS}/enc.crt" \
            "${site}:${t}" "docker://${REGISTRY}/site/dec:${t}"
        [[ "$(blobs "docker://${REGISTRY}/site/dec:${t}")" == "$(blobs "$(ref "${plain}")")" ]] ||
            fail "${t} decrypts to other blobs than ${plain}"
    done
    ok "every restored image decrypts to the exact plaintext layer blobs"

    # The blob of the alpine base layer in each image: its diff ID is in
    # every config, encrypted or not.
    echo "FINDING: each encrypted copy of a layer is a blob of its own, and the config names its plaintext:"
    base="$(skopeo inspect --config --tls-verify=false "$(ref plain)" | jq -r '.rootfs.diff_ids[0]')"
    pub="$(manifest "$(ref plain)" | jq -r '.layers[0].digest')"
    copies="$(for t in "${LAYOUT_IMAGES[@]}"; do
        paste <(skopeo inspect --config "oci:${dir}/release:${t}" | jq -r '.rootfs.diff_ids[]') \
            <(skopeo inspect --raw "oci:${dir}/release:${t}" | jq -r '.layers[].digest')
    done | awk -v b="${base}" '$1 == b {print $2}' | sort -u)"
    [[ "$(wc -l <<<"${copies}")" == "${#LAYOUT_IMAGES[@]}" && "$(grep -c "${pub}" <<<"${copies}")" == 1 ]] ||
        fail "alpine layer blobs: ${copies}"
    ok "the alpine layer is stored ${#LAYOUT_IMAGES[@]} times, encrypted in 3 images and plaintext in" \
        "app-enc-top; every config names its diff ID ${base:0:19}..."
}

# The site copy of the release decrypts to the build image's layers and
# kept the release digest.
promote() {
    local release site build
    copy --decryption-key provider:poc "docker://${SITE_RELEASE}:flow" "docker://${REGISTRY}/site/dec:flow"
    release="$(digest "docker://${RELEASE_REPO}:flow")"
    site="$(digest "docker://${SITE_RELEASE}:flow")"
    build="$(digest "docker://${BUILD_REPO}:plain")"
    [[ -n "${release}" && "${release}" == "${site}" && "${release}" != "${build}" ]] ||
        fail "release ${release}, site ${site}, build ${build}"
    same_layers "docker://${REGISTRY}/site/dec:flow" "docker://${BUILD_REPO}:plain" ||
        fail "site copy decrypts to other layers"
    ok "release encrypted on promotion, ${release:0:19}...; exported and imported with the digest kept," \
        "decrypts to the build layers"
}

# app-enc-top: only the product layer encrypted, the base layer the public
# alpine blob, unchanged.
app_top() {
    local m base
    m="$(manifest "$(ref app-enc-top)")"
    base="$(manifest "$(ref plain)" | jq -r '.layers[0].digest')"
    jq -e --arg base "${base}" '(.layers | length) == 2
        and (.layers[1].mediaType | endswith("+encrypted"))
        and .layers[1].annotations["org.opencontainers.image.enc.keys.jwe"] != null
        and (.layers[0].mediaType | endswith("+encrypted") | not)
        and .layers[0].digest == $base' <<<"${m}" >/dev/null ||
        fail "app-enc-top: not the product layer encrypted on the public alpine blob ${base}"
    ok "app-enc-top: product layer encrypted, base layer is the public alpine blob ${base}"
}

encrypt_layers() {
    local t
    [[ "$(manifest "$(ref app-enc-all)" | jq '.layers | length')" == 2 ]] || fail "app-enc-all: expected 2 layers"
    for t in app-enc-all app-enc-top; do
        copy --decryption-key "${KEYS}/enc.key" "$(ref "${t}")" "$(ref "dec-${t}")"
        same_layers "$(ref "dec-${t}")" "$(ref app-plain)" || fail "dec-${t} differs from app-plain"
        ok "${t} decrypts to the product image layers"
    done
}

# enc-many-1 has one recipient; enc-many-100 has 99 others and enc.pub last,
# the worst case for unwrapping, which tries recipients in order.
many_recipients() {
    local m counts layers t sj sp sr got
    echo "FINDING: the recipient count of every layer is readable without any key:"
    m="$(manifest "$(ref enc-many-100)")"
    counts="$(jq -r '[.layers[].annotations["org.opencontainers.image.enc.keys.jwe"]
        | @base64d | fromjson | .recipients | length] | unique | join(",")' <<<"${m}")"
    [[ "${counts}" == 100 ]] || fail "enc-many-100: recipient counts ${counts}"
    layers="$(jq '.layers | length' <<<"${m}")"
    ok "enc-many-100: 100 recipients on each of ${layers} layers, manifest $(size enc-many-100) bytes"
    for t in enc-many-1 enc-many-100; do
        copy --decryption-key "${KEYS}/enc.key" "$(ref "${t}")" "$(ref "dec-${t}")"
        same_layers "$(ref "dec-${t}")" "$(ref layers-plain)" || fail "dec-${t} differs from layers-plain"
        ok "${t} decrypts to the layers-plain blobs"
    done
    read -r sj sp sr <<<"$(slopes)"
    echo "FINDING: a customer key adds a recipient to every layer, per type; with RSA 3072 keys,"
    echo "         bytes per recipient and layer (pkcs11 with SHA-1 OAEP):"
    got="$(awk -v j="${sj}" -v p="${sp}" -v r="${sr}" -v l="${layers}" \
        'BEGIN {printf "jwe %d, pkcs11 %d, provider rsa %d", j / l, p / l, r / l}')"
    [[ "${got}" == "${SIZES}" ]] || fail "recipient sizes: ${got}, README: ${SIZES}"
    ok "${got}"
    echo "FINDING: the 4 MiB manifest limit of registry:3 bounds the key set; RSA 3072 customer keys"
    echo "         that fit a ${layers}-layer image, by the recipient types each key has:"
    got="jwe $(capacity enc-many-1 "${sj}"), pkcs11 $(capacity enc-many-1-pkcs11 "${sp}")"
    got+=", provider $(capacity enc-many-1-rsa "${sr}"), jwe and pkcs11 $(capacity enc-many-1-dual "${sj}+${sp}")"
    [[ "${got}" == "${FIT}" ]] || fail "capacity: ${got}, README: ${FIT}"
    ok "computed: ${got} (jwe on a base with one RSA 4096 key); all three exactly by manifest-limit"
}

# The numbers README.md states; a change upstream fails the run.
SIZES="jwe 755, pkcs11 733, provider rsa 713"
FIT="jwe 553, pkcs11 571, provider 586, jwe and pkcs11 281"
FIT_ALL=190

# All three recipient types for n customer keys, built locally in an OCI
# layout: SITE_KEY repeated, as the size of a recipient does not depend on
# which RSA 3072 key it is. The estimate from the slopes is off by a few
# bytes per key, so a first build at the estimate gives the exact slope.
# That number fits and is pushed once; one more key is over 4 MiB and
# refused.
manifest_limit() {
    local sj sp sr n estimate dir="${BUILD}/many-limit" size since
    read -r sj sp sr <<<"$(slopes)"
    estimate="$(capacity enc-many-1-all "${sj}+${sp}+${sr}")"
    rm -rf "${BUILD}/many-limit"
    all_types "${estimate}" "oci:${dir}:fit"
    size="$(skopeo inspect --raw "oci:${dir}:fit" | wc -c)"
    n="$(capacity enc-many-1-all "(${size} - $(size enc-many-1-all)) / (${estimate} - 1)")"
    echo "FINDING: ${n} customer keys with jwe, pkcs11 and provider recipients fit a ten-layer manifest;"
    echo "         with one more it is over 4 MiB, and registry:3 refuses the push:"
    [[ "${n}" == "${FIT_ALL}" ]] || fail "${n} keys fit, README: ${FIT_ALL}"
    if ((n != estimate)); then
        all_types "${n}" "oci:${dir}:fit"
        size="$(skopeo inspect --raw "oci:${dir}:fit" | wc -c)"
    fi
    "${ASSERT}" "oci:${dir}:fit" jwe pkcs11 provider.rsa >/dev/null
    ((size <= LIMIT)) || fail "${n} keys: manifest ${size} bytes"
    stored "$(ref enc-many-limit)" || copy "oci:${dir}:fit" "$(ref enc-many-limit)"
    "${ASSERT}" "$(ref enc-many-limit)" jwe pkcs11 provider.rsa >/dev/null
    ok "${n} keys: manifest ${size} bytes, pushed"
    all_types "$((n + 1))" "oci:${dir}:over"
    "${ASSERT}" "oci:${dir}:over" jwe pkcs11 provider.rsa >/dev/null
    size="$(skopeo inspect --raw "oci:${dir}:over" | wc -c)"
    ((size > LIMIT)) || fail "$((n + 1)) keys: manifest only ${size} bytes"
    since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    refused 'manifest invalid' copy "oci:${dir}:over" "$(ref enc-many-over)"
    docker logs --since "${since}" "${REGISTRY_NAME}" 2>&1 | grep -q 'request body too large' ||
        fail "registry log does not show the body size limit"
    ! stored "$(ref enc-many-over)" || fail "enc-many-over was stored"
    ok "$((n + 1)) keys: manifest ${size} bytes, push refused, request body too large"
    rm -rf "${BUILD}/many-limit"
}

# The manifest size limit of registry:3, distribution's maxManifestBodySize
LIMIT=4194304
# size <tag>: manifest size in bytes
size() { manifest "$(ref "$1")" | wc -c; }
# slopes: bytes per customer key over the whole manifest, jwe pkcs11 provider;
# enc-many-100 has 99 RSA 3072 keys more than enc-many-1, the 99 images 98
slopes() {
    awk -v j1="$(size enc-many-1)" -v j="$(size enc-many-100)" -v p1="$(size enc-many-1-pkcs11)" \
        -v p="$(size enc-many-99-pkcs11)" -v r1="$(size enc-many-1-rsa)" -v r="$(size enc-many-99-rsa)" \
        'BEGIN {printf "%f %f %f\n", (j - j1) / 99, (p - p1) / 98, (r - r1) / 98}'
}
# capacity <one-key tag> <bytes per key>: the keys under LIMIT
capacity() { awk -v b="$(size "$1")" -v l="${LIMIT}" "BEGIN {print 1 + int((l - b) / ($2))}"; }
# all_types <n> <destination>: layers-plain for n keys, every type
all_types() {
    local keys=() i
    for ((i = 0; i < $1; i++)); do
        keys+=(--encryption-key "jwe:${KEYS}/many/${SITE_KEY}.pub" --encryption-key "pkcs11:${KEYS}/many/${SITE_KEY}.pub"
            --encryption-key "provider:rsa:${SITE_KEY}")
    done
    copy "${keys[@]}" "$(ref layers-plain)" "$2"
}

# skopeo copies the chart artifact but encrypts only image layer media types.
artifacts() {
    local a b
    copy "${CHART_REF}:0.1.0" "${CHART_REF}:copy"
    a="sha256:$(manifest "${CHART_REF}:0.1.0" | sha256sum | cut -d' ' -f1)"
    b="sha256:$(manifest "${CHART_REF}:copy" | sha256sum | cut -d' ' -f1)"
    [[ "${a}" == "${b}" ]] || fail "chart copy changed the digest"
    ok "skopeo copies the Helm chart artifact unchanged, ${a}"
    echo "FINDING: skopeo cannot encrypt a Helm chart; only image layer media types encrypt:"
    refused "no counterpart for mediatype: \"${CHART_LAYER}" \
        copy --encryption-key "jwe:${KEYS}/enc.pub" "${CHART_REF}:0.1.0" "${CHART_REF}:enc"
    ! stored "${CHART_REF}:enc" || fail "an encrypted chart was stored"
    ok "chart encryption refused: no counterpart for mediatype ${CHART_LAYER}, nothing stored"
}

# chart-enc: the chart as the layer of an encrypted image. Helm consumes only
# its own media types, so the operator decrypts and extracts the chart first.
chart_image() {
    local dir="${BUILD}/chart-dec" layer
    echo "FINDING: Helm cannot pull the chart wrapped in an image, so decryption is a separate step:"
    refused 'minimum number of descriptors' helm pull "oci://${REGISTRY}/${REPO}@$(digest "$(ref chart-enc)")" \
        --plain-http -d "${BUILD}"
    ok "helm pull of chart-enc refused: not a Helm chart manifest"
    rm -rf "${dir}"
    mkdir -p "${dir}"
    copy --decryption-key "${KEYS}/enc.key" "$(ref chart-enc)" "dir:${dir}/image"
    layer="$(jq -r '.layers[0].digest | sub("sha256:"; "")' "${dir}/image/manifest.json")"
    tar -xzf "${dir}/image/${layer}" -C "${dir}"
    helm template "${dir}/chart/poc-chart-0.1.0.tgz" | grep -q 'content: poc-chart-content' ||
        fail "decrypted chart does not render"
    ok "chart-enc decrypted with skopeo and extracted; helm template renders it"
    rm -rf "${dir}"
}

# multi-plain: the plaintext multi-arch image, an index of the pinned
# linux/amd64 and linux/arm64 alpine manifests. skopeo writes no index of its
# own making, so the index is assembled in an OCI layout and copied with all
# platforms.
multi_plain() {
    local dir="${BUILD}/multi-layout" idx d
    rm -rf "${dir}"
    mkdir -p "${dir}"
    skopeo copy -q "docker://${SRC_IMAGE}" "oci:${dir}:amd64"
    skopeo copy -q "docker://${SRC_IMAGE_ARM64}" "oci:${dir}:arm64"
    idx="$(jq -c '{schemaVersion: 2, mediaType: "application/vnd.oci.image.index.v1+json",
        manifests: [.manifests[] | {mediaType, digest, size,
        platform: {architecture: .annotations["org.opencontainers.image.ref.name"], os: "linux"}}]}' \
        "${dir}/index.json")"
    d="$(printf '%s' "${idx}" | sha256sum | cut -d' ' -f1)"
    printf '%s' "${idx}" >"${dir}/blobs/sha256/${d}"
    jq --arg d "sha256:${d}" --argjson s "${#idx}" '.manifests += [{mediaType: "application/vnd.oci.image.index.v1+json",
        digest: $d, size: $s, annotations: {"org.opencontainers.image.ref.name": "multi"}}]' \
        "${dir}/index.json" >"${dir}/index.new"
    mv "${dir}/index.new" "${dir}/index.json"
    copy --multi-arch all "oci:${dir}:multi" "$(ref multi-plain)"
    rm -rf "${dir}"
    echo "OK: multi-arch image at ${REGISTRY}/${REPO}:multi-plain, linux/amd64 and linux/arm64"
}

# platforms <ref>: "<architecture> <manifest digest>" per platform of an index
platforms() { manifest "$1" | jq -r '.manifests[] | "\(.platform.architecture) \(.digest)"' | sort; }
# config <ref>: the config digest of an image manifest
config() { manifest "$1" | jq -r .config.digest; }

# multi-enc: multi-plain encrypted with --multi-arch all
multi_arch() {
    local repo="docker://${REGISTRY}/${REPO}" arch d p dec="docker://${REGISTRY}/dec/${REPO}:multi" host out
    [[ "$(manifest "$(ref multi-enc)" | jq -r .mediaType)" == application/vnd.oci.image.index.v1+json &&
        "$(platforms "$(ref multi-enc)" | cut -d' ' -f1 | paste -sd,)" == amd64,arm64 ]] ||
        fail "multi-enc is not an index of amd64 and arm64"
    ok "multi-enc: the index stays plaintext and lists linux/amd64 and linux/arm64"
    while read -r arch d; do
        p="$(platforms "$(ref multi-plain)" | awk -v a="${arch}" '$1 == a {print $2}')"
        [[ "${d}" != "${p}" && "$(config "${repo}@${d}")" == "$(config "${repo}@${p}")" ]] ||
            fail "${arch}: manifest ${d}, plaintext ${p}"
    done < <(platforms "$(ref multi-enc)")
    ok "multi-enc: each platform image has a new manifest digest and the config of its plaintext platform"
    copy --multi-arch all --decryption-key provider:poc "$(ref multi-enc)" "${dec}"
    while read -r arch d; do
        p="$(platforms "$(ref multi-plain)" | awk -v a="${arch}" '$1 == a {print $2}')"
        [[ "$(blobs "docker://${REGISTRY}/dec/${REPO}@${d}")" == "$(blobs "${repo}@${p}")" ]] ||
            fail "${arch} decrypts to other blobs"
    done < <(platforms "${dec}")
    ok "multi-enc decrypts, every platform, to the exact plaintext layer blobs"
    echo "FINDING: without --multi-arch all, skopeo encrypts the host platform alone and writes it"
    echo "         as a single image, without a warning; the other platforms are dropped:"
    host="$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
    rm -rf "${BUILD}/multi-system"
    out="$(skopeo copy -q --src-tls-verify=false --encryption-key provider:poc:"${KMS_KEY}" \
        "$(ref multi-plain)" "oci:${BUILD}/multi-system:enc" 2>&1)" || fail "multi-system: ${out}"
    [[ -z "${out}" ]] || fail "skopeo warned: ${out}"
    [[ "$(skopeo inspect --raw "oci:${BUILD}/multi-system:enc" | jq -r '.mediaType, (.manifests | length)' |
        paste -sd' ')" == "application/vnd.oci.image.manifest.v1+json 0" &&
        "$(skopeo inspect --config "oci:${BUILD}/multi-system:enc" | jq -r .architecture)" == "${host}" ]] ||
        fail "multi-system is not a single ${host} image"
    "${ASSERT}" "oci:${BUILD}/multi-system:enc" provider.poc >/dev/null
    rm -rf "${BUILD}/multi-system"
    ok "without --multi-arch all: one encrypted linux/${host} image, no index, the other platform gone," \
        "nothing on stderr"
}

# An encrypted image and the plaintext image it came from: encryption
# rewrites layers and manifest but copies the config, which names the
# plaintext diff IDs, unchanged.
CONFIG_PAIRS=(enc-jwe:plain enc-pkcs7:plain enc-pkcs11:plain enc-dual:plain enc-provider:plain
    app-enc-all:app-plain app-enc-top:app-plain)
config_link() {
    local pair e p
    echo "FINDING: encryption keeps the image config: the encrypted image's config digest is that of"
    echo "         the plaintext image it came from, readable without a key:"
    for pair in "${CONFIG_PAIRS[@]}"; do
        e="$(ref "${pair%%:*}")"
        p="$(ref "${pair##*:}")"
        [[ "$(digest "${e}")" != "$(digest "${p}")" && "$(config "${e}")" == "$(config "${p}")" ]] ||
            fail "${pair}: configs $(config "${e}") and $(config "${p}")"
    done
    e="docker://${RELEASE_REPO}:flow"
    p="docker://${BUILD_REPO}:plain"
    [[ "$(digest "${e}")" != "$(digest "${p}")" && "$(config "${e}")" == "$(config "${p}")" ]] ||
        fail "release: configs $(config "${e}") and $(config "${p}")"
    ok "${#CONFIG_PAIRS[@]} encrypted images and the release encrypted on promotion: new manifest" \
        "digests, each with the config digest of its plaintext image"
}

check="${1:?check}"
"${check//-/_}"
