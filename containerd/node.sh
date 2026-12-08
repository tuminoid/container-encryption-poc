#!/usr/bin/env bash
# Node setup, and the containerd/ cases that change a node's state and restore it,
# on the kind workers, each selected by its poc-key label. The plain cases
# are expect-pod.sh lines in the Makefile.
#
# usage: node.sh transfer-node | local-node | hsm-token
#        node.sh no-fallback | plaintext-at-rest
#        node.sh without <file> <command...> | without-token <command...>
#        node.sh with <directory> <file>... -- <command...>
#        node.sh hsm-no-config <image> | provider-keys <image>
#        node.sh key-change <old key image> <new key image>
#        node.sh hsm-rsa4096 | tpm-sizes
#
# environment, exported by the Makefile: KUBECONFIG, KEYS, NODES, HSM_PIN,
#   CLUSTER_REGISTRY, CHAIN (diff ID of the alpine base layer), TPM_IMAGE

set -euo pipefail

: "${KUBECONFIG:?}" "${KEYS:?}" "${NODES:?}" "${HSM_PIN:?}" "${CLUSTER_REGISTRY:?}" "${CHAIN:?}" "${TPM_IMAGE:?}"
HERE="$(cd "$(dirname "$0")" && pwd)"
EXPECT="${HERE}/expect-pod.sh"

ok() { echo "[OK] $*"; }
fail() {
    echo "[FAIL] $*"
    exit 1
}
# node <poc-key>: the kind node name
node() { kubectl get node -l "poc-key=$1" -o jsonpath='{.items[0].metadata.name}'; }
clear_node() { "${HERE}/clear-node.sh" "$1" "${CLUSTER_REGISTRY}" "${CHAIN}"; }
# on_exit <command...>: run the command, with its arguments as they are now,
# when the script ends, before the ones registered earlier
ON_EXIT=
on_exit() {
    ON_EXIT="$(printf '%q ' "$@"); ${ON_EXIT}"
    trap -- "${ON_EXIT}" EXIT
}
# p11 <node> <args...>: pkcs11-tool on the SoftHSM2 token poc
p11() {
    docker exec "$1" pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
        --token-label poc --login --pin "${HSM_PIN}" "${@:2}"
}

# kind sets discard_unpacked_layers = true, which makes containerd fall back
# from the Transfer Service to the local pull path. Undo that on one node to
# exercise the Transfer Service, the containerd default since 2.1.
transfer_node() {
    local n
    n="$(node transfer)"
    docker exec "${n}" grep -q 'discard_unpacked_layers = false' /etc/containerd/config.toml && return
    docker exec "${n}" sed -i 's/discard_unpacked_layers = true/discard_unpacked_layers = false/' \
        /etc/containerd/config.toml
    docker exec "${n}" systemctl restart containerd
    echo "OK: ${n} pulls through the Transfer Service"
}

# The configuration a production containerd node needs, independent of kind's
# implicit fallback: migrate the kind version 2 file to the current format,
# keep unpacked layers, and select the local pull path explicitly. In a
# version 2 file use_local_image_pull is silently ignored.
local_node() {
    local n effective
    n="$(node local)"
    if ! docker exec "${n}" grep -q 'use_local_image_pull = true' /etc/containerd/config.toml; then
        docker exec "${n}" sh -c 'containerd config migrate 2>/dev/null |
            sed -e "s/discard_unpacked_layers = true/discard_unpacked_layers = false/" \
                -e "s/use_local_image_pull = false/use_local_image_pull = true/" >/tmp/config.toml &&
            cp /tmp/config.toml /etc/containerd/config.toml'
        docker exec "${n}" systemctl restart containerd
        echo "OK: ${n} pulls locally by explicit configuration"
    fi
    effective="$(docker exec "${n}" containerd config dump 2>/dev/null)"
    if ! grep -q 'use_local_image_pull = true' <<<"${effective}" ||
        ! grep -q 'discard_unpacked_layers = false' <<<"${effective}"; then
        fail "${n}: explicit local pull configuration not effective"
    fi
}

# The site imports the delivered private key into its HSM once; afterwards
# the key exists only in the token. The PIN sits in the node key file. This
# key is RSA 4096, which pkcs11-tool 0.26 cannot unwrap, see key-change, so
# it is imported in plaintext.
hsm_token() {
    local n
    n="$(node hsm)"
    docker exec "${n}" softhsm2-util --show-slots 2>/dev/null | grep -q 'Label: *poc *$' && return
    docker exec -i "${n}" sh -c "set -e; umask 077; cat > /root/enc.key
        softhsm2-util --init-token --free --label poc --pin ${HSM_PIN} --so-pin ${HSM_PIN} >/dev/null &&
        softhsm2-util --import /root/enc.key --token poc --label enc --id 01 --pin ${HSM_PIN} >/dev/null ||
            { softhsm2-util --delete-token --token poc >/dev/null; rm -f /root/enc.key; exit 1; }
        rm -f /root/enc.key" <"${KEYS}/enc.key"
    echo "OK: enc.key imported into the SoftHSM2 token on ${n}"
}

# The local node decrypted through its explicit setting: containerd did not
# log kind's implicit fallback.
no_fallback() {
    local n pid log
    n="$(node local)"
    pid="$(docker exec "${n}" systemctl show -p MainPID --value containerd)"
    log="$(docker exec "${n}" journalctl --no-pager "_PID=${pid}")" || fail "${n}: no containerd journal"
    ! grep -q 'Falling back to local image pull' <<<"${log}" ||
        fail "${n} used the implicit fallback, not the explicit setting"
    ok "${n}: local pull by explicit setting, no implicit fallback"
}

# Unpacked layers are plaintext in the node snapshotter. The snapshot of the
# decrypted base layer is located through a temporary read-only view.
plaintext_at_rest() {
    local n dir version
    n="$(node right)"
    docker exec "${n}" ctr -n k8s.io snapshots rm poc-at-rest >/dev/null 2>&1 || true
    docker exec "${n}" ctr -n k8s.io snapshots view poc-at-rest "${CHAIN}" >/dev/null
    dir="$(docker exec "${n}" ctr -n k8s.io snapshots mounts /mnt poc-at-rest | grep -o '/var/lib/containerd/[^ ]*/fs')"
    docker exec "${n}" ctr -n k8s.io snapshots rm poc-at-rest >/dev/null
    version="$(docker exec "${n}" cat "${dir}/etc/alpine-release")"
    [[ -n "${version}" ]] || fail "no plaintext found in ${dir}"
    echo "FINDING: plaintext on ${n}: ${dir}/etc/alpine-release = ${version}"
}

# without <file> <command...>: run the command with the file moved away
without() {
    local f="$1"
    shift
    mv "${f}" "${f}.off"
    on_exit mv "${f}.off" "${f}"
    "$@"
}

# without-token <command...>: run the command with the hsm node's SoftHSM2
# token deleted, and import enc.key into a new one afterwards
without_token() {
    docker exec "$(node hsm)" softhsm2-util --delete-token --token poc >/dev/null
    on_exit hsm_token
    "$@"
}

# with <directory> <file>... -- <command...>: run the command with copies of
# the files in the directory, a node key directory
with() {
    local dir="$1" files=()
    shift
    while [[ "$1" != -- ]]; do
        files+=("${dir}/${1##*/}")
        install -m 600 "$1" "${dir}/"
        shift
    done
    shift
    on_exit rm -f "${files[@]}"
    "$@"
}

# Without the OCICRYPT_CONFIG file, a PKCS#11 key file next to an ordinary
# key file breaks decryption with both; the /etc/ocicrypt-pkcs11.conf named
# in the ocicrypt source is in place and not read.
hsm_no_config() {
    local n conf=/etc/containerd/ocicrypt/ocicrypt.conf
    n="$(node hsm)"
    docker exec "${n}" test -f /etc/ocicrypt-pkcs11.conf || fail "${n}: no /etc/ocicrypt-pkcs11.conf"
    docker exec "${n}" mv "${conf}" "${conf}.off"
    on_exit docker exec "${n}" mv "${conf}.off" "${conf}"
    with "${NODES}/hsm" "${KEYS}/enc.key" -- "${EXPECT}" jwe-hsm-no-config "$1" hsm pullfail 'No ocicrypt config file was found'
}

# ocicrypt hands the provider every private key file of the key directory;
# the provider logs a hash prefix of each.
provider_keys() {
    local n log k
    n="$(node provider)"
    docker exec "${n}" sh -c ': > /var/log/poc-keyprovider.log'
    (with "${NODES}/provider" "${KEYS}/enc.key" "${KEYS}/alt.key" -- \
        "${EXPECT}" provider-with-key-files "$1" provider running)
    log="$(docker exec "${n}" cat /var/log/poc-keyprovider.log)"
    grep -q 'privkeys=2:' <<<"${log}" || fail "provider did not receive 2 private keys: ${log}"
    for k in enc alt; do
        grep -q "sha256:$(sha256sum "${KEYS}/${k}.key" | cut -c1-16)" <<<"${log}" ||
            fail "provider did not receive ${k}.key"
    done
    ok "provider received both key files from the key directory, enc.key and alt.key"
}

# change_reset: the token as hsm-token leaves it
change_reset() {
    docker exec "$(node hsm)" softhsm2-util --delete-token --token poc >/dev/null
    rm -f "${NODES}/hsm/next.yaml"
    hsm_token
}

# A customer key replaced: the new key reaches the token wrapped, the node
# holds the old and the new key, and destroying the old key in the token
# retires the images encrypted to it. Ends with the token as hsm-token leaves
# it.
key_change() {
    local n old="$1" new="$2"
    n="$(node hsm)"
    on_exit change_reset
    "${HERE}/hsm-deliver.sh" "${n}" "${HSM_PIN}" "${KEYS}/next.key" next 02
    sed 's/object=enc;/object=next;/' "${NODES}/hsm/enc.yaml" >"${NODES}/hsm/next.yaml"
    echo "The old and the new customer key on the node, both releases run:"
    clear_node hsm
    "${EXPECT}" old-key-on-hsm "${old}" hsm running
    clear_node hsm
    "${EXPECT}" new-key-on-hsm "${new}" hsm running
    echo "The old key destroyed in the token, its URI file left: the old release"
    echo "no longer pulls, the new one does:"
    p11 "${n}" --delete-object --type privkey --label enc >/dev/null 2>&1
    clear_node hsm
    "${EXPECT}" old-key-retired "${old}" hsm pullfail \
        "Could not find any object with label 'enc'|wrong diff id \"sha256:e3b0c442"
    clear_node hsm
    "${EXPECT}" new-key-after-retire "${new}" hsm running
}

# A wrapped RSA 4096 key does not reach the SoftHSM2 token.
hsm_rsa4096() {
    local out
    echo "FINDING: a wrapped RSA 4096 key does not import with pkcs11-tool 0.26, an RSA"
    echo "         3072 key does; the replacement customer key is RSA 3072:"
    if out="$("${HERE}/hsm-deliver.sh" "$(node hsm)" "${HSM_PIN}" "${KEYS}/wrong.key" wrong 03 2>&1)"; then
        fail "wrapped RSA 4096 key accepted"
    fi
    grep -q CKR_GENERAL_ERROR <<<"${out}" || fail "wrapped RSA 4096 key: ${out}"
    ok "wrapped RSA 4096 key refused, matched /CKR_GENERAL_ERROR/"
}

# The RSA sizes the software TPM reports it supports, and a wrapped RSA 4096
# key failing at import.
tpm_sizes() {
    local n sizes out
    n="$(node tpm)"
    echo "FINDING: the software TPM takes RSA 2048 and 3072, not 4096: enc.key cannot"
    echo "         be imported; the TPM node holds the RSA 3072 replacement key:"
    sizes="$(for b in 2048 3072 4096; do
        if docker exec "${n}" tpm2_testparms -T tabrmd:bus_type=system "rsa${b}" >/dev/null 2>&1; then echo "${b}"; fi
    done | paste -sd,)"
    [[ "${sizes}" == 2048,3072 ]] || fail "TPM RSA sizes: ${sizes}"
    ok "TPM RSA sizes by tpm2_testparms: ${sizes}"
    if out="$("${HERE}/tpm-deliver.sh" "docker exec -i ${n} sh" "${TPM_IMAGE}" "${HSM_PIN}" \
        "${KEYS}/wrong.key" wrong 2>&1)"; then
        fail "wrapped RSA 4096 key imported into the TPM"
    fi
    grep -q 'value is out of range' <<<"${out}" || fail "wrapped RSA 4096 key: ${out}"
    ok "wrapped RSA 4096 key refused by tpm2_import: value is out of range"
}

command="${1:?command}"
shift
"${command//-/_}" "$@"
