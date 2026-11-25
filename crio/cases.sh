#!/usr/bin/env bash
# CRI-O decryption cases. Runs INSIDE the VM, as the poc user with sudo.
# Every case sets the key directory it needs and removes all images first, so
# cases are independent and repeatable.
#
# usage: cases.sh <registry/repo> <enc-jwe digest> <base layer ID> [release|distro]
#   release  the CRI-O release bundle, every case
#   distro   a distribution package of CRI-O, the PKCS#11 cases only

set -u

R="${1:?registry/repo}"
JWE_DIGEST="${2:?enc-jwe digest}"
LAYER="${3:?base layer ID}"
MODE="${4:-release}"
KEYS=/etc/crio/keys
fail=0

# The kubelet removes pods it did not create, including the crictl test pod.
# Pause it for these cases; the control plane containers keep running.
if systemctl is-active --quiet kubelet; then
    sudo systemctl stop kubelet
    trap 'sudo systemctl start kubelet' EXIT
fi

# Only POC images and the POC test pod are touched: the VM also runs a
# kubeadm control plane on the same CRI-O.
clear_images() {
    sudo crictl images | awk -v r="${R%%/*}/" 'index($1, r) == 1 {print $3}' |
        xargs -r sudo crictl rmi >/dev/null 2>&1
}
clear_pod() {
    sudo crictl pods --name '^poc$' -q | xargs -r sudo crictl rmp -f >/dev/null 2>&1
}

# keys <file>...: exactly these files from /tmp/poc-keys in the key directory
keys() {
    sudo mkdir -p "${KEYS}"
    sudo rm -f "${KEYS}/enc.key" "${KEYS}/enc.crt" "${KEYS}/wrong.key" "${KEYS}/enc.yaml" "${KEYS}/tpm.yaml"
    for f in "$@"; do
        sudo install -m 600 "/tmp/poc-keys/${f}" "${KEYS}/${f}"
    done
}

# expect <name> <ref> ok|fail [regex]
expect() {
    local name="$1" ref="$2" want="$3" regex="${4:-}" out got
    clear_images
    if out="$(sudo crictl pull "${ref}" 2>&1)"; then got=ok; else got=fail; fi
    out="$(tr '\n' ' ' <<<"${out}")"
    if [[ "${got}" != "${want}" ]]; then
        echo "[FAIL] ${name}: expected ${want}, got ${got}: ${out:0:300}"
        fail=1
    elif [[ -n "${regex}" ]] && ! grep -Eq "${regex}" <<<"${out}"; then
        echo "[FAIL] ${name}: ${got}, but not with /${regex}/: ${out:0:300}"
        fail=1
    else
        echo "[OK] ${name}: ${got}${regex:+, matched /${regex}/}"
    fi
}

# run_cached <name>: start a container from the already pulled enc-jwe image
run_cached() {
    local pod ctr out
    cat >/tmp/poc-pod.json <<EOF
{"metadata":{"name":"poc","namespace":"default","uid":"poc"},
 "linux":{"security_context":{"namespace_options":{"network":2}}}}
EOF
    cat >/tmp/poc-ctr.json <<EOF
{"metadata":{"name":"poc"},"image":{"image":"${R}:enc-jwe"},
 "command":["cat","/etc/alpine-release"]}
EOF
    clear_pod
    pod="$(sudo crictl runp /tmp/poc-pod.json 2>/dev/null)" &&
        ctr="$(sudo crictl create "${pod}" /tmp/poc-ctr.json /tmp/poc-pod.json 2>/dev/null)" &&
        sudo crictl start "${ctr}" >/dev/null && sleep 2 &&
        out="$(sudo crictl logs "${ctr}" 2>/dev/null)"
    clear_pod
    if [[ -n "${out:-}" ]]; then
        echo "[OK] $1: container ran, /etc/alpine-release = ${out}"
    else
        echo "[FAIL] $1: container did not run"
        fail=1
    fi
}

# The SoftHSM2 token holding enc.key, created once.
hsm_token() {
    sudo softhsm2-util --show-slots 2>/dev/null | grep -q 'Label: *poc *$' && return 0
    if ! { sudo softhsm2-util --init-token --free --label poc --pin 1234 --so-pin 1234 >/dev/null &&
        sudo softhsm2-util --import /tmp/poc-keys/enc.key --token poc --label enc --id 01 \
            --pin 1234 >/dev/null; }; then
        sudo softhsm2-util --delete-token --token poc >/dev/null 2>&1
        echo "[FAIL] SoftHSM2 token"
        exit 1
    fi
}

NOKEY='missing private key|none of the private keys could be used'

if [[ "${MODE}" == distro ]]; then
    hsm_token
    echo "FINDING: the distribution's dynamically linked CRI-O, the same version as"
    echo "         the release binary, decrypts with the key in the HSM, no key file:"
    keys enc.yaml
    expect pkcs11-with-token "${R}:enc-pkcs11" ok
    expect dual-with-token "${R}:enc-dual" ok
    expect jwe-with-token-only "${R}:enc-jwe" fail "${NOKEY}"
    echo "The same CRI-O decrypts with the key in the software TPM, through tpm2-pkcs11:"
    sizes="$(for b in 2048 3072 4096; do
        if sudo tpm2_testparms -T tabrmd:bus_type=system "rsa${b}" >/dev/null 2>&1; then echo "${b}"; fi
    done | paste -sd,)"
    if [[ "${sizes}" == 2048,3072 ]]; then
        echo "[OK] TPM RSA sizes by tpm2_testparms: ${sizes}"
    else
        echo "[FAIL] TPM RSA sizes: ${sizes}"
        fail=1
    fi
    keys tpm.yaml
    expect pkcs11-with-tpm "${R}:enc-next" ok
    expect jwe-with-tpm-only "${R}:enc-jwe" fail "${NOKEY}"
    clear_images
    exit "${fail}"
fi

keys enc.key
expect jwe-with-key "${R}:enc-jwe" ok
expect many-100-key-last "${R}:enc-many-100" ok
keys enc.key enc.crt
expect pkcs7-with-key-and-cert "${R}:enc-pkcs7" ok
keys enc.key
echo "FINDING: pkcs7 decryption needs the recipient certificate next to the private key:"
expect pkcs7-without-cert "${R}:enc-pkcs7" fail "${NOKEY}"
keys wrong.key
expect jwe-wrong-key "${R}:enc-jwe" fail "${NOKEY}"
keys
expect jwe-no-key "${R}:enc-jwe" fail "${NOKEY}"
sudo ln -s /tmp/poc-keys/enc.key "${KEYS}/enc.key"
echo "FINDING: CRI-O rejects a symlinked key file:"
expect jwe-symlinked-key "${R}:enc-jwe" fail 'symbolic links not supported'

echo "FINDING: CRI-O cannot pull an encrypted image by digest:"
keys enc.key
expect jwe-by-digest "${R}@${JWE_DIGEST}" fail 'Destination specifies a digest'

echo "FINDING: unlike containerd, CRI-O decrypts even when the plaintext layers"
echo "         are already present, so a node without the key cannot run it:"
keys
expect plain-first "${R}:plain" ok
out="$(sudo crictl pull "${R}:enc-jwe" 2>&1)" && got=ok || got=fail
if [[ "${got}" == fail ]] && grep -Eq "${NOKEY}" <<<"${out}"; then
    echo "[OK] jwe-after-plaintext-no-key: fail, matched /${NOKEY}/"
else
    echo "[FAIL] jwe-after-plaintext-no-key: expected decryption failure, got ${got}: ${out:0:300}"
    fail=1
fi

echo "FINDING: a cached decrypted image runs without the key on the node:"
keys enc.key
expect cache-fill "${R}:enc-jwe" ok
keys
run_cached jwe-cached-no-key

keys enc.key
expect at-rest-fill "${R}:enc-jwe" ok
f="/var/lib/containers/storage/overlay/${LAYER#sha256:}/diff/etc/alpine-release"
v="$( [[ -n "${f}" ]] && sudo cat "${f}" 2>/dev/null || true)"
if [[ -n "${v}" ]]; then
    echo "FINDING: plaintext layer on the node: ${f} = ${v}"
else
    echo "[FAIL] plaintext-at-rest: no readable plaintext layer in storage"
    fail=1
fi

hsm_token

echo "FINDING: the static CRI-O release binary cannot load a PKCS#11 module:"
keys enc.yaml
expect pkcs11-with-token "${R}:enc-pkcs11" fail 'Please check module path'
keys enc.key
expect dual-with-key-file "${R}:enc-dual" ok

echo "Keyprovider: the static release binary runs the provider command:"
sudo install -d -m 700 /etc/poc-kms
sudo install -m 600 /tmp/poc-keys/kms.key /etc/poc-kms/image-key.key
keys
expect provider-no-key-file "${R}:enc-provider" ok
sudo rm -f /etc/poc-kms/image-key.key
expect provider-kms-down "${R}:enc-provider" fail 'KMS unavailable'

echo "Post-quantum: the provider unwraps with the X-Wing private key:"
sudo install -d -m 700 /etc/poc-pq
sudo install -m 600 /tmp/poc-keys/pq.key /etc/poc-pq/image-pq.key
expect pq-no-key-file "${R}:enc-pq" ok
sudo rm -f /etc/poc-pq/image-pq.key
expect pq-key-removed "${R}:enc-pq" fail 'image-pq.key: no such file'
echo "FINDING: on CRI-O too, an X-Wing key in the key directory breaks all pulls,"
echo "         plaintext images included:"
keys enc.key
sudo install -m 600 /tmp/poc-keys/pq.key "${KEYS}/image-pq.key"
expect jwe-with-pq-key-file "${R}:enc-jwe" fail 'Unknown decryption key type'
expect plain-with-pq-key-file "${R}:plain" fail 'Unknown decryption key type'
sudo rm -f "${KEYS}/image-pq.key"

clear_images
exit "${fail}"
