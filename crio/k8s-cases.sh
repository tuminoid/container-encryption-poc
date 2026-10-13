#!/usr/bin/env bash
# Kyverno admission plus CRI-O decryption on a single-node kubeadm cluster.
# Runs INSIDE the VM, as the poc user with kubectl configured.
#
# usage: k8s-cases.sh <registry/repo> <policy-dir>
#   policy-dir holds pin.yaml (Kyverno defaults, mutateDigest and
#   verifyDigest on) and tag.yaml (both off).

set -u

R="${1:?registry/repo}"
POL="${2:?policy dir}"
NS=admission
fail=0

k() { kubectl -n "${NS}" "$@"; }

# Apply a policy and wait until Kyverno enforces it: the policy webhook may
# not answer yet right after the kubelet restarted, and the resource webhooks
# are registered only after the policy is ready.
policy() {
    kubectl delete cpol --all --wait=true >/dev/null 2>&1
    for _ in $(seq 1 30); do
        kubectl apply -f "${POL}/$1.yaml" >/dev/null 2>&1 && break
        sleep 2
    done
    if ! out="$(kubectl wait --for=condition=Ready cpol/encrypted-images-signed --timeout=120s 2>&1)"; then
        echo "[FAIL] policy $1 not ready: ${out}"
        exit 1
    fi
    for _ in $(seq 1 60); do
        [[ -n "$(kubectl get validatingwebhookconfiguration kyverno-resource-validating-webhook-cfg \
            -o jsonpath='{.webhooks[*].name}' 2>/dev/null)" ]] && return 0
        sleep 2
    done
    echo "[FAIL] policy $1: Kyverno resource webhook not registered"
    exit 1
}

clear_images() {
    k delete pods --all --now --wait=true >/dev/null 2>&1
    sudo crictl images | awk -v r="${R%%/*}/" 'index($1, r) == 1 {print $3}' |
        xargs -r sudo crictl rmi >/dev/null 2>&1
}

# expect <name> <image> running|pullfail|denied <regex> [<pod image regex>]
expect() {
    local name="$1" image="$2" want="$3" regex="${4:-}" podimg="${5:-}" out got="" uid msg ph rs
    k delete pod "${name}" --ignore-not-found --now --wait=true >/dev/null
    if ! out="$(k run "${name}" --image "${image}" --restart=Never --command -- sleep 3600 2>&1)"; then
        got=denied
        msg="${out}"
    else
        for _ in $(seq 1 60); do
            ph="$(k get pod "${name}" -o jsonpath='{.status.phase}')"
            rs="$(k get pod "${name}" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}')"
            [[ "${ph}" == Running ]] && { got=running; break; }
            [[ "${rs}" == ErrImagePull || "${rs}" == ImagePullBackOff ]] && { got=pullfail; break; }
            sleep 2
        done
        uid="$(k get pod "${name}" -o jsonpath='{.metadata.uid}')"
        msg="$(k get events --field-selector "involvedObject.uid=${uid},reason=Failed" \
            -o jsonpath='{.items[*].message}')"
        if [[ -n "${podimg}" ]]; then
            local actual
            actual="$(k get pod "${name}" -o jsonpath='{.spec.containers[0].image}')"
            if ! grep -Eq "${podimg}" <<<"${actual}"; then
                echo "[FAIL] ${name}: pod image ${actual} does not match /${podimg}/"
                fail=1
                return
            fi
        fi
    fi
    if [[ "${got}" != "${want}" ]]; then
        echo "[FAIL] ${name}: expected ${want}, got '${got:-timeout}': ${msg:0:300}"
        fail=1
    elif [[ -n "${regex}" ]] && ! grep -Eq "${regex}" <<<"${msg}"; then
        echo "[FAIL] ${name}: ${got}, but not with /${regex}/: ${msg:0:300}"
        fail=1
    else
        echo "[OK] ${name}: ${got}${regex:+, matched /${regex}/}"
    fi
}

kubectl wait --for=condition=Ready node --all --timeout=180s >/dev/null
kubectl -n kyverno rollout status deploy --timeout=300s >/dev/null
kubectl get ns "${NS}" >/dev/null 2>&1 || kubectl create ns "${NS}" >/dev/null
sudo mkdir -p /etc/crio/keys
sudo rm -f /etc/crio/keys/enc.key /etc/crio/keys/enc.crt /etc/crio/keys/wrong.key
sudo install -m 600 /tmp/poc-keys/enc.key /etc/crio/keys/enc.key

echo "FINDING: Kyverno's default mutateDigest rewrites the tag to tag@digest,"
echo "         which CRI-O cannot decrypt:"
policy pin
clear_images
expect pin-signed-tag "${R}:enc-jwe" pullfail 'Destination specifies a digest' '@sha256:'
expect pin-unsigned-tag "${R}:enc-pkcs7" denied 'no signatures found'

echo "FINDING: with mutateDigest and verifyDigest off, admission plus CRI-O"
echo "         decryption work end to end, by tag:"
policy tag
clear_images
expect tag-signed "${R}:enc-jwe" running '' ':enc-jwe$'
expect tag-unsigned "${R}:enc-pkcs7" denied 'no signatures found'
expect tag-bundle-only "${R}:enc-bundle" denied 'no signatures found'

clear_images
exit "${fail}"
