#!/usr/bin/env bash
# Remove every POC image, and the plaintext snapshots unpacked from it, from
# the kind node with the given poc-key label, so the next pull of an encrypted
# image has to decrypt. containerd skips decryption for layers it already has,
# so a positive decryption test is only meaningful on a cleared node.
#
# usage: KUBECONFIG=<kubeconfig> clear-node.sh <poc-key> <registry> <base layer chain ID>

set -eu

KEY="${1:?poc-key}"
REGISTRY="${2:?registry}"
CHAIN="${3:?chain ID of the base layer}"
k() { kubectl --kubeconfig "${KUBECONFIG:?}" "$@"; }
NODE="$(k get node -l "poc-key=${KEY}" -o jsonpath='{.items[0].metadata.name}')"

# Test pods only; kube-system pods on the node stay.
k delete pods --field-selector "spec.nodeName=${NODE}" \
    --ignore-not-found --now --wait=true >/dev/null 2>&1 || true

# The kubelet garbage collects dead sandboxes lazily; their container
# snapshots keep the image layers alive, so remove them now. One the kubelet
# removes meanwhile is gone either way.
docker exec "${NODE}" crictl pods -o json |
    jq -r '.items[] | select(.state == "SANDBOX_NOTREADY") |
        select(.metadata.namespace == "default") | .id' |
    while read -r pod; do
        docker exec "${NODE}" crictl rmp -f "${pod}" >/dev/null 2>&1 || true
    done

docker exec "${NODE}" crictl images -o json |
    jq -r --arg r "${REGISTRY}/" '.images[] |
        select(any((.repoTags[]?, .repoDigests[]?); startswith($r))) | .id' |
    while read -r image; do
        docker exec "${NODE}" crictl rmi "${image}" >/dev/null
    done

# The unpacker skips layers whose chain ID already has a committed snapshot,
# so that snapshot must be gone.
if docker exec "${NODE}" ctr -n k8s.io snapshots ls | grep -q "^${CHAIN} "; then
    echo "[FAIL] ${NODE}: snapshot ${CHAIN} still present after clearing"
    exit 1
fi
