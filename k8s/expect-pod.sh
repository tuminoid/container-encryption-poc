#!/usr/bin/env bash
# Run a pod pinned to a node by its poc-key label and assert the outcome.
#
# usage: expect-pod.sh <name> <image> <poc-key> running|pullfail [regex] [pullPolicy]
#   running   pod must reach Running
#   pullfail  pod must fail its image pull; the kubelet event message must
#             match regex when given
#
# The pod is recreated on every run, so the check is repeatable. KUBE_CONTEXT
# selects the cluster, NAMESPACE the namespace, default "default".

set -eu

NAME="${1:?name}"
IMAGE="${2:?image}"
KEY="${3:?poc-key}"
EXPECT="${4:?running|pullfail}"
REGEX="${5:-}"
POLICY="${6:-IfNotPresent}"
k() { kubectl --context "${KUBE_CONTEXT:?}" -n "${NAMESPACE:-default}" "$@"; }

k delete pod "${NAME}" --ignore-not-found --now --wait=true >/dev/null
k run "${NAME}" --image "${IMAGE}" --restart=Never \
    --image-pull-policy "${POLICY}" \
    --overrides "{\"spec\":{\"nodeSelector\":{\"poc-key\":\"${KEY}\"}}}" \
    --command -- sleep 3600 >/dev/null

state=""
for _ in $(seq 1 60); do
    phase="$(k get pod "${NAME}" -o jsonpath='{.status.phase}')"
    reason="$(k get pod "${NAME}" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}')"
    if [[ "${phase}" == "Running" ]]; then
        state=running
        break
    fi
    if [[ "${reason}" == "ErrImagePull" || "${reason}" == "ImagePullBackOff" || "${reason}" == "ErrImageNeverPull" ]]; then
        state=pullfail
        break
    fi
    sleep 2
done

# Events of this pod instance only: the name is reused on every run.
uid="$(k get pod "${NAME}" -o jsonpath='{.metadata.uid}')"
msg="$(k get events --field-selector "involvedObject.uid=${uid},reason=Failed" \
    -o jsonpath='{.items[*].message}' 2>/dev/null || true)"

if [[ "${state}" != "${EXPECT}" ]]; then
    echo "[FAIL] ${NAME} on poc-key=${KEY}: expected ${EXPECT}, got '${state:-timeout}' ${msg}"
    exit 1
fi
if [[ "${EXPECT}" == "pullfail" && -n "${REGEX}" ]] && ! grep -Eq "${REGEX}" <<<"${msg}"; then
    echo "[FAIL] ${NAME} on poc-key=${KEY}: pull failed, but not with /${REGEX}/: ${msg}"
    exit 1
fi

echo "[OK] ${NAME} on poc-key=${KEY}: ${state}${REGEX:+, matched /${REGEX}/}"
