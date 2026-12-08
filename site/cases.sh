#!/usr/bin/env bash
# Site cases on one cluster, run from the host with kubectl. The node
# under test is set up by the node-setup DaemonSet only; this script changes
# the node case through its Secrets and ConfigMap, and reads node state for
# the assertions. It changes nodes directly only to reset one to stock, for
# the before and after case, and to pull Kyverno's images onto every node
# and cut their egress, for the air gap case.
#
# usage: cases.sh case <provider> <client cert> [key file...]
#        cases.sh deliver
#        cases.sh policy <namespace>
#        cases.sh node-setup bare|setup <image>
#        cases.sh key-service <image>
#        cases.sh key-set <key set> <key set without the site's key> <jwe>
#        cases.sh secret-at-rest
#        cases.sh attestor
#        cases.sh encrypted-only <encrypted> <plaintext> <partly encrypted> <setup image>
#        cases.sh multi-arch <encrypted index> <plaintext index>
#        cases.sh installed-site bare|setup <plaintext> <encrypted>
#        cases.sh airgap <encrypted> <plaintext> <Kyverno image>...
#        cases.sh flow <image>
#
# environment: RUNTIME containerd|crio, KYVERNO (its version), KUBECONFIG,
#   NODE (node under test),
#   REG (registry as nodes see it), KEYS (keys/), CHAIN (diff ID of the
#   alpine base layer, containerd), VM_* (the CRI-O worker VM, for vm.sh),
#   PROVIDER (the keyprovider on the host), SITE_KEY (the site's customer
#   key in KEYS/many), AT_REST (plaintext|encrypted, Secrets in etcd),
#   CP_VM (the CRI-O control plane VM's vm.sh settings)
#
# Checks read "condition && ok ... || bad ...": ok always succeeds.
# shellcheck disable=SC2015

set -u

RT="${RUNTIME:?containerd|crio}"
KYVERNO="${KYVERNO:?Kyverno version}"
NODE="${NODE:?node under test}"
REG="${REG:?registry}"
KEYS="${KEYS:?keys directory}"
CHAIN="${CHAIN:-}"
PROVIDER="${PROVIDER:?keyprovider}"
SITE_KEY="${SITE_KEY:?site customer key}"
AT_REST="${AT_REST:?plaintext|encrypted}"
NS=default
TAINT=poc.example.com/node-setup
SERVICE=10.96.100.10
LOCAL=127.0.0.1:50052
# Without the service ocicrypt reports the gRPC error; containerd may report
# the empty-stream diff ID mismatch instead, as for a missing key.
DOWN='connection refused|Unavailable|wrong diff id "sha256:e3b0c442'
# A jwe recipient with no key on the node
NOKEY='no private key|missing private key|wrong diff id "sha256:e3b0c442'
fail=0

k() { kubectl -n "${NS}" "$@"; }
ks() { kubectl -n poc-system "$@"; }
ok() { echo "[OK] $*"; }
bad() {
    echo "[FAIL] $*"
    fail=1
}

# node_sh <script>: run a shell script as root on the node under test
node_sh() {
    if [[ "${RT}" == containerd ]]; then
        docker exec -i "${NODE}" bash -s <<<"$1"
    else
        "$(dirname "$0")/../crio/vm.sh" ssh 'sudo bash -s' <<<"$1"
    fi
}

# nodes_sh <script>: run a shell script as root on every node of the cluster
nodes_sh() {
    local n rc=0
    if [[ "${RT}" == containerd ]]; then
        for n in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
            docker exec -i "${n}" bash -s <<<"$1" || rc=1
        done
    else
        # shellcheck disable=SC2086 # CP_VM is a list of assignments
        env ${CP_VM:?} "$(dirname "$0")/../crio/vm.sh" ssh 'sudo bash -s' <<<"$1" || rc=1
        "$(dirname "$0")/../crio/vm.sh" ssh 'sudo bash -s' <<<"$1" || rc=1
    fi
    return "${rc}"
}

# keydir_empty <what>: the runtime's key directory on the node under test is
# empty, and could be listed
keydir_empty() {
    local out
    if ! out="$(node_sh "ls -A ${KEYDIR}")"; then
        bad "${NODE}: cannot list ${KEYDIR}"
    elif [[ -n "${out}" ]]; then
        bad "${NODE}: key files in ${KEYDIR}: ${out//$'\n'/ }"
    else
        ok "${NODE}: $1"
    fi
}

case "${RT}" in
    containerd) KEYDIR=/etc/containerd/ocicrypt/keys ;;
    crio) KEYDIR=/etc/crio/keys ;;
    *) echo "unknown runtime ${RT}" >&2; exit 1 ;;
esac

# provider_conf service|local: ocicrypt keyprovider configuration, a
# provider per port of the key service
provider_conf() {
    local addrs
    case "$1" in
        service) addrs="$(jq -cn --arg h "${SERVICE}" '{poc: "\($h):50051", rsa: "\($h):50053"}')" ;;
        local) addrs="$(jq -cn --arg a "${LOCAL}" '{poc: $a}')" ;;
        *) echo "unknown key service $1" >&2; exit 1 ;;
    esac
    jq -cn --argjson a "${addrs}" '{"key-providers": ($a | map_values({grpc: ., "grpc-tls": {
        "root-ca-file": "/etc/poc-keyprovider/ca.crt", "cert-file": "/etc/poc-keyprovider/client.crt",
        "key-file": "/etc/poc-keyprovider/client.key", "server-name": "keyprovider.example.com"}}))}'
}

# node_case <service|local> <client|rogue> [key file...]: the node case
# the DaemonSet applies; a change rolls the DaemonSet. Every node case starts
# without the node-local key service, which a case turns on itself.
node_case() {
    local p="$1" c="$2" changed f
    shift 2
    local keys=()
    for f in "$@"; do keys+=("--from-file=${f}=${KEYS}/${f}"); done
    kubectl get ns poc-system >/dev/null 2>&1 || kubectl create ns poc-system >/dev/null
    changed="$({
        ks create secret generic node-keys "${keys[@]}" --dry-run=client -o yaml | ks apply -f -
        ks create secret generic node-tls --from-file=ca.crt="${KEYS}/kp-tls/ca.crt" \
            --from-file=client.crt="${KEYS}/kp-tls/${c}.crt" --from-file=client.key="${KEYS}/kp-tls/${c}.key" \
            --dry-run=client -o yaml | ks apply -f -
        ks create configmap node-setup --from-literal=ocicrypt_keyprovider.conf="$(provider_conf "${p}")" \
            --dry-run=client -o yaml | ks apply -f -
    } | grep -v unchanged)"
    if [[ -n "${changed}" ]] && ks get ds node-setup >/dev/null 2>&1; then
        ks rollout restart ds/node-setup >/dev/null
    fi
    if ks get ds node-setup >/dev/null 2>&1 && ! ks rollout status ds/node-setup --timeout=180s >/dev/null; then
        bad "node case ${p} ${c} $*: DaemonSet not rolled out"
        exit 1
    fi
    local_service off
}

# clear_node: drop the test pods and the POC images from the node under
# test, so the next pull has to decrypt. containerd skips decryption for
# layers it has, so the base layer snapshot must be gone too.
clear_node() {
    local ns ids
    for ns in default flow upgrade; do
        kubectl -n "${ns}" delete pods --field-selector "spec.nodeName=${NODE}" --now --wait=true >/dev/null 2>&1
    done
    # A deleted pod's sandbox stops after the API object is gone; remove it
    # once it has, or it keeps the image in use.
    for _ in $(seq 1 30); do
        ids="$(node_sh 'crictl pods -o json' | jq -r '.items[] | select(.state == "SANDBOX_READY") |
            select(.metadata.namespace | IN("default", "flow", "upgrade")) | .id')"
        [[ -z "${ids}" ]] && break
        sleep 1
    done
    ids="$(node_sh 'crictl pods -o json' | jq -r '.items[] | select(.state == "SANDBOX_NOTREADY") |
        select(.metadata.namespace | IN("default", "flow", "upgrade")) | .id')"
    [[ -z "${ids}" ]] || node_sh "crictl rmp -f ${ids//$'\n'/ } >/dev/null"
    ids="$(node_sh 'crictl images -o json' | jq -r --arg r "${REG}/" '.images[] |
        select(any((.repoTags[]?, .repoDigests[]?); startswith($r) and (ltrimstr($r) | test("^(alpine[:@]|(alpine|build|release|site)/)")))) | .id')"
    [[ -z "${ids}" ]] || node_sh "crictl rmi ${ids//$'\n'/ } >/dev/null"
    if [[ "${RT}" == containerd ]] && node_sh 'ctr -n k8s.io snapshots ls' | grep -q "^${CHAIN} "; then
        bad "${NODE}: snapshot ${CHAIN} still present after clearing"
        exit 1
    fi
}

# start <name> <image>: create a test pod on the node under test; prints the
# refusal and returns 1 when admission denies it. TOLERATE=1 tolerates the
# setup taint, INIT adds an init container of
# that image.
start() {
    local over
    over="$(jq -cn --arg n "${NODE}" --arg t "${TOLERATE:-}" --arg k "${TAINT}" --arg i "${INIT:-}" \
        '{spec: ({nodeSelector: {"kubernetes.io/hostname": $n}} +
        if $t == "1" then {tolerations: [{key: $k, operator: "Exists"}]} else {} end +
        if $i != "" then {initContainers: [{name: "init", image: $i, command: ["true"]}]} else {} end)}')"
    k delete pod "$1" --ignore-not-found --now --wait=true >/dev/null
    { k run "$1" --image "$2" --restart=Never --image-pull-policy IfNotPresent \
        --overrides "${over}" --command -- sleep 3600 >/dev/null; } 2>&1
}

# await <name> running|pullfail|pending [regex]: wait for the pod's outcome,
# match the regex against its events
await() {
    local name="$1" want="$2" regex="${3:-}" got="" ph rs sc uid msg
    for _ in $(seq 1 90); do
        got=""
        ph="$(k get pod "${name}" -o jsonpath='{.status.phase}')"
        rs="$(k get pod "${name}" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}')"
        sc="$(k get pod "${name}" -o jsonpath='{.status.conditions[?(@.type=="PodScheduled")].reason}')"
        if [[ "${ph}" == Running ]]; then got=running; elif [[ "${rs}" == ErrImagePull || "${rs}" == ImagePullBackOff ]]; then
            got=pullfail; elif [[ "${sc}" == Unschedulable ]]; then got=pending; fi
        [[ -n "${got}" && ( "${got}" != pending || "${want}" == pending ) ]] && break
        sleep 2
    done
    uid="$(k get pod "${name}" -o jsonpath='{.metadata.uid}')"
    msg="$(k get events --field-selector "involvedObject.uid=${uid}" -o jsonpath='{.items[*].message}')"
    if [[ "${got}" != "${want}" ]]; then
        bad "${name} on ${NODE}: expected ${want}, got '${got:-timeout}': ${msg:0:400}"
    elif [[ -n "${regex}" ]] && ! grep -Eq "${regex}" <<<"${msg}"; then
        bad "${name} on ${NODE}: ${got}, but not with /${regex}/: ${msg:0:400}"
    else
        ok "${name} on ${NODE}: ${got}${regex:+, matched /${regex}/}"
    fi
}

# expect <name> <image> running|pullfail|pending|denied [regex]
expect() {
    local out
    if out="$(start "$1" "$2")"; then
        [[ "$3" != denied ]] && { await "$1" "$3" "${4:-}"; return; }
        bad "$1: admitted"
    elif [[ "$3" != denied ]]; then
        bad "$1: denied: ${out:0:400}"
    elif [[ -n "${4:-}" ]] && ! grep -Eq "$4" <<<"${out}"; then
        bad "$1: denied, but not with /$4/: ${out:0:400}"
    else
        ok "$1: denied at admission${4:+, matched /$4/}"
    fi
}

taint() { kubectl get node "${NODE}" -o jsonpath="{.spec.taints[?(@.key==\"${TAINT}\")].effect}"; }

# The pods the node setup runs on the node under test
setup_pods() {
    ks get pods -l 'app in (node-setup, keyprovider-local)' --field-selector "spec.nodeName=${NODE}" -o name
}

# reset: the node back to stock, as it joined: no DaemonSet pod, no setup,
# the taint in place
reset() {
    kubectl label node "${NODE}" "${TAINT}=disabled" poc.example.com/key-service- --overwrite >/dev/null
    for _ in $(seq 1 60); do [[ -z "$(setup_pods)" ]] && break; sleep 2; done
    clear_node
    # The scripts run on the node and expand there.
    # shellcheck disable=SC2016
    if [[ "${RT}" == containerd ]]; then
        node_sh 'cfg=/etc/containerd/config.toml; [ ! -f $cfg.pre-node-setup ] || mv $cfg.pre-node-setup $cfg
            rm -f /usr/local/bin/ctd-decoder /etc/containerd/ocicrypt/ocicrypt_keyprovider.conf \
                /etc/containerd/ocicrypt/keys/* /etc/poc-keyprovider/*; systemctl restart containerd'
    else
        node_sh 'rm -f /etc/systemd/system/crio.service.d/50-poc-node-setup.conf /etc/crio/ocicrypt_keyprovider.conf \
                /etc/crio/keys/* /etc/poc-keyprovider/*; systemctl daemon-reload; systemctl restart crio'
    fi
    kubectl taint node "${NODE}" "${TAINT}=pending:NoSchedule" --overwrite >/dev/null
    kubectl wait --for=condition=Ready "node/${NODE}" --timeout=120s >/dev/null
}

# node-setup <end> <image>: before and after the DaemonSet on a stock node;
# end bare resets the node again afterwards
node_setup() {
    local end="$1" img="$2" pid nodec log
    echo "${NODE} at stock, not set up: tainted, no encrypted workload, no decryption:"
    reset
    [[ "$(taint)" == NoSchedule ]] && ok "${NODE}: taint ${TAINT}:NoSchedule" || bad "${NODE}: no setup taint"
    start setup-waits "${img}" >/dev/null
    await setup-waits pending 'untolerated taint'
    echo "FINDING: a stock node cannot decrypt: containerd has no stream processor for encrypted"
    echo "         layers, CRI-O without a key or key service finds no private key:"
    if [[ "${RT}" == containerd ]]; then nodec='failed to get stream processor'; else nodec='missing private key'; fi
    TOLERATE=1 expect setup-forced "${img}" pullfail "${nodec}"
    echo "The DaemonSet sets ${NODE} up and lifts the taint; the waiting pod starts:"
    kubectl label node "${NODE}" "${TAINT}=enabled" --overwrite >/dev/null
    await setup-waits running
    [[ -z "$(taint)" ]] && ok "${NODE}: taint lifted by the DaemonSet" || bad "${NODE}: still tainted"
    if [[ "${RT}" == containerd ]]; then
        pid="$(node_sh 'systemctl show -p MainPID --value containerd')"
        if ! log="$(node_sh "journalctl --no-pager _PID=${pid:?}")"; then
            bad "${NODE}: no containerd journal"
        elif grep -q 'Falling back to local image pull' <<<"${log}"; then
            bad "${NODE}: implicit fallback to the local pull path"
        else
            ok "${NODE}: local pull path by the explicit version $(node_sh 'containerd config dump 2>/dev/null' |
                awk '/^version/ {print $3}') configuration, no implicit fallback"
        fi
    fi
    if [[ "${end}" == bare ]]; then
        reset
        ok "${NODE}: reset to stock"
    fi
}

# unwraps <log> <since>: the service log lines of unwrap requests since a time
unwraps() { ks logs "$1" --since-time="$2" | grep 'keyunwrap' | grep -v ' failed: '; }
# local_pod: the node-local key service pod on the node under test
local_pod() { ks get pod -l app=keyprovider-local --field-selector "spec.nodeName=${NODE}" -o name; }
# local_service on|off: the node-local key service, which mounts the KMS
# key, on the node under test only for the cases that use it
local_service() {
    if [[ "$1" == on ]]; then
        kubectl label node "${NODE}" poc.example.com/key-service=local --overwrite >/dev/null
        for _ in $(seq 1 60); do [[ -n "$(local_pod)" ]] && break; sleep 2; done
        ks wait --for=condition=Ready "$(local_pod)" --timeout=120s >/dev/null ||
            { bad "${NODE}: node-local key service not ready"; exit 1; }
    else
        # The CRI-O worker joins after the first node case: no node yet, no label.
        kubectl label node "${NODE}" poc.example.com/key-service- >/dev/null 2>&1
        for _ in $(seq 1 60); do [[ -z "$(local_pod)" ]] && break; sleep 2; done
        [[ -z "$(local_pod)" ]] || { bad "${NODE}: node-local key service still running"; exit 1; }
    fi
}
# kms_pods: pods on the node under test that mount the KMS key Secret;
# Secrets mount only in their own namespace
kms_pods() {
    ks get pods --field-selector "spec.nodeName=${NODE}" -o json |
        jq '[.items[] | select(any(.spec.volumes[]?; .secret.secretName == "keyprovider-kms"))] | length'
}
# call_local <method>: the HTTP status of an empty call to the node-local
# key service, with the node's client certificate
call_local() {
    node_sh "curl -s --http2 -o /dev/null -w '%{http_code}' -X POST --cacert /etc/poc-keyprovider/ca.crt \
        --cert /etc/poc-keyprovider/client.crt --key /etc/poc-keyprovider/client.key \
        --connect-to keyprovider.example.com:443:${LOCAL} https://keyprovider.example.com/keyprovider.KeyProviderService/$1"
}

key_service() {
    local img="$1" since log want unwrap wrap
    node_case service client
    echo "Key service Deployment, no key file on the node:"
    clear_node
    since="$(date -u +%FT%TZ)"
    expect service-no-key-file "${img}" running
    keydir_empty "${KEYDIR} empty"
    [[ "$(kms_pods)" == 0 ]] && ok "${NODE}: no pod mounts the KMS key" || bad "${NODE}: a pod mounts the KMS key"
    log="$(unwraps deploy/keyprovider "${since}")"
    grep -q 'client=node@example.com keyunwrap kid=image-key dc=' <<<"${log}" && ! grep -q 'privkeys=' <<<"${log}" &&
        ok "service received, no private key: ${log%%$'\n'*}" || bad "service log: ${log}"
    echo "Service down: the cached image runs, a pull fails:"
    ks scale deploy keyprovider --replicas=0 >/dev/null
    ks wait --for=delete pod -l app=keyprovider --timeout=60s >/dev/null 2>&1
    expect service-down-cached "${img}" running
    clear_node
    expect service-down "${img}" pullfail "${DOWN}"
    ks scale deploy keyprovider --replicas=1 >/dev/null
    ks rollout status deploy keyprovider --timeout=120s >/dev/null
    echo "FINDING: a client certificate from a CA the service does not trust is never sent:"
    echo "         the TLS client offers only certificates of the CAs the server names"
    node_case service rogue
    clear_node
    since="$(date -u +%FT%TZ)"
    expect service-rogue-cert "${img}" pullfail
    ks logs deploy/keyprovider --since-time="${since}" | grep -q "client didn't provide a certificate" &&
        ok "service log: TLS handshake error, client didn't provide a certificate" ||
        bad "service log shows no refused handshake"
    echo "Presented anyway, by openssl on the node to the node-local service, it is refused:"
    local_service on
    since="$(date -u +%FT%TZ)"
    node_sh "openssl s_client -connect ${LOCAL} -servername keyprovider.example.com -CAfile /etc/poc-keyprovider/ca.crt \
        -cert /etc/poc-keyprovider/client.crt -key /etc/poc-keyprovider/client.key </dev/null >/dev/null 2>&1" || true
    sleep 1
    ks logs "$(local_pod)" --since-time="${since}" | grep -q 'certificate signed by unknown authority' &&
        ok "local service log: TLS handshake error, certificate signed by unknown authority" ||
        bad "local service accepted or did not log the presented rogue certificate"
    echo "FINDING: ocicrypt sends the key service every private key file on the node:"
    node_case service client enc.key alt.key
    clear_node
    since="$(date -u +%FT%TZ)"
    expect service-with-key-files "${img}" running
    log="$(unwraps deploy/keyprovider "${since}")"
    want="privkeys=2:sha256:$(sha256sum "${KEYS}/enc.key" | cut -c1-16):sha256:$(sha256sum "${KEYS}/alt.key" | cut -c1-16)"
    want2="privkeys=2:sha256:$(sha256sum "${KEYS}/alt.key" | cut -c1-16):sha256:$(sha256sum "${KEYS}/enc.key" | cut -c1-16)"
    grep -Eq "${want}|${want2}" <<<"${log}" && ok "service received enc.key and alt.key by hash: ${log%%$'\n'*}" ||
        bad "service log: ${log}"
    echo "Node-local key service DaemonSet:"
    node_case local client
    local_service on
    clear_node
    since="$(date -u +%FT%TZ)"
    expect local-no-key-file "${img}" running
    log="$(unwraps "$(local_pod)" "${since}")"
    [[ -n "${log}" ]] && ok "${NODE} local service received: ${log%%$'\n'*}" || bad "no unwrap on the local service"
    echo "With a valid client certificate the service answers UnWrapKey, not WrapKey:"
    # HTTP 200 is a served method, even for this empty request, which gets a
    # gRPC error status; 404 is a method the service does not serve.
    unwrap="$(call_local UnWrapKey)"
    wrap="$(call_local WrapKey)"
    [[ "${unwrap}" == 200 && "${wrap}" == 404 ]] && ok "UnWrapKey HTTP ${unwrap}, WrapKey HTTP ${wrap}" ||
        bad "UnWrapKey HTTP ${unwrap}, WrapKey HTTP ${wrap}, expected 200 and 404"
    local_service off
    clear_node
    expect local-down "${img}" pullfail "${DOWN}"
    node_case service client
}

# deliver: the site's customer key, wrapped to the key service's delivery
# key. The service makes the key pair when first asked
# for its public key and keeps the private key on its node. Delivered again
# only for another delivery key; the service restarts to mount the keys.
deliver() {
    local pub
    ks rollout status deploy/keyprovider --timeout=300s >/dev/null || { bad "key service not ready"; exit 1; }
    pub="$(ks exec deploy/keyprovider -c rsa -- /bin/poc-keyprovider delivery-key /delivery)" ||
        { bad "no delivery key from the key service"; exit 1; }
    [[ "$(ks get secret keyprovider-delivered -o jsonpath='{.data.delivery\.pub}' 2>/dev/null | base64 -d)" == "${pub}" ]] &&
        return 0
    ks create secret generic keyprovider-delivered --from-literal=delivery.pub="${pub}" \
        --from-literal="${SITE_KEY}.key=$("${PROVIDER}" deliver <(echo "${pub}") "${KEYS}/many/${SITE_KEY}.key")" \
        --dry-run=client -o yaml | ks apply -f - >/dev/null
    ks rollout restart deploy/keyprovider >/dev/null
    ks rollout status deploy/keyprovider --timeout=300s >/dev/null || { bad "key service not ready"; exit 1; }
    ok "customer key ${SITE_KEY} delivered wrapped to the key service's delivery key"
}

# pem_body <file>: the first base64 line of a PEM private key
pem_body() { sed -n 2p "$1"; }

# key-set <set> <set without the site's key> <jwe>: the key service holds
# the site's customer key, delivered wrapped
key_set() {
    local since log s
    node_case service client
    echo "FINDING: delivered wrapped, the customer key is in no Secret:"
    s="$(ks get secret keyprovider-delivered -o json | jq -r '.data[] | @base64d')"
    ! grep -q 'PRIVATE KEY' <<<"${s}" && ! grep -qF "$(pem_body "${KEYS}/many/${SITE_KEY}.key")" <<<"${s}" &&
        ok "Secret keyprovider-delivered: no private key, only keys wrapped to the delivery key" ||
        bad "Secret keyprovider-delivered holds a private key"
    if [[ "${AT_REST}" == plaintext ]]; then
        echo "FINDING: with Secrets unencrypted at rest, etcd holds the delivered customer key wrapped only:"
        s="$(etcd_secret keyprovider-delivered | tr -d '\0')"
        grep -q '"keys"' <<<"${s}" && ! grep -qF "$(pem_body "${KEYS}/many/${SITE_KEY}.key")" <<<"${s}" &&
            ok "etcd /registry/secrets/poc-system/keyprovider-delivered: readable, the key wrapped, no private key" ||
            bad "etcd: delivered Secret not readable, or holds the private key"
    fi
    echo "An image encrypted to the key set, provider recipients, decrypts through the key service:"
    clear_node
    since="$(date -u +%FT%TZ)"
    expect keyset "$1" running
    keydir_empty "no key file"
    log="$(ks logs deploy/keyprovider -c rsa --since-time="${since}" | grep keyunwrap)"
    grep -q "keyunwrap kid=${SITE_KEY} " <<<"${log}" && ok "key service unwrapped with ${SITE_KEY}: ${log%%$'\n'*}" ||
        bad "key service log: ${log}"
    echo "FINDING: an image encrypted to the set without the site's customer key does not decrypt:"
    clear_node
    expect keyset-others "$2" pullfail 'no key for any of the 98 key IDs'
    echo "FINDING: ocicrypt calls a key service only for provider recipients: a jwe recipient of"
    echo "         the key the service holds does not decrypt, and the service gets no call:"
    clear_node
    since="$(date -u +%FT%TZ)"
    expect keyset-jwe "$3" pullfail "${NOKEY}"
    if ! log="$(ks logs deploy/keyprovider --all-containers --since-time="${since}")"; then
        bad "key service log not readable"
    elif grep -q keyunwrap <<<"${log}"; then
        bad "key service called: $(grep keyunwrap <<<"${log}")"
    else
        ok "key service: no unwrap call for the jwe image"
    fi
}

# etcd_secret [name]: the stored value of a key service Secret, by default
# the KMS key's
etcd_secret() {
    local cp
    cp="$(kubectl get node -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[0].metadata.name}')"
    kubectl -n kube-system exec "etcd-${cp}" -- etcdctl --endpoints=https://127.0.0.1:2379 \
        --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt \
        --key=/etc/kubernetes/pki/etcd/server.key get "/registry/secrets/poc-system/${1:-keyprovider-kms}" --print-value-only
}

# secret-at-rest: the KMS key in etcd at the default, plaintext, or encrypted
# by the API server's secretbox provider, as AT_REST says
secret_at_rest() {
    local want have
    want="$(od -An -v -tx1 "${KEYS}/kms/image-key.key" | tr -d ' \n')"
    have="$(etcd_secret | od -An -v -tx1 | tr -d ' \n')"
    if [[ "${AT_REST}" == plaintext ]]; then
        echo "FINDING: the key service's KMS key Secret is stored in etcd unencrypted:"
        [[ -n "${want}" && "${have}" == *"${want}"* ]] &&
            ok "etcd /registry/secrets/poc-system/keyprovider-kms holds the 32 key bytes" ||
            bad "KMS key not found in plaintext in etcd"
    elif [[ "$(etcd_secret | head -c 26)" == k8s:enc:secretbox:v1:key1: && -n "${want}" && "${have}" != *"${want}"* ]]; then
        ok "etcd /registry/secrets/poc-system/keyprovider-kms: encrypted at rest, k8s:enc:secretbox:v1:key1, no key bytes"
    else
        bad "KMS key Secret not encrypted at rest"
    fi
}

# policy <namespace>: the encryption policy of the namespace, applied with
# retries, as a finished rollout does not mean the policy webhook answers yet
policy() {
    local ns="$1" out i
    kubectl get ns "${ns}" >/dev/null 2>&1 || kubectl create ns "${ns}" >/dev/null
    for i in $(seq 1 60); do
        out="$("$(dirname "$0")/policy.sh" "${ns}" | kubectl apply -f - 2>&1)" && break
        [[ "${i}" == 60 ]] && { bad "policy encrypted-${ns} not applied: ${out}"; exit 1; }
        sleep 2
    done
    kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true "ivpol/encrypted-${ns}" --timeout=120s >/dev/null ||
        { bad "policy encrypted-${ns} not ready"; exit 1; }
}

# answering <plaintext image>: wait until the policy webhook of the namespace
# denies a plaintext pod with the policy's message
answering() {
    local out
    for _ in $(seq 1 90); do
        out="$(k run answering --image "$1" --dry-run=server --command -- true 2>&1)"
        grep -q 'not every image layer is encrypted' <<<"${out}" && return 0
        sleep 2
    done
    bad "policy webhook not answering in ${NS}: ${out:0:400}"
    exit 1
}

# attestor: an ImageValidatingPolicy without an attestor is refused
attestor() {
    local out
    echo "FINDING: an ImageValidatingPolicy needs an attestor even when no rule verifies a signature:"
    if out="$("$(dirname "$0")/policy.sh" flow none | kubectl apply --dry-run=server -f - 2>&1)"; then
        bad "policy without an attestor accepted"
    elif grep -q 'spec.attestors: Required value' <<<"${out}"; then
        ok "encryption policy without an attestor refused: spec.attestors: Required value"
    else
        bad "policy without an attestor: ${out:0:400}"
    fi
}

encrypted_only() {
    local out
    NS=flow
    node_case service client
    clear_node
    expect flow-encrypted "$1" running
    [[ "$(k get pod flow-encrypted -o jsonpath='{.spec.containers[0].image}')" == "$1" ]] &&
        ok "flow-encrypted: image reference unchanged by admission" || bad "flow-encrypted: image reference rewritten"
    echo "FINDING: a policy requiring every layer to be +encrypted denies a plaintext image, an"
    echo "         image with a public plaintext base layer, a plaintext init or ephemeral"
    echo "         container, and an image from another registry:"
    expect flow-plaintext "$2" denied 'not every image layer is encrypted'
    expect flow-partly-encrypted "$3" denied 'not every image layer is encrypted'
    INIT="$2" expect flow-plaintext-init "$1" denied 'not every image layer is encrypted'
    # Matched, the image is looked up and the lookup fails, which denies it;
    # an unmatched image would be admitted unchecked.
    expect flow-other-registry registry.example.com/alpine:plain denied 'encrypted-flow error: .*registry.example.com'
    if out="$(k debug flow-encrypted --image "$2" --container plaintext -- true 2>&1)"; then
        bad "flow-plaintext-ephemeral: admitted"
    else
        grep -q 'not every image layer is encrypted' <<<"${out}" &&
            ok "flow-plaintext-ephemeral: denied at admission" || bad "flow-plaintext-ephemeral: ${out:0:400}"
    fi
    echo "FINDING: the node setup image, plaintext by necessity, is denied: an encrypted-only"
    echo "         policy cannot cover the namespace that sets nodes up for decryption:"
    expect flow-setup-image "$4" denied 'not every image layer is encrypted'
}

multi_arch() {
    local since log
    NS=flow
    node_case service client
    clear_node
    since="$(date -u +%FT%TZ)"
    expect flow-multi-encrypted "$1" running
    log="$(unwraps deploy/keyprovider "${since}")"
    [[ -n "${log}" ]] && ok "multi-arch: the node's platform decrypted through the key service: ${log%%$'\n'*}" ||
        bad "multi-arch: no unwrap by the key service"
    expect flow-multi-plaintext "$2" denied 'not every image layer is encrypted'
}

# The release Deployment, app, on the node under test
release() {
    jq -n --arg i "$1" --arg n "${NODE}" '{apiVersion: "apps/v1", kind: "Deployment", metadata: {name: "app"},
        spec: {replicas: 1, selector: {matchLabels: {app: "app"}}, template: {metadata: {labels: {app: "app"}},
        spec: {nodeSelector: {"kubernetes.io/hostname": $n}, terminationGracePeriodSeconds: 0,
        containers: [{name: "app", image: $i, command: ["sleep", "3600"]}]}}}}' | k apply -f - >/dev/null
}
app_pods() { k get pods -l app=app --field-selector status.phase=Running -o name; }
app_image() { k get "$1" -o jsonpath='{.spec.containers[0].image}'; }
container() { k get "$1" -o jsonpath='{.status.containerStatuses[0].containerID} {.status.containerStatuses[0].restartCount}'; }
runtime_pid() { node_sh "systemctl show -p MainPID --value ${RT}"; }
# denials: how often the policy denied a pod of app's ReplicaSets
denials() {
    k get events --field-selector reason=FailedCreate -o json |
        jq '[.items[] | select(.message | contains("not every image layer is encrypted")) | .count // 1] | add // 0'
}
# denied_after <count>: the policy denied a pod of app since denials was count
denied_after() {
    for _ in $(seq 1 30); do
        (($(denials) > $1)) && return 0
        sleep 2
    done
    return 1
}

# installed-site <end> <plaintext> <encrypted>: a node in service, untainted
# and not set up, runs the plaintext release; the node is set up in place,
# the policy turned on, the release moved to the encrypted image and rolled
# back. End bare resets the node to stock afterwards.
installed_site() {
    local end="$1" plain="$2" enc="$3" pod before pid n out
    NS=upgrade
    node_case service client
    kubectl get ns upgrade >/dev/null 2>&1 || kubectl create ns upgrade >/dev/null
    kubectl delete ivpol encrypted-upgrade --ignore-not-found >/dev/null
    k delete deploy app --ignore-not-found --wait=true >/dev/null
    reset
    kubectl taint node "${NODE}" "${TAINT}:NoSchedule-" >/dev/null
    echo "${NODE} in service, not set up, untainted, running the plaintext release:"
    release "${plain}"
    k rollout status deploy/app --timeout=180s >/dev/null && pod="$(app_pods)" && [[ -n "${pod}" ]] ||
        { bad "app: plaintext release not running"; exit 1; }
    ok "app: plaintext release running on ${NODE}"
    echo "FINDING: node setup in place restarts the runtime under a running pod, which keeps"
    echo "         running in the same container:"
    before="$(container "${pod}")"
    pid="$(runtime_pid)"
    kubectl label node "${NODE}" "${TAINT}=enabled" --overwrite >/dev/null
    for _ in $(seq 1 90); do
        [[ "$(ks get pods -l app=node-setup --field-selector "spec.nodeName=${NODE}" \
            -o jsonpath='{.items[0].status.containerStatuses[0].ready}')" == true ]] && break
        sleep 2
    done
    [[ "$(runtime_pid)" != "${pid}" ]] && ok "${NODE}: set up by the DaemonSet, ${RT} restarted" ||
        bad "${NODE}: ${RT} not restarted by the setup"
    [[ "$(app_pods)" == "${pod}" && "$(container "${pod}")" == "${before}" ]] &&
        ok "${pod#pod/}: still running, container ${before%% *}, restarts ${before##* }" ||
        bad "${pod#pod/}: was ${before}, now $(container "${pod}") ($(app_pods))"
    echo "FINDING: an encrypted-only policy turned on while the plaintext release runs leaves the"
    echo "         running pod alone and denies its replacement:"
    policy upgrade
    [[ "$(app_pods)" == "${pod}" ]] && ok "${pod#pod/}: running under the policy, not checked again" ||
        bad "${pod#pod/}: gone after the policy"
    n="$(denials)"
    k delete "${pod}" --wait=true >/dev/null
    denied_after "${n}" && [[ -z "$(app_pods)" ]] && ok "app: the replacement plaintext pod is denied, no pod runs" ||
        bad "app: replacement not denied: $(app_pods)"
    echo "The release moves to the encrypted image, admitted, decrypted through the key service:"
    k set image deploy/app "app=${enc}" >/dev/null
    k rollout status deploy/app --timeout=180s >/dev/null && pod="$(app_pods)" &&
        [[ "$(app_image "${pod}")" == "${enc}" ]] && ok "app: encrypted release running on ${NODE}" ||
        { bad "app: encrypted release not running"; exit 1; }
    echo "FINDING: under the policy a rollback to the plaintext release is denied, and the encrypted"
    echo "         pod keeps running. Kyverno 1.20 refuses the Deployment change itself; 1.19, whose"
    echo "         autogen is off for a policy matching pods/ephemeralcontainers, applies the change"
    echo "         and denies its pods:"
    n="$(denials)"
    if out="$(k rollout undo deploy/app 2>&1)"; then
        [[ "${KYVERNO}" == v1.19.* ]] && denied_after "${n}" && [[ "$(app_pods)" == "${pod}" ]] &&
            ok "app: Kyverno ${KYVERNO}: rollback applied, its pod denied, ${pod#pod/} with the encrypted image running" ||
            bad "app: Kyverno ${KYVERNO}: rollback applied: ${out:0:200}; pods: $(app_pods)"
    else
        [[ "${KYVERNO}" != v1.19.* ]] && grep -q 'not every image layer is encrypted' <<<"${out}" &&
            [[ "$(k get deploy app -o jsonpath='{.spec.template.spec.containers[0].image}')" == "${enc}" &&
                "$(app_pods)" == "${pod}" ]] &&
            ok "app: Kyverno ${KYVERNO}: rollback refused at the Deployment, ${pod#pod/} with the encrypted image running" ||
            bad "app: Kyverno ${KYVERNO}: rollback refused: ${out:0:300}; pods: $(app_pods)"
    fi
    k delete deploy app --wait=true >/dev/null
    if [[ "${end}" == bare ]]; then
        reset
        ok "${NODE}: reset to stock"
    fi
}

# egress on|off: every node of the cluster cut off from the internet, or
# restored
egress() { nodes_sh "set -- $1; $(cat "$(dirname "$0")/airgap.sh")"; }

# airgap <encrypted> <plaintext> <Kyverno image>...: with egress cut on every
# node and Kyverno restarted, admission, the key service and decryption still
# work. Kyverno's own images, which a site serves from its registry, are
# pulled onto every node first, as Kyverno restarted may land on any. Egress
# is restored on exit, whatever the result, and the run fails if it is not.
airgap() {
    local since log i pull=""
    NS=flow
    for i in "${@:3}"; do pull+="crictl pull ${i} >/dev/null || exit 1; "; done
    trap 'egress off || { echo "[FAIL] egress not restored"; exit 1; }' EXIT
    nodes_sh "${pull}" || { bad "Kyverno images not pulled onto every node"; exit 1; }
    egress on || { bad "egress not cut"; exit 1; }
    node_sh 'curl -sS -m 5 -o /dev/null https://registry-1.docker.io' 2>/dev/null &&
        { bad "${NODE} still reaches the internet"; exit 1; }
    ok "${NODE}: no route to the internet"
    kubectl -n kyverno rollout restart deploy >/dev/null
    kubectl -n kyverno rollout status deploy --timeout=300s >/dev/null ||
        { bad "Kyverno not ready without egress"; exit 1; }
    ok "Kyverno restarted without egress: ready"
    answering "$2"
    node_case service client
    clear_node
    since="$(date -u +%FT%TZ)"
    expect airgap-encrypted "$1" running
    log="$(unwraps deploy/keyprovider "${since}")"
    [[ -n "${log}" ]] && ok "layer keys unwrapped by the key service: ${log%%$'\n'*}" || bad "no unwrap by the key service"
    expect airgap-plaintext "$2" denied 'not every image layer is encrypted'
}

flow() {
    local since log
    NS=flow
    node_case service client
    clear_node
    since="$(date -u +%FT%TZ)"
    expect flow-release "$1" running
    keydir_empty "no key file"
    log="$(unwraps deploy/keyprovider "${since}")"
    [[ -n "${log}" ]] && ok "layer keys unwrapped by the key service: ${log%%$'\n'*}" || bad "no unwrap by the key service"
}

cmd="${1:?section}"
shift
case "${cmd}" in
    case) node_case "$@" ;;
    policy) policy "$@" ;;
    node-setup) node_setup "$@" ;;
    deliver) deliver ;;
    key-service) key_service "$@" ;;
    key-set) key_set "$@" ;;
    secret-at-rest) secret_at_rest ;;
    attestor) attestor ;;
    encrypted-only) encrypted_only "$@" ;;
    multi-arch) multi_arch "$@" ;;
    installed-site) installed_site "$@" ;;
    airgap) airgap "$@" ;;
    flow) flow "$@" ;;
    *) echo "unknown section ${cmd}" >&2; exit 1 ;;
esac
exit "${fail}"
