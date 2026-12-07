# A site: the same proofs on containerd and CRI-O, without the shortcuts of
# containerd/ and crio/. Nothing decryption-related reaches a node by
# a bind mount or by hand: the node-setup DaemonSet sets nodes up, the key
# stays in a key service the runtime calls over TLS with a client
# certificate, and admission requires every image layer to be encrypted.
#
#   containerd  kind cluster: control plane and two workers on the stock node
#               image. Both workers join tainted; worker is set up by the
#               DaemonSet, worker2 stays at stock between the before and
#               after cases. The only node-level configuration is registry
#               access: certs.d for the plain HTTP POC registry. Kyverno
#               1.19.2, as an installed site runs, and Secrets encrypted at
#               rest by the API server.
#   crio        the kubeadm cluster of crio/ with a second VM joined as a
#               worker after the DaemonSet exists; the control plane keeps
#               its crio/ setup and runs no site cases. Kyverno 1.20.0,
#               Secrets at the kubeadm default, unencrypted.
#
# Each case target runs on both runtimes; append -containerd or -crio for
# one. flow runs the whole flow in order.

include ../common.mk

CLUSTER := encryption-poc-site
T := $(BUILD)/site
RUNTIMES := containerd crio
TAINT := poc.example.com/node-setup
KYVERNO_containerd := v1.19.2
KYVERNO_crio := v1.20.0
kyverno_yaml = $(BUILD)/kyverno-$(KYVERNO_$(1)).yaml
# Secrets in etcd: encrypted by the API server, or the default, plaintext
AT_REST_containerd := encrypted
AT_REST_crio := plaintext
# secretbox stands in for the KMS v2 provider a production cluster uses; its
# key is a file on the control plane.
ETCD_KEYS := $(KEYS)/etcd
# The CRI-O control plane VM, for commands over SSH
CRIO_CP_VM := VM_DIR=$(BUILD)/crio VM_NAME=crio-poc VM_PORT=2210 VM_IMAGE=noble.img VM_MEM=8192

KCFG_containerd := $(T)/kubeconfig
KCFG_crio := $(BUILD)/crio/kubeconfig
KUBECTL_containerd := kubectl --kubeconfig $(KCFG_containerd)
KUBECTL_crio := kubectl --kubeconfig $(KCFG_crio)
# The registry as nodes and Kyverno see it. kind: its IP on the kind
# network, for which go-containerregistry in Kyverno falls back to plain
# HTTP. CRI-O: the host through QEMU user networking.
REG_containerd = $(shell docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' $(REGISTRY_NAME)):5000
REG_crio := 10.0.2.2:5010
# Node under test, and the node of the before and after case with its end
# state: kind keeps a stock worker, the CRI-O worker ends set up.
NODE_containerd := $(CLUSTER)-worker
FRESH_containerd := $(CLUSTER)-worker2
END_containerd := bare
NODE_crio := crio-worker-poc
FRESH_crio := crio-worker-poc
END_crio := setup

TOOLS_DIGEST = $(shell cat $(T)/tools.digest 2>/dev/null)
TOOLS = $(REG_$(1))/poc/tools@$(TOOLS_DIGEST)
digest_of = $(shell skopeo inspect --tls-verify=false --format '{{.Digest}}' docker://$(REGISTRY)/$(1):$(2))
# $(call ref,runtime,repository,tag): by digest on containerd, by tag on CRI-O
ref = $(if $(filter crio,$(1)),$(REG_crio)/$(2):$(3),$(REG_containerd)/$(2)@$(call digest_of,$(2),$(3)))
RELEASE = $(call ref,$(1),site/release,flow)
CHAIN = $(shell skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -r '.rootfs.diff_ids[0]')
# $(call cases,runtime,node): cases.sh on that runtime's cluster and node
cases = RUNTIME=$(1) KYVERNO=$(KYVERNO_$(1)) KUBECONFIG=$(KCFG_$(1)) REG=$(REG_$(1)) KEYS=$(KEYS) CHAIN=$(CHAIN) NODE=$(2) \
	$(CRIO_WORKER_VM) ./cases.sh

.PHONY: all check-tools images kind-cluster cluster tools node-setup-tests key-service-tests \
	secret-at-rest encrypted-only-tests multi-arch-tests installed-site-tests airgap-tests flow test clean

all:
	@echo "targets: test flow node-setup-tests key-service-tests secret-at-rest encrypted-only-tests"
	@echo "         multi-arch-tests installed-site-tests airgap-tests"
	@echo "         clean; append -containerd or -crio for one runtime"

check-tools: check-base
	$(call require,kind,go install sigs.k8s.io/kind@v0.33.0)
	$(call require,kubectl,https://kubernetes.io/docs/tasks/tools/)

images:
	$(MAKE) -C ../encrypt release-image layers-image multi-image

# $(call kind-worker,node setup label): a worker that joins with the setup
# taint; the label selects whether the node-setup DaemonSet runs on it
define kind-worker
- role: worker
  image: $(NODE_IMAGE)
  extraMounts:
  - {hostPath: $(T)/certs.d, containerPath: /etc/containerd/certs.d, readOnly: true}
  labels: {$(TAINT): $(1)}
  kubeadmConfigPatches:
  - |
    kind: JoinConfiguration
    nodeRegistration:
      taints:
      - {key: $(TAINT), value: pending, effect: NoSchedule}
endef

define KIND_CONFIG
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".registry]
    config_path = "/etc/containerd/certs.d"
nodes:
- role: control-plane
  image: $(NODE_IMAGE)
  extraMounts:
  - {hostPath: $(T)/certs.d, containerPath: /etc/containerd/certs.d, readOnly: true}
  - {hostPath: $(ETCD_KEYS), containerPath: /etc/kubernetes/encryption, readOnly: true}
  kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    apiServer:
      extraArgs:
      - {name: encryption-provider-config, value: /etc/kubernetes/encryption/encryption.yaml}
      extraVolumes:
      - {name: encryption, hostPath: /etc/kubernetes/encryption, mountPath: /etc/kubernetes/encryption, readOnly: true, pathType: Directory}
$(call kind-worker,enabled)
$(call kind-worker,disabled)
endef

# make expands a whole recipe before it runs it, so the directory is an
# order-only prerequisite.
$(T)/certs.d:
	@mkdir -p $@
$(T)/kind.yaml: Makefile | $(T)/certs.d
	$(file >$@,$(KIND_CONFIG))

# The API server's encryption configuration: one secretbox key, generated once.
$(ETCD_KEYS)/encryption.yaml:
	@mkdir -p -m 700 $(ETCD_KEYS)
	@(umask 077; printf '%s\n' 'apiVersion: apiserver.config.k8s.io/v1' 'kind: EncryptionConfiguration' \
		'resources:' '- resources: [secrets]' '  providers:' '  - secretbox:' '      keys:' \
		'      - name: key1' "        secret: $$(openssl rand -base64 32)" '  - identity: {}' > $@)
	@echo "OK: etcd encryption key in $@"

# The registry entry is written after the registry joined the kind network:
# containerd reads certs.d on every pull. A cluster created from another
# configuration is created again.
kind-cluster: check-tools registry $(T)/kind.yaml $(ETCD_KEYS)/encryption.yaml
	@if kind get clusters 2>/dev/null | grep -qx $(CLUSTER) && ! cmp -s $(T)/kind.yaml $(T)/kind.created.yaml; then \
		echo "cluster $(CLUSTER) has another configuration: created again"; \
		kind delete cluster --name $(CLUSTER) --kubeconfig $(KCFG_containerd); fi
	@kind get clusters 2>/dev/null | grep -qx $(CLUSTER) || { \
		kind create cluster --name $(CLUSTER) --kubeconfig $(KCFG_containerd) --config $(T)/kind.yaml && \
		cp $(T)/kind.yaml $(T)/kind.created.yaml; }
	@[ "$$(docker inspect -f '{{json .NetworkSettings.Networks.kind}}' $(REGISTRY_NAME))" != null ] || \
		docker network connect kind $(REGISTRY_NAME)

cluster: kind-cluster
	@mkdir -p $(T)/certs.d/$(REG_containerd)
	@printf '%s\n' '[host."http://$(REG_containerd)"]' '  capabilities = ["pull", "resolve"]' \
		> $(T)/certs.d/$(REG_containerd)/hosts.toml
	@$(KUBECTL_containerd) wait --for=condition=Ready node --all --timeout=180s >/dev/null

# The tools image: node setup, ctd-decoder and the key service. Rebuilt when
# an input changed or the registry lost it.
$(T)/tools.digest: tools/Dockerfile node-setup.sh $(CTD_DECODER) $(PROVIDER)
	@mkdir -p $(T)/tools
	@cp $(CTD_DECODER) $(PROVIDER) node-setup.sh $(T)/tools/
	@docker build -q --provenance=false --sbom=false -f tools/Dockerfile -t $(REGISTRY)/poc/tools:latest \
		$(T)/tools >/dev/null
	@docker push -q $(REGISTRY)/poc/tools:latest >/dev/null
	@skopeo inspect --tls-verify=false --format '{{.Digest}}' docker://$(REGISTRY)/poc/tools:latest > $@
	@echo "OK: tools image $(REGISTRY)/poc/tools@$$(cat $@)"

tools: check-tools registry $(PROVIDER)
	$(MAKE) -C ../containerd ctd-decoder
	@[ -n "$(TOOLS_DIGEST)" ] && skopeo inspect --raw --tls-verify=false \
		docker://$(REGISTRY)/poc/tools@$(TOOLS_DIGEST) >/dev/null 2>&1 || rm -f $(T)/tools.digest
	@$(MAKE) -s --no-print-directory $(T)/tools.digest

# $(call deploy,runtime): the key service with its Secrets, the node case,
# and the node-setup DaemonSet
define deploy
	@$(KUBECTL_$(1)) get ns poc-system >/dev/null 2>&1 || $(KUBECTL_$(1)) create ns poc-system >/dev/null
	@$(KUBECTL_$(1)) -n poc-system create secret generic keyprovider-kms \
		--from-file=$(KMS_KEY).key=$(KMS)/$(KMS_KEY).key --dry-run=client -o yaml | $(KUBECTL_$(1)) apply -f - >/dev/null
	@$(KUBECTL_$(1)) -n poc-system create secret generic keyprovider-tls \
		$(foreach f,server.crt server.key ca.crt,--from-file=$(f)=$(KEYS)/kp-tls/$(f)) \
		--dry-run=client -o yaml | $(KUBECTL_$(1)) apply -f - >/dev/null
	@$(call cases,$(1),$(NODE_$(1))) case service client
	@for f in keyprovider.yaml node-setup.yaml; do \
		sed 's|__IMAGE__|$(call TOOLS,$(1))|' $$f | $(KUBECTL_$(1)) apply -f - >/dev/null; done
endef

# $(call ready,runtime): the DaemonSets rolled out on every enabled node
define ready
	@for w in ds/node-setup deploy/keyprovider; do \
		$(KUBECTL_$(1)) -n poc-system rollout status $$w --timeout=300s >/dev/null || \
			{ echo "[FAIL] $(1): $$w not ready"; exit 1; }; done
	@echo "OK: $(1): nodes set up by the node-setup DaemonSet, key service running"
endef

# $(call kyverno,runtime): the runtime's pinned release, reconciled on every run
define kyverno
	@$(KUBECTL_$(1)) apply --server-side --force-conflicts -f $(call kyverno_yaml,$(1)) >/dev/null
	@$(KUBECTL_$(1)) -n kyverno rollout status deploy --timeout=300s >/dev/null
endef

setup-containerd: cluster tools images kms $(call kyverno_yaml,containerd)
	$(call deploy,containerd)
	$(call ready,containerd)
	$(call kyverno,containerd)

setup-crio: tools images kms $(call kyverno_yaml,crio)
	$(MAKE) -C ../crio kubernetes
	$(call deploy,crio)
	$(MAKE) -C ../crio worker
	$(call ready,crio)
	$(call kyverno,crio)

# The encryption policy for the namespace flow
policy-%: setup-%
	@$(call cases,$*,$(NODE_$*)) policy flow

node-setup-tests-%: setup-%
	@echo "== $*: node setup by the DaemonSet, before and after"
	@$(call cases,$*,$(FRESH_$*)) node-setup $(END_$*) $(call RELEASE,$*)

key-service-tests-%: setup-%
	@echo "== $*: key service, no key file on the node"
	@$(call cases,$*,$(NODE_$*)) key-service $(call RELEASE,$*)

secret-at-rest-%: setup-%
	@$(call cases,$*,$(NODE_$*)) secret-at-rest $(AT_REST_$*)

encrypted-only-tests-%: policy-%
	@echo "== $*: admitting encrypted images only"
	@echo "FINDING: an ImageValidatingPolicy needs an attestor even when no rule verifies a signature:"
	@./policy.sh flow none > $(T)/policy-encrypted-bare.yaml
	@if out=$$($(KUBECTL_$*) apply --dry-run=server -f $(T)/policy-encrypted-bare.yaml 2>&1); then \
		echo "[FAIL] policy without an attestor accepted"; exit 1; fi; \
	grep -q 'spec.attestors: Required value' <<<"$$out" || { echo "[FAIL] $$out"; exit 1; }; \
	echo "[OK] encryption policy without an attestor refused: spec.attestors: Required value"
	@$(call cases,$*,$(NODE_$*)) encrypted-only $(call RELEASE,$*) $(call ref,$*,build/alpine,plain) \
		$(call ref,$*,alpine,app-enc-top) $(call TOOLS,$*)

multi-arch-tests-%: policy-%
	@echo "== $*: a multi-arch image, every platform encrypted"
	@$(call cases,$*,$(NODE_$*)) multi-arch $(call ref,$*,alpine,multi-enc) $(call ref,$*,alpine,multi-plain)

# A site in service: a node running a plaintext release is set up in place,
# the release moves to the encrypted image, admission tightens, and a
# rollback to the plaintext release meets it.
installed-site-tests-%: setup-%
	@echo "== $*: encrypting an installed site"
	@$(call cases,$*,$(FRESH_$*)) installed-site $(END_$*) $(call ref,$*,build/alpine,plain) $(call RELEASE,$*)

# $(call airgap,runtime,on|off): every node of the runtime's cluster cut off
# from the internet, or restored
airgap = $(if $(filter crio,$(1)), \
	$(CRIO_CP_VM) ../crio/vm.sh ssh 'sudo sh -s $(2)' < airgap.sh && \
	$(CRIO_WORKER_VM) ../crio/vm.sh ssh 'sudo sh -s $(2)' < airgap.sh, \
	f=0; for n in $$(kind get nodes --name $(CLUSTER)); do docker exec -i $$n sh -s $(2) < airgap.sh || f=1; done; \
	[ $$f = 0 ])

# Kyverno's own images, which a site serves from its registry, pulled onto
# every node while egress is still there: Kyverno restarted may land on any.
kyverno_images = $(shell sed -n 's/^ *image: "\(.*\)"$$/\1/p' $(call kyverno_yaml,$(1)))
prepull = $(if $(filter crio,$(1)), \
	for vm in '$(CRIO_CP_VM)' '$(CRIO_WORKER_VM)'; do \
		env $$vm ../crio/vm.sh ssh 'for i in $(2); do sudo crictl pull $$i >/dev/null || exit 1; done' || exit 1; done, \
	for n in $$(kind get nodes --name $(CLUSTER)); do \
		for i in $(2); do docker exec $$n crictl pull $$i >/dev/null || exit 1; done; done)

# Admission, the key service and decryption with no egress, Kyverno
# restarted so it holds nothing fetched before. Egress is restored at the
# end, whatever the result.
airgap-tests-%: policy-%
	@echo "== $*: air-gapped: no egress from any node"
	@$(call prepull,$*,$(call kyverno_images,$*))
	@rc=0; { $(call airgap,$*,on); } && \
		$(call cases,$*,$(NODE_$*)) airgap $(call RELEASE,$*) $(call ref,$*,build/alpine,plain) || rc=1; \
	$(call airgap,$*,off); exit $$rc

# The whole flow in order. Each step is idempotent, so a step done before
# only checks its state.
flow-%:
	@echo "== flow on $*: encrypt on promotion, export and import"
	$(MAKE) -C ../encrypt promote
	@echo "== flow on $*: encryption policy, node setup, key service"
	$(MAKE) --no-print-directory policy-$*
	@echo "== flow on $*: decryption through the key service, no key on the node"
	@$(call cases,$*,$(NODE_$*)) flow $(call RELEASE,$*)

node-setup-tests: $(addprefix node-setup-tests-,$(RUNTIMES))
key-service-tests: $(addprefix key-service-tests-,$(RUNTIMES))
secret-at-rest: $(addprefix secret-at-rest-,$(RUNTIMES))
encrypted-only-tests: $(addprefix encrypted-only-tests-,$(RUNTIMES))
multi-arch-tests: $(addprefix multi-arch-tests-,$(RUNTIMES))
installed-site-tests: $(addprefix installed-site-tests-,$(RUNTIMES))
airgap-tests: $(addprefix airgap-tests-,$(RUNTIMES))
flow: $(addprefix flow-,$(RUNTIMES))

test: node-setup-tests key-service-tests secret-at-rest encrypted-only-tests multi-arch-tests \
	installed-site-tests airgap-tests flow
	@echo "[OK] site: all tests passed"

clean:
	-kind delete cluster --name $(CLUSTER) --kubeconfig $(KCFG_containerd)
	-docker rmi $(REGISTRY)/poc/tools:latest >/dev/null 2>&1
