# kind cluster whose nodes decrypt encrypted images at pull, with stock
# containerd stream processors and ctd-decoder from imgcrypt.
#
# Workers, selected by the poc-key node label:
#   right     holds the decryption key
#   wrong     holds an unrelated key
#   none      holds no key
#   transfer  holds the key, but pulls through the containerd Transfer Service
#   dedup     holds no key, but already has the plaintext image
#   local     holds the key, explicit use_local_image_pull in a version 3+
#             configuration: the setting a production node needs
#   hsm       holds no key file: the key is in a SoftHSM2 token, the key
#             directory holds only a pkcs11: URI. Runs the derived node image
#             built from hsm/. A replacement customer key arrives wrapped
#   provider  holds no key file: a keyprovider command unwraps the layer key
#             with a KMS key, or with an X-Wing post-quantum private key in
#             the provider's own directory, configured at the containerd
#             default path
#   tpm       holds no key file: the key is in a software TPM, delivered
#             wrapped to its storage key, used through tpm2-pkcs11. Runs the
#             derived node image built from tpm/
#
# Keys reach nodes as plain files in /etc/containerd/ocicrypt/keys, the
# runtime default. Here they are bind mounts; on real platforms the node
# configuration mechanism (MachineConfig, KubeadmConfig files, Ignition) writes
# the same file.

include ../common.mk

CLUSTER := encryption-poc
# Built only when missing: bump the revision suffix when hsm/ changes.
HSM_IMAGE := encryption-poc-node-hsm:v1.37.0-r2
HSM_PIN := 1234
IMGCRYPT_VERSION := v2.0.3
NODES := $(BUILD)/nodes
EXPECT := ./expect-pod.sh
# The cluster's own kubeconfig, never ~/.kube/config. Named on the kubectl
# command line too, as $(shell) does not see exported variables before GNU
# make 4.4; the scripts read the exported one.
export KUBECONFIG := $(BUILD)/kubeconfig
KUBECTL := kubectl --kubeconfig $(KUBECONFIG)
export KEYS NODES HSM_PIN CLUSTER_REGISTRY TPM_IMAGE
NOKEY_ERR := 'missing private key|none of the private keys could be used|wrong diff id "sha256:e3b0c442'
# containerd reports any decryption failure as this mismatch at times, see
# decrypt-tests: the alternative in every pullfail regex of a failing key
EMPTY_DIFF := wrong diff id "sha256:e3b0c442

# Images are referenced by digest, the stable reference to an encrypted image.
digest = $(shell skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,$(1)))
IMG = $(CLUSTER_REGISTRY)/$(REPO)@$(call digest,$(1))
# Chain ID of the plaintext base layer: its diff ID.
CHAIN = $(shell skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -r '.rootfs.diff_ids[0]')
# $(call clear,poc-key): drop POC images and their plaintext snapshots from a
# node, so the next encrypted pull must decrypt.
clear = ./clear-node.sh $(1) $(CLUSTER_REGISTRY) $(CHAIN)
# Node setup and the cases that change node state
NODE = CHAIN=$(CHAIN) ./node.sh
HSM_NODE = $(shell $(KUBECTL) get node -l poc-key=hsm -o jsonpath='{.items[0].metadata.name}')
TPM_NODE = $(shell $(KUBECTL) get node -l poc-key=tpm -o jsonpath='{.items[0].metadata.name}')

.PHONY: all check-tools setup images ctd-decoder hsm-image tpm-image node-files cluster \
	transfer-node local-node hsm-node tpm-node test decrypt-tests cached-image \
	plaintext-at-rest hsm-tests key-change-tests provider-tests pq-tests tpm-tests clean

all:
	@echo "targets: test setup decrypt-tests cached-image plaintext-at-rest hsm-tests"
	@echo "         key-change-tests provider-tests pq-tests tpm-tests clean"

check-tools: check-base
	$(call require,go,https://go.dev/doc/install)
	$(call require,git,sudo apt install git)
	$(call require,gcc,sudo apt install gcc)
	$(call require,kind,go install sigs.k8s.io/kind@v0.33.0)
	$(call require,kubectl,https://kubernetes.io/docs/tasks/tools/)
	@[ "$$(sysctl -n fs.inotify.max_user_instances)" -ge 512 ] || { \
		echo "error: fs.inotify.max_user_instances too low for a multi-node kind cluster."; \
		echo "  Fix: sudo sysctl fs.inotify.max_user_instances=1024"; \
		echo "  See: https://kind.sigs.k8s.io/docs/user/known-issues/#pod-errors-due-to-too-many-open-files"; \
		exit 1; }

images:
	$(MAKE) -C ../encrypt encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 encrypt-dual encrypt-next \
		provider-image pq-image layers-image many-image

$(CTD_DECODER):
	@mkdir -p $(BUILD)
	@test -d $(BUILD)/imgcrypt || git clone -q --depth 1 -b $(IMGCRYPT_VERSION) \
		https://github.com/containerd/imgcrypt $(BUILD)/imgcrypt 2>/dev/null
	cd $(BUILD)/imgcrypt/cmd && CGO_ENABLED=1 go build -o $(CTD_DECODER) ./ctd-decoder/
	@echo "OK: built ctd-decoder $(IMGCRYPT_VERSION)"

ctd-decoder: $(CTD_DECODER)

hsm-image:
	@docker image inspect $(HSM_IMAGE) >/dev/null 2>&1 || { \
		docker build -q --build-arg NODE_IMAGE=$(NODE_IMAGE) -t $(HSM_IMAGE) hsm >/dev/null; \
		echo "OK: built $(HSM_IMAGE)"; }

tpm-image:
	@docker image inspect $(TPM_IMAGE) >/dev/null 2>&1 || { \
		docker build -q --build-arg NODE_IMAGE=$(NODE_IMAGE) -t $(TPM_IMAGE) -f tpm/Dockerfile . >/dev/null; \
		echo "OK: built $(TPM_IMAGE)"; }

# The PKCS#11 key files: a URI naming the token, the key, the module and
# the PIN.
define HSM_KEY_FILE
pkcs11:
  uri: pkcs11:token=poc;object=enc;type=private?module-name=softhsm2&pin-value=$(HSM_PIN)
endef
define TPM_KEY_FILE
pkcs11:
  uri: pkcs11:token=poc;object=next;type=private?module-name=tpm2_pkcs11&pin-value=$(HSM_PIN)
endef

# Per-node key directories and the registry host config, plain HTTP. The pkcs7 recipient
# needs the certificate next to the private key. The provider node gets an
# empty key directory, its own copy of the KMS key, the X-Wing private key in
# a provider directory, and the keyprovider configuration with node paths.
# The X-Wing key cannot go into the standard key directory: ocicrypt rejects
# the unknown key type there.
NODE_DIRS := $(addprefix $(NODES)/,right wrong none hsm tpm provider provider-kms provider-pq)
node-files: keys provider $(NODE_DIRS) $(NODES)/hsm/enc.yaml $(NODES)/tpm/next.yaml
	@install -m 600 $(KEYS)/enc.key $(NODES)/right/enc.key
	@install -m 644 $(KEYS)/enc.crt $(NODES)/right/enc.crt
	@install -m 600 $(KEYS)/wrong.key $(NODES)/wrong/wrong.key
	@install -m 600 $(KMS)/$(KMS_KEY).key $(NODES)/provider-kms/$(KMS_KEY).key
	@install -m 600 $(PQ)/$(PQ_KEY).key $(NODES)/provider-pq/$(PQ_KEY).key
	@jq -n --arg p /usr/local/bin/poc-keyprovider --arg l /var/log/poc-keyprovider.log \
		'def kp(m; d): {"cmd": {"path": $$p, "args": [m, d, $$l]}}; {"key-providers": {"poc": kp("kms"; "/etc/poc-kms"), "pq": kp("pq"; "/etc/poc-pq")}}' \
		> $(NODES)/provider.json
	@mkdir -p $(BUILD)/certs.d/$(CLUSTER_REGISTRY)
	@printf '%s\n' '[host."http://$(CLUSTER_REGISTRY)"]' '  capabilities = ["pull", "resolve"]' \
		> $(BUILD)/certs.d/$(CLUSTER_REGISTRY)/hosts.toml

# Generated files: make expands a whole recipe before it runs it, so their
# directories are order-only prerequisites.
$(NODE_DIRS):
	@mkdir -p $@
$(NODES)/hsm/enc.yaml: Makefile | $(NODES)/hsm
	$(file >$@,$(HSM_KEY_FILE))
$(NODES)/tpm/next.yaml: Makefile | $(NODES)/tpm
	$(file >$@,$(TPM_KEY_FILE))

# $(call kind-worker,poc-key,key directory,node image): a worker with
# ctd-decoder, the key directory and the registry configuration mounted
define kind-worker
- role: worker
  image: $(3)
  labels: {poc-key: $(1)}
  extraMounts:
  - {hostPath: $(CTD_DECODER), containerPath: /usr/local/bin/ctd-decoder, readOnly: true}
  - {hostPath: $(NODES)/$(2), containerPath: /etc/containerd/ocicrypt/keys, readOnly: true}
  - {hostPath: $(BUILD)/certs.d, containerPath: /etc/containerd/certs.d, readOnly: true}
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
$(call kind-worker,right,right,$(NODE_IMAGE))
$(call kind-worker,wrong,wrong,$(NODE_IMAGE))
$(call kind-worker,none,none,$(NODE_IMAGE))
$(call kind-worker,transfer,right,$(NODE_IMAGE))
$(call kind-worker,dedup,none,$(NODE_IMAGE))
$(call kind-worker,local,right,$(NODE_IMAGE))
$(call kind-worker,hsm,hsm,$(HSM_IMAGE))
$(call kind-worker,provider,provider,$(NODE_IMAGE))
  - {hostPath: $(PROVIDER), containerPath: /usr/local/bin/poc-keyprovider, readOnly: true}
  - {hostPath: $(NODES)/provider-kms, containerPath: /etc/poc-kms, readOnly: true}
  - {hostPath: $(NODES)/provider-pq, containerPath: /etc/poc-pq, readOnly: true}
  - {hostPath: $(NODES)/provider.json, containerPath: /etc/containerd/ocicrypt/ocicrypt_keyprovider.conf, readOnly: true}
$(call kind-worker,tpm,tpm,$(TPM_IMAGE))
endef

$(BUILD)/kind.yaml: Makefile | $(NODES)/right
	$(file >$@,$(KIND_CONFIG))

cluster: check-tools registry ctd-decoder hsm-image tpm-image node-files $(BUILD)/kind.yaml
	@kind get clusters 2>/dev/null | grep -qx $(CLUSTER) || \
		kind create cluster --name $(CLUSTER) --kubeconfig $(KUBECONFIG) --config $(BUILD)/kind.yaml
	@[ "$$(docker inspect -f '{{json .NetworkSettings.Networks.kind}}' $(REGISTRY_NAME))" != null ] || \
		docker network connect kind $(REGISTRY_NAME)
	@$(KUBECTL) wait --for=condition=Ready node --all --timeout=180s >/dev/null

transfer-node: cluster
	@$(NODE) transfer-node

local-node: cluster
	@$(NODE) local-node

# cluster keeps an existing cluster, so a new HSM_IMAGE needs a new cluster;
# keys and registry images stay.
hsm-node: cluster
	@[ "$$(docker inspect -f '{{.Config.Image}}' $(HSM_NODE))" = $(HSM_IMAGE) ] || { \
		echo "[FAIL] $(HSM_NODE) does not run $(HSM_IMAGE); recreate the cluster: make -C containerd clean test"; \
		exit 1; }
	@$(NODE) hsm-token

# The token holds the replacement customer key, RSA 3072, delivered wrapped.
tpm-node: cluster
	@[ -n "$(TPM_NODE)" ] && [ "$$(docker inspect -f '{{.Config.Image}}' $(TPM_NODE))" = $(TPM_IMAGE) ] || { \
		echo "[FAIL] no worker runs $(TPM_IMAGE); recreate the cluster: make -C containerd clean test"; exit 1; }
	@./tpm-deliver.sh "docker exec -i $(TPM_NODE) sh" $(TPM_IMAGE) $(HSM_PIN) $(KEYS)/next.key next

setup: images cluster transfer-node local-node hsm-node tpm-node

test: setup decrypt-tests cached-image plaintext-at-rest hsm-tests key-change-tests provider-tests pq-tests \
	tpm-tests
	@echo "[OK] containerd: all tests passed"

# Every positive case runs on a cleared node: containerd skips decryption for
# layers it already has, which would make the case pass without decrypting.
decrypt-tests: setup
	@$(call clear,right)
	@$(EXPECT) jwe-on-right $(call IMG,enc-jwe) right running
	@$(call clear,right)
	@$(EXPECT) pkcs7-on-right $(call IMG,enc-pkcs7) right running
	@echo "FINDING: without a usable key the pull error is either the decoder error"
	@echo "         or a diff ID mismatch on an empty stream (sha256:e3b0c442...):"
	@$(EXPECT) jwe-on-wrong $(call IMG,enc-jwe) wrong pullfail $(NOKEY_ERR)
	@$(EXPECT) jwe-on-none $(call IMG,enc-jwe) none pullfail $(NOKEY_ERR)
	@echo "FINDING: the Transfer Service pull path does not decrypt, though the node has"
	@echo "         the key; the error varies as without a key, or is UnmarshalAny:"
	@$(EXPECT) jwe-on-transfer $(call IMG,enc-jwe) transfer pullfail 'UnmarshalAny|$(EMPTY_DIFF)'
	@echo "FINDING: explicit use_local_image_pull = true (version 3+ config) decrypts:"
	@$(call clear,local)
	@$(EXPECT) jwe-on-local $(call IMG,enc-jwe) local running
	@$(NODE) no-fallback
	@echo "Product image, all layers or only the product layer encrypted:"
	@$(call clear,right)
	@$(EXPECT) app-all-on-right $(call IMG,app-enc-all) right running
	@$(call clear,right)
	@$(EXPECT) app-top-on-right $(call IMG,app-enc-top) right running
	@echo "Ten layers, 100 recipients, the node's key last:"
	@$(call clear,right)
	@$(EXPECT) many-100-on-right $(call IMG,enc-many-100) right running
	@$(call clear,none)
	@$(EXPECT) app-top-on-none $(call IMG,app-enc-top) none pullfail $(NOKEY_ERR)
	@echo "FINDING: a node without the key runs the encrypted image when it already"
	@echo "         has the plaintext layers: unpack is skipped by diff ID, no decryption:"
	@$(call clear,dedup)
	@$(EXPECT) plain-on-dedup $(call IMG,plain) dedup running
	@$(EXPECT) jwe-on-dedup $(call IMG,enc-jwe) dedup running

# Decryption happens only at pull. With the key removed from the node, a pod
# using the already pulled image still starts.
cached-image: decrypt-tests
	@$(call clear,right)
	@$(EXPECT) jwe-cache-fill $(call IMG,enc-jwe) right running
	@$(NODE) without $(NODES)/right/enc.key $(EXPECT) jwe-cached-nokey $(call IMG,enc-jwe) right running '' Never
	@echo "FINDING: a cached decrypted image runs without the key on the node"

plaintext-at-rest: cached-image
	@$(NODE) plaintext-at-rest

# The hsm node decrypts through the HSM only; it has no key file.
hsm-tests: setup
	@$(call clear,hsm)
	@$(EXPECT) pkcs11-on-hsm $(call IMG,enc-pkcs11) hsm running
	@echo "One image for key-file and HSM sites, jwe and pkcs11 recipients:"
	@$(call clear,hsm)
	@$(EXPECT) dual-on-hsm $(call IMG,enc-dual) hsm running
	@$(call clear,right)
	@$(EXPECT) dual-on-right $(call IMG,enc-dual) right running
	@echo "The recipient type is fixed at encryption: a jwe-only image fails on the hsm node:"
	@$(call clear,hsm)
	@$(EXPECT) jwe-on-hsm $(call IMG,enc-jwe) hsm pullfail $(NOKEY_ERR)
	@echo "Without the token the pull fails:"
	@$(call clear,hsm)
	@docker exec $(HSM_NODE) softhsm2-util --delete-token --token poc >/dev/null
	@$(EXPECT) pkcs11-token-removed $(call IMG,enc-pkcs11) hsm pullfail 'Could not find a pkcs11 key|$(EMPTY_DIFF)' || \
		{ $(NODE) hsm-token; exit 1; }
	@$(NODE) hsm-token
	@echo "FINDING: without the OCICRYPT_CONFIG file a PKCS#11 key file breaks all"
	@echo "         decryption on the node, key files included; the documented"
	@echo "         /etc/ocicrypt-pkcs11.conf is not read:"
	@$(call clear,hsm)
	@$(NODE) hsm-no-config $(call IMG,enc-jwe)

key-change-tests: setup
	@$(NODE) hsm-rsa4096
	@$(NODE) key-change $(call IMG,enc-pkcs11) $(call IMG,enc-next)

# The provider node has no key file: ctd-decoder runs the provider command,
# which unwraps the layer key with the KMS key. Removing the node's KMS key
# copy stands for an unreachable KMS.
provider-tests: setup
	@$(call clear,provider)
	@$(EXPECT) provider-on-provider $(call IMG,enc-provider) provider running
	@$(call clear,right)
	@$(EXPECT) provider-on-right $(call IMG,enc-provider) right pullfail $(NOKEY_ERR)
	@echo "With the KMS unreachable the pull fails, with the provider's error or the"
	@echo "empty-stream diff ID mismatch in the pod event:"
	@$(call clear,provider)
	@$(NODE) without $(NODES)/provider-kms/$(KMS_KEY).key \
		$(EXPECT) provider-kms-down $(call IMG,enc-provider) provider pullfail 'KMS unavailable|$(EMPTY_DIFF)'
	@echo "FINDING: ocicrypt hands the provider every private key file on the node:"
	@$(call clear,provider)
	@$(NODE) provider-keys $(call IMG,enc-provider)

# Post-quantum: the provider node unwraps with its X-Wing private key.
pq-tests: setup
	@$(call clear,provider)
	@$(EXPECT) pq-on-provider $(call IMG,enc-pq) provider running
	@$(call clear,right)
	@$(EXPECT) pq-on-right $(call IMG,enc-pq) right pullfail $(NOKEY_ERR)
	@$(call clear,provider)
	@$(NODE) without $(NODES)/provider-pq/$(PQ_KEY).key \
		$(EXPECT) pq-key-removed $(call IMG,enc-pq) provider pullfail '$(PQ_KEY).key: no such file|$(EMPTY_DIFF)'
	@echo "FINDING: an X-Wing private key in the standard key directory breaks all"
	@echo "         decryption on the node, jwe key files included:"
	@$(call clear,provider)
	@$(NODE) with $(NODES)/provider $(KEYS)/enc.key $(PQ)/$(PQ_KEY).key -- \
		$(EXPECT) jwe-with-pq-key-file $(call IMG,enc-jwe) provider pullfail 'Unknown decryption key type|$(EMPTY_DIFF)'

# The tpm node decrypts through the TPM only; it has no key file.
tpm-tests: setup
	@$(NODE) tpm-sizes
	@$(call clear,tpm)
	@$(EXPECT) pkcs11-on-tpm $(call IMG,enc-next) tpm running
	@$(call clear,tpm)
	@$(EXPECT) jwe-on-tpm $(call IMG,enc-jwe) tpm pullfail $(NOKEY_ERR)

clean:
	-kind delete cluster --name $(CLUSTER) --kubeconfig $(KUBECONFIG)
	-docker rmi $(HSM_IMAGE) $(TPM_IMAGE) >/dev/null 2>&1
