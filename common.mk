# Shared settings and targets, included by every directory Makefile.
# Every target is idempotent: it checks state first and only acts when needed.

SHELL := /bin/bash
# Targets share the registry, keys and encrypted images: never run in parallel.
.NOTPARALLEL:
# make without a target lists the targets of the directory.
.DEFAULT_GOAL := all
.SHELLFLAGS := -eu -o pipefail -c
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
KEYS := $(ROOT)/keys
BUILD := $(ROOT)/build
SCRIPTS := $(ROOT)/scripts

# One registry for everything. Host tools use the published port, kind nodes
# and in-cluster pods use the container name on the kind network.
# registry:3.1.2 (distribution v3.1.2)
REGISTRY_NAME := encryption-poc-registry
REGISTRY_IMAGE := registry:3.1.2@sha256:ddf754342cfc8acc51a56d5d0ab6af06826461864460636d8bd5c546dab2a7b8
REGISTRY := 127.0.0.1:5010
CLUSTER_REGISTRY := $(REGISTRY_NAME):5000
REPO := alpine

# alpine:3.22, linux/amd64 manifest, pinned by digest
SRC_IMAGE := docker.io/library/alpine@sha256:3e9b4b680bfc9fb5269227cffbd6d42be39fbf7c0b908123913864aa4447e764
# alpine:3.22, linux/arm64 manifest, the second platform of the multi-arch
# image; a later build of 3.22 than SRC_IMAGE
SRC_IMAGE_ARM64 := docker.io/library/alpine@sha256:e233f2058b0628266762f745a2c17e623b418e0090f47d223909d1f9a7d4367e

TLS := --src-tls-verify=false --dest-tls-verify=false
REF = docker://$(REGISTRY)/$(REPO):$(1)

SKOPEO_MIN := 1.25.1

# $(call require,tool,install hint)
define require
	@command -v $(1) >/dev/null || { echo "error: $(1) not found. Install: $(2)"; exit 1; }
endef

# $(call min-version,name,have,want)
define min-version
	@if [ "$$(printf '%s\n%s\n' "$(3)" "$(2)" | sort -V | head -1)" != "$(3)" ]; then \
		echo "error: $(1) $(2) too old, need >= $(3)"; exit 1; fi
endef

ASSERT := $(SCRIPTS)/assert-encrypted.sh

# Encryption is not deterministic: every run draws a fresh layer key and so
# produces a new digest. Encrypt once and keep the result, so references by
# digest stay valid across re-runs.
#
# $(call encrypt,tag,schemes,--encryption-key args[,source tag, default plain])
define encrypt
	@$(ASSERT) $(call REF,$(1)) $(2) >/dev/null 2>&1 || \
		skopeo copy -q $(TLS) $(3) $(call REF,$(or $(4),plain)) $(call REF,$(1))
	@$(ASSERT) $(call REF,$(1)) $(2)
endef

# Kyverno release manifests, for site/: $(BUILD)/kyverno-<version>.yaml.
# 1.19 is the last release that also runs ClusterPolicy, so installed sites
# run it; 1.20 the current one.
KYVERNO_SHA256_v1.19.2 := 4f785937dc7fe49a0731108b15def1538923c73d9236255bc69d94d498037969
KYVERNO_SHA256_v1.20.0 := a93cbe980ce77142f6a5b2c0fdee72a2aaa7b1d0434116d2adbed1909dc9483e

.PHONY: check-base registry keys plain kms provider

# Keyprovider: a static Go command from keyprovider/. Mode kms wraps with
# AES-256 keys from a directory standing in for a KMS; KMS_KEY is the key ID
# images are encrypted for. Mode rsa wraps to the key set, see encrypt/.
PROVIDER := $(BUILD)/poc-keyprovider
# 1.26.3: the go directive of the imgcrypt ctd-decoder module containerd/ builds
GO_MIN := 1.26.3
KMS := $(KEYS)/kms
KMS_KEY := image-key
# The site's customer key, one of the key set in keys/many, and the key its
# key service holds.
SITE_KEY := r01
# Host keyprovider configuration of the kms mode, written by encrypt/.
KEYPROVIDER_CONF := $(BUILD)/keyprovider.json

# kind v0.33.0 default node image: Kubernetes v1.37.0, containerd v2.3.4
NODE_IMAGE := kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
# kind node image with a software TPM, from containerd/tpm/; built only when
# missing: bump the revision suffix when tpm/ changes
TPM_IMAGE := encryption-poc-node-tpm:v1.37.0-r2
# imgcrypt ctd-decoder built with cgo by containerd/, for containerd nodes
CTD_DECODER := $(BUILD)/ctd-decoder
# The CRI-O VMs of the kubeadm cluster, for crio/vm.sh from crio/ or site/;
# crio/ adds the forwarded API port and the link between them when it starts
# them.
CRIO_CP_VM := VM_DIR=$(BUILD)/crio VM_NAME=crio-poc VM_PORT=2210 VM_IMAGE=../crio/noble.img VM_MEM=8192
CRIO_WORKER_VM := VM_DIR=$(BUILD)/crio-worker VM_NAME=crio-worker-poc VM_PORT=2212 \
	VM_IMAGE=../crio/noble.img VM_MEM=4096

# $(call kp-conf,file,provider name,mode,key dir): keyprovider configuration
# running the POC provider on this host.
define kp-conf
	@mkdir -p $(dir $(1))
	@jq -n --arg n $(2) --arg p $(PROVIDER) --arg m $(3) --arg d $(4) --arg l $(BUILD)/keyprovider.log \
		'{"key-providers": {($$n): {"cmd": {"path": $$p, "args": [$$m, $$d, $$l]}}}}' > $(1)
endef

check-base:
	$(call require,docker,https://docs.docker.com/engine/install/)
	$(call require,jq,sudo apt install jq)
	$(call require,openssl,sudo apt install openssl)
	$(call require,curl,sudo apt install curl)
	$(call require,skopeo,CGO_ENABLED=1 go install -tags "containers_image_openpgp exclude_graphdriver_btrfs" go.podman.io/skopeo/cmd/skopeo@v$(SKOPEO_MIN))
	$(call min-version,skopeo,$(shell skopeo --version 2>/dev/null | awk '{print $$3}'),$(SKOPEO_MIN))

# A stopped registry is restarted, never replaced: it holds the encrypted
# images, and re-creating it would force re-encryption.
registry:
	@state=$$(docker inspect -f '{{.State.Running}}' $(REGISTRY_NAME) 2>/dev/null || true); \
	state=$${state//[[:space:]]/}; state=$${state:-absent}; \
	if [ "$$state" = false ]; then \
		docker start $(REGISTRY_NAME) >/dev/null; \
		echo "OK: registry $(REGISTRY_NAME) restarted"; \
	elif [ "$$state" = absent ]; then \
		docker pull -q $(REGISTRY_IMAGE) >/dev/null; \
		docker run -d --restart=always -p $(REGISTRY):5000 --name $(REGISTRY_NAME) $(REGISTRY_IMAGE) >/dev/null; \
		echo "OK: registry $(REGISTRY_NAME) started on $(REGISTRY)"; \
	fi; \
	for i in $$(seq 1 30); do curl -sf http://127.0.0.1:5010/v2/ >/dev/null && break; sleep 1; done

keys:
	@$(SCRIPTS)/genkeys.sh $(KEYS)

kms: keys
	@test -f $(KMS)/$(KMS_KEY).key || { \
		mkdir -p -m 700 $(KMS); \
		(umask 077; openssl rand -out $(KMS)/$(KMS_KEY).key 32); \
		echo "OK: KMS key $(KMS_KEY) in $(KMS)"; }

$(PROVIDER): $(ROOT)/keyprovider/main.go $(ROOT)/keyprovider/go.mod
	@mkdir -p $(BUILD)
	cd $(ROOT)/keyprovider && CGO_ENABLED=0 go build -trimpath -o $(PROVIDER) .

provider: $(PROVIDER) kms

# Plaintext source image in the local registry.
plain: registry
	@skopeo inspect --tls-verify=false $(call REF,plain) >/dev/null 2>&1 || { \
		skopeo copy -q --dest-tls-verify=false docker://$(SRC_IMAGE) $(call REF,plain); \
		echo "OK: plaintext image at $(REGISTRY)/$(REPO):plain"; }

# Release manifest, checksum verified. The POC registry is plain HTTP, so
# the existing allowInsecureRegistry=false flags are flipped; adding a second
# flag does not work, the later one wins.
$(BUILD)/kyverno-%.yaml:
	@mkdir -p $(BUILD)
	curl -sSfL -o $@.tmp https://github.com/kyverno/kyverno/releases/download/$*/install.yaml
	echo "$(KYVERNO_SHA256_$*)  $@.tmp" | sha256sum -c --quiet
	sed -e 's/--allowInsecureRegistry=false/--allowInsecureRegistry=true/' $@.tmp > $@
	rm -f $@.tmp
