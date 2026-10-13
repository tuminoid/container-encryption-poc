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

TLS := --src-tls-verify=false --dest-tls-verify=false
REF = docker://$(REGISTRY)/$(REPO):$(1)

SKOPEO_MIN := 1.24.1
COSIGN_MIN := 3.1.3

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
# produces a new digest. Encrypt once and keep the result, so signatures made
# by sign/ stay valid across re-runs.
#
# $(call encrypt,tag,schemes,--encryption-key args[,source tag, default plain])
define encrypt
	@$(ASSERT) $(call REF,$(1)) $(2) >/dev/null 2>&1 || \
		skopeo copy -q $(TLS) $(3) $(call REF,$(or $(4),plain)) $(call REF,$(1))
	@$(ASSERT) $(call REF,$(1)) $(2)
endef

# Kyverno release manifest, shared by k8s/ and crio/.
KYVERNO_VERSION := v1.19.1
KYVERNO_URL := https://github.com/kyverno/kyverno/releases/download/$(KYVERNO_VERSION)/install.yaml
KYVERNO_SHA256 := d3322cb346d3d42dd0f41e230b0d1d7bc5619960e1c36fdac4d9151d724b88e6
KYVERNO_YAML := $(BUILD)/kyverno-$(KYVERNO_VERSION).yaml

.PHONY: check-base registry keys plain kms pq provider

# Keyprovider: a static Go command from keyprovider/, Go 1.26 for crypto/hpke.
# Mode kms wraps with AES-256 keys from a directory standing in for a KMS;
# KMS_KEY is the key ID images are encrypted for. Mode pq wraps with HPKE and
# the X-Wing hybrid KEM (ML-KEM-768 plus X25519) for the key pair PQ_KEY in PQ.
PROVIDER := $(BUILD)/poc-keyprovider
GO_MIN := 1.26
KMS := $(KEYS)/kms
KMS_KEY := image-key
PQ := $(KEYS)/pq
PQ_KEY := image-pq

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
	$(call require,skopeo,go install -tags "containers_image_openpgp exclude_graphdriver_btrfs" go.podman.io/skopeo/cmd/skopeo@v$(SKOPEO_MIN))
	$(call min-version,skopeo,$(shell skopeo --version 2>/dev/null | awk '{print $$3}'),$(SKOPEO_MIN))

# A stopped registry is restarted, never replaced: it holds the encrypted
# images and signatures, and re-creating it would force re-encryption.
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

pq: $(PROVIDER) keys
	@test -f $(PQ)/$(PQ_KEY).key || { \
		$(PROVIDER) keygen $(PQ) $(PQ_KEY); \
		echo "OK: X-Wing key pair $(PQ_KEY) in $(PQ)"; }

provider: $(PROVIDER) kms pq

# Plaintext source image in the local registry.
plain: registry
	@skopeo inspect --tls-verify=false $(call REF,plain) >/dev/null 2>&1 || { \
		skopeo copy -q --dest-tls-verify=false docker://$(SRC_IMAGE) $(call REF,plain); \
		echo "OK: plaintext image at $(REGISTRY)/$(REPO):plain"; }

# Release manifest, checksum verified. The POC registry is plain HTTP, so
# the existing allowInsecureRegistry=false flags are flipped; adding a second
# flag does not work, the later one wins.
$(KYVERNO_YAML):
	@mkdir -p $(BUILD)
	curl -sSfL -o $@.tmp $(KYVERNO_URL)
	echo "$(KYVERNO_SHA256)  $@.tmp" | sha256sum -c --quiet
	sed -e 's/--allowInsecureRegistry=false/--allowInsecureRegistry=true/' $@.tmp > $@
	rm -f $@.tmp
