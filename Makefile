# Container image encryption POC, by use case; README.md lists what each one
# shows. Each use case runs targets of the directories below, each of which
# builds what it needs first and reuses what exists:
#   encrypt:    encryption, recipients and transport with skopeo, no cluster
#   containerd: a kind cluster whose containerd nodes decrypt at pull
#   crio:       CRI-O decryption in QEMU VMs
#   site:       both runtimes set up by Kubernetes workloads only: node setup
#               by a DaemonSet, a key service, admission of encrypted images

include common.mk

USE_CASES := build move node-keys nodes site migration airgap

.PHONY: all test lint clean $(USE_CASES)

all:
	@echo "use cases: $(USE_CASES)"
	@echo "also: test (every use case), lint, clean"

test: $(USE_CASES)
	@echo "[OK] all POC tests done, see findings above"

# Encrypting a release: recipients, selected layers, multi-arch images, the
# link to the plaintext image, encryption on promotion, what a scanner and
# the manifest show without the key, artifacts that do not encrypt
build:
	$(MAKE) -C encrypt encrypt-jwe encrypt-pkcs7 recipient-cert encrypt-pkcs11 encrypt-dual \
		encrypt-next encrypt-provider multi-recipient jwe-recipient decrypt decrypt-expect-fail \
		encrypt-layers many-recipients multi-arch config-link promote rewrap scan artifacts

# Moving encrypted images: registry copies, an OCI archive, a release as one
# OCI layout, docker-archive refused
move:
	$(MAKE) -C encrypt transport transport-docker-archive layout

# Keys: an HSM and a TPM holding the customer key, delivered wrapped, a
# customer key replaced, the post-quantum wrap
node-keys:
	$(MAKE) -C encrypt encrypt-pq
	$(MAKE) -C containerd hsm-tests key-change-tests tpm-tests pq-tests
	$(MAKE) -C crio distro-tests

# Nodes: what containerd and CRI-O do with an encrypted image at pull, with a
# key file, a keyprovider, or none
nodes:
	$(MAKE) -C containerd decrypt-tests cached-image plaintext-at-rest provider-tests
	$(MAKE) -C crio runtime-tests

# A site, on both runtimes: node setup by a DaemonSet, a key service,
# admission of encrypted images only, Secrets at rest, the flow end to end
site:
	$(MAKE) -C site node-setup-tests key-service-tests secret-at-rest encrypted-only-tests \
		multi-arch-tests flow

# An installed site moved from plaintext to encrypted images in place
migration:
	$(MAKE) -C site installed-site-tests

# The site with no egress from any node
airgap:
	$(MAKE) -C site airgap-tests

lint:
	$(call require,shellcheck,sudo apt install shellcheck)
	$(call require,markdownlint-cli2,https://github.com/DavidAnson/markdownlint-cli2#install)
	shellcheck scripts/*.sh encrypt/*.sh containerd/*.sh crio/*.sh site/*.sh
	@test -z "$$(gofmt -l keyprovider)" || { gofmt -l keyprovider; exit 1; }
	cd keyprovider && go vet ./...
	markdownlint-cli2 "**/*.md"

# Removes only what this POC created: its clusters and node images, its VMs,
# its registry container and the generated keys/ and build/ directories in
# this repository.
clean:
	-$(MAKE) -C site clean
	-$(MAKE) -C crio clean
	-$(MAKE) -C containerd clean
	-docker rm -f $(REGISTRY_NAME)
	-docker rmi $(REGISTRY)/$(REPO):app-plain $(REGISTRY)/$(REPO):layers-plain \
		$(REGISTRY)/$(REPO):chart-plain
	rm -rf ./keys ./build
