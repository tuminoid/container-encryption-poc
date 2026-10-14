# Container image encryption POC, end to end.
#   encrypt: ocicrypt encryption, decryption and transport with skopeo
#   sign:    Cosign BYO-PKI signature over the encrypted digest
#   k8s:     kind cluster whose nodes decrypt at pull, plus Kyverno admission
#   crio:    CRI-O decryption in a QEMU VM

include common.mk

.PHONY: all test encrypt sign k8s crio lint clean

all:
	@echo "targets: test encrypt sign k8s crio lint clean"

test: encrypt sign k8s crio
	@echo "[OK] all POC tests done, see findings above"

encrypt:
	$(MAKE) -C encrypt test

sign:
	$(MAKE) -C sign test

k8s:
	$(MAKE) -C k8s test

crio:
	$(MAKE) -C crio test

lint:
	$(call require,shellcheck,sudo apt install shellcheck)
	$(call require,markdownlint-cli2,https://github.com/DavidAnson/markdownlint-cli2#install)
	shellcheck scripts/*.sh k8s/*.sh crio/*.sh
	@test -z "$$(gofmt -l keyprovider)" || { gofmt -l keyprovider; exit 1; }
	cd keyprovider && go vet ./...
	markdownlint-cli2 "**/*.md"

# Removes only what this POC created: its cluster and node image, its VM,
# its registry container and the generated keys/ and build/ directories in
# this repository.
clean:
	-$(MAKE) -C crio clean
	-$(MAKE) -C k8s clean
	-docker rm -f $(REGISTRY_NAME)
	-docker rmi $(REGISTRY)/$(REPO):app-plain $(REGISTRY)/$(REPO):layers-plain \
		$(REGISTRY)/$(REPO):chart-plain
	rm -rf ./keys ./build
