# Container image encryption POC, end to end.
#   encrypt: ocicrypt encryption, decryption and transport with skopeo
#   sign:    Cosign BYO-PKI signature over the encrypted digest
#   k8s:     kind cluster whose nodes decrypt at pull, plus Kyverno admission

include common.mk

.PHONY: all test encrypt sign k8s lint clean

all:
	@echo "targets: test encrypt sign k8s lint clean"

test: encrypt sign k8s
	@echo "[OK] all POC tests done, see findings above"

encrypt:
	$(MAKE) -C encrypt test

sign:
	$(MAKE) -C sign test

k8s:
	$(MAKE) -C k8s test

lint:
	$(call require,shellcheck,sudo apt install shellcheck)
	$(call require,markdownlint-cli2,https://github.com/DavidAnson/markdownlint-cli2#install)
	shellcheck scripts/*.sh k8s/*.sh
	markdownlint-cli2 "**/*.md"

# Removes only what this POC created: its cluster, its registry container and
# the generated keys/ and build/ directories in this repository.
clean:
	-kind delete cluster --name encryption-poc
	-docker rm -f $(REGISTRY_NAME)
	-docker rmi $(REGISTRY)/$(REPO):app-plain
	rm -rf ./keys ./build
