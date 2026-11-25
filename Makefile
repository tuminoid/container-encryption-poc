# Container image encryption POC, end to end.
#   encrypt: ocicrypt encryption, decryption and transport with skopeo
#   k8s:     kind cluster whose nodes decrypt at pull
#   crio:    CRI-O decryption in QEMU VMs
#   target:  the target level on both runtimes: node setup by a DaemonSet,
#            a key service, admission of encrypted images only

include common.mk

.PHONY: all test encrypt k8s crio target lint clean

all:
	@echo "targets: test encrypt k8s crio target lint clean"

test: encrypt k8s crio target
	@echo "[OK] all POC tests done, see findings above"

encrypt:
	$(MAKE) -C encrypt test

k8s:
	$(MAKE) -C k8s test

crio:
	$(MAKE) -C crio test

target:
	$(MAKE) -C target test

lint:
	$(call require,shellcheck,sudo apt install shellcheck)
	$(call require,markdownlint-cli2,https://github.com/DavidAnson/markdownlint-cli2#install)
	shellcheck scripts/*.sh encrypt/*.sh k8s/*.sh crio/*.sh target/*.sh
	@test -z "$$(gofmt -l keyprovider)" || { gofmt -l keyprovider; exit 1; }
	cd keyprovider && go vet ./...
	markdownlint-cli2 "**/*.md"

# Removes only what this POC created: its clusters and node images, its VMs,
# its registry container and the generated keys/ and build/ directories in
# this repository.
clean:
	-$(MAKE) -C target clean
	-$(MAKE) -C crio clean
	-$(MAKE) -C k8s clean
	-docker rm -f $(REGISTRY_NAME)
	-docker rmi $(REGISTRY)/$(REPO):app-plain $(REGISTRY)/$(REPO):layers-plain \
		$(REGISTRY)/$(REPO):chart-plain
	rm -rf ./keys ./build
