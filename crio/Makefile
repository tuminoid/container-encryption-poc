# CRI-O decryption in a disposable Ubuntu 24.04 VM, run with plain QEMU/KVM.
# kind only runs containerd, so CRI-O gets its own node. The runtime cases
# drive CRI-O through the CRI with crictl, the PullImage path the kubelet
# uses. A single-node kubeadm cluster on the same CRI-O then runs the
# admission cases with Kyverno, as on an OpenShift-like platform.
#
# The VM and everything it needs live in build/crio. Nothing is installed on
# the host; CRI-O is installed inside the VM from the pinned release bundle,
# Kubernetes from the signed upstream apt repository at a pinned version.
# Configuration files copied into the VM are in files/.

include ../common.mk

VM_DIR := $(BUILD)/crio
VM := VM_DIR=$(VM_DIR) ./vm.sh

# Ubuntu 24.04 cloud image, release 20260926
IMAGE_URL := https://cloud-images.ubuntu.com/noble/20260926/noble-server-cloudimg-amd64.img
IMAGE_SHA256 := 6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2
CRIO_VERSION := 1.37.2
CRIO_URL := https://storage.googleapis.com/cri-o/artifacts/cri-o.amd64.v$(CRIO_VERSION).tar.gz
CRIO_SHA256 := b8824b49ac082fe0a445bab498e6b5c8daff90c680092c7f9f098c968c7f5370
# Repository in files/kubernetes.list
K8S_PKG := 1.37.1-1.1
K8S_KEY_URL := https://pkgs.k8s.io/core:/stable:/v1.37/deb/Release.key
SOFTHSM_PKG := 2.6.1-2.2ubuntu3

# The host as seen from the VM through QEMU user networking; also in
# files/50-poc-registry.conf and files/50-poc-sigstore.yaml.
VM_REGISTRY := 10.0.2.2:5010

.PHONY: all check-tools setup vm provision files images kubernetes kyverno \
	copy-keys runtime-tests admission-tests test vm-stop clean

all:
	@echo "targets: test setup vm provision kubernetes kyverno runtime-tests"
	@echo "         admission-tests vm-stop clean"

check-tools: check-base
	$(call require,qemu-system-x86_64,sudo apt install qemu-system-x86)
	$(call require,qemu-img,sudo apt install qemu-utils)
	$(call require,cloud-localds,sudo apt install cloud-image-utils)
	$(call require,ssh,sudo apt install openssh-client)
	@[ -r /dev/kvm ] && [ -w /dev/kvm ] || { \
		echo "error: /dev/kvm not accessible. Fix: sudo usermod -aG kvm $$USER, then log in again"; exit 1; }

$(VM_DIR)/noble.img:
	@mkdir -p $(VM_DIR)
	curl -sSfL -o $@.tmp $(IMAGE_URL)
	echo "$(IMAGE_SHA256)  $@.tmp" | sha256sum -c --quiet
	mv $@.tmp $@

$(VM_DIR)/crio.tar.gz:
	@mkdir -p $(VM_DIR)
	curl -sSfL -o $@.tmp $(CRIO_URL)
	echo "$(CRIO_SHA256)  $@.tmp" | sha256sum -c --quiet
	mv $@.tmp $@

vm: check-tools $(VM_DIR)/noble.img
	@$(VM) start

files: vm
	@$(VM) ssh 'mkdir -p /tmp/poc-files'
	@for f in files/*; do $(VM) scp $$f /tmp/poc-files/$${f#files/}; done

# Installs CRI-O only when the pinned version is not already running, and
# restarts it only when its registry or ocicrypt configuration changed.
# SoftHSM2 stands in for an HSM vendor's PKCS#11 module. The keyprovider is
# a command CRI-O runs per pull, so replacing it needs no restart.
provision: files $(VM_DIR)/crio.tar.gz $(PROVIDER)
	@if ! $(VM) ssh 'crio --version 2>/dev/null | grep -qx "crio version $(CRIO_VERSION)"'; then \
		$(VM) scp $(VM_DIR)/crio.tar.gz /tmp/crio.tar.gz; \
		$(VM) ssh 'set -e; cd /tmp && tar xzf crio.tar.gz && cd cri-o && sudo bash ./install >/dev/null 2>&1'; \
	fi
	@$(VM) ssh 'set -e; \
		if ! dpkg-query -W -f "\$${Version}" softhsm2 2>/dev/null | grep -qx "$(SOFTHSM_PKG)"; then \
			sudo apt-get update -qq; \
			sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq softhsm2=$(SOFTHSM_PKG) >/dev/null 2>&1; fi; \
		sudo systemctl daemon-reload; sudo systemctl enable --now crio >/dev/null 2>&1; \
		restart=; \
		for f in 50-poc-registry.conf:/etc/containers/registries.conf.d/50-poc.conf \
			ocicrypt.conf:/etc/crio/ocicrypt.conf \
			ocicrypt_keyprovider.conf:/etc/crio/ocicrypt_keyprovider.conf \
			50-ocicrypt.conf:/etc/systemd/system/crio.service.d/50-ocicrypt.conf; do \
			src=/tmp/poc-files/$${f%%:*}; dst=$${f#*:}; \
			cmp -s $$src $$dst && continue; \
			sudo mkdir -p $${dst%/*}; sudo install -m 0644 $$src $$dst; restart=1; \
		done; \
		if [ -n "$$restart" ]; then sudo systemctl daemon-reload; sudo systemctl restart crio; fi'
	@$(VM) scp $(PROVIDER) /tmp/poc-keyprovider
	@$(VM) ssh 'cmp -s /tmp/poc-keyprovider /usr/local/bin/poc-keyprovider || \
		sudo install -m 0755 /tmp/poc-keyprovider /usr/local/bin/poc-keyprovider'
	@echo "OK: CRI-O $(CRIO_VERSION) running in the VM"

images:
	$(MAKE) -C ../sign sign-legacy sign-bundle
	$(MAKE) -C ../encrypt encrypt-pkcs7 encrypt-pkcs11 encrypt-dual encrypt-provider encrypt-pq \
		many-recipients

# Single-node kubeadm cluster on the VM's CRI-O, created once. The bridge CNI
# shipped in the CRI-O bundle provides pod networking.
kubernetes: provision
	@$(VM) ssh 'set -e; \
		if ! kubectl get node >/dev/null 2>&1; then \
			sudo modprobe br_netfilter; sudo modprobe overlay; \
			sudo install -m 0644 /tmp/poc-files/90-k8s.conf /etc/sysctl.d/90-k8s.conf; \
			sudo sysctl -q --system; \
			curl -fsSL -o /tmp/k8s-release.key $(K8S_KEY_URL); \
			sudo gpg --batch --yes --dearmor -o /etc/apt/keyrings/kubernetes.gpg /tmp/k8s-release.key; \
			sudo install -m 0644 /tmp/poc-files/kubernetes.list /etc/apt/sources.list.d/kubernetes.list; \
			sudo apt-get update -qq; \
			sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
				kubelet=$(K8S_PKG) kubeadm=$(K8S_PKG) kubectl=$(K8S_PKG) >/dev/null 2>&1; \
			sudo install -m 0644 /etc/cni/net.d/10-crio-bridge.conflist.disabled \
				/etc/cni/net.d/10-crio-bridge.conflist; \
			sudo systemctl restart crio; \
			sudo kubeadm init --cri-socket=unix:///var/run/crio/crio.sock \
				--pod-network-cidr=10.85.0.0/16 --skip-token-print >/tmp/kubeadm.log 2>&1 || \
				{ tail -20 /tmp/kubeadm.log; exit 1; }; \
			mkdir -p ~/.kube; sudo install -m 0600 -o "$$(id -u)" -g "$$(id -g)" \
				/etc/kubernetes/admin.conf ~/.kube/config; \
			kubectl taint nodes --all node-role.kubernetes.io/control-plane- >/dev/null; \
		fi; \
		kubectl wait --for=condition=Ready node --all --timeout=180s >/dev/null'
	@echo "OK: Kubernetes $(K8S_PKG) on CRI-O in the VM"

kyverno: kubernetes $(KYVERNO_YAML)
	@$(VM) scp $(KYVERNO_YAML) /tmp/kyverno.yaml
	@$(VM) ssh 'kubectl apply --server-side --force-conflicts -f /tmp/kyverno.yaml >/dev/null && \
		kubectl -n kyverno rollout status deploy --timeout=300s >/dev/null'
	@echo "OK: Kyverno $(KYVERNO_VERSION) running in the VM"

setup: kyverno images

copy-keys: keys provider vm
	@$(VM) ssh 'mkdir -p /tmp/poc-keys'
	@for f in enc.key enc.crt wrong.key; do $(VM) scp $(KEYS)/$$f /tmp/poc-keys/$$f; done
	@$(VM) scp files/enc.yaml /tmp/poc-keys/enc.yaml
	@$(VM) scp $(KMS)/$(KMS_KEY).key /tmp/poc-keys/kms.key
	@$(VM) scp $(PQ)/$(PQ_KEY).key /tmp/poc-keys/pq.key

runtime-tests: setup copy-keys
	@$(VM) scp cases.sh /tmp/cases.sh
	@$(VM) ssh 'bash /tmp/cases.sh $(VM_REGISTRY)/$(REPO) \
		$(shell skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,enc-jwe)) \
		$(shell skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -r '.rootfs.diff_ids[0]')'

# Two policies, identical except for Kyverno's digest handling: pin keeps the
# defaults (tags rewritten to digests), tag turns them off.
admission-tests: setup copy-keys
	@for d in pin tag; do \
		$(SCRIPTS)/kyverno-policy.sh encrypted-images-signed admission "$(VM_REGISTRY)/*" \
			$(BUILD)/sign/chain.pem $$d > $(VM_DIR)/policy-$$d.yaml; \
	done
	@$(VM) ssh 'mkdir -p /tmp/poc-policy'
	@for d in pin tag; do $(VM) scp $(VM_DIR)/policy-$$d.yaml /tmp/poc-policy/$$d.yaml; done
	@$(VM) scp k8s-cases.sh /tmp/k8s-cases.sh
	@$(VM) ssh 'bash /tmp/k8s-cases.sh $(VM_REGISTRY)/$(REPO) /tmp/poc-policy'

test: runtime-tests admission-tests
	@echo "[OK] crio: all tests passed"

vm-stop:
	@$(VM) stop

# Removes the VM disk and its state; the downloaded images stay cached.
clean: vm-stop
	rm -f $(VM_DIR)/disk.qcow2 $(VM_DIR)/seed.iso $(VM_DIR)/user-data \
		$(VM_DIR)/known_hosts $(VM_DIR)/console.log \
		$(VM_DIR)/id_ed25519 $(VM_DIR)/id_ed25519.pub \
		$(VM_DIR)/policy-pin.yaml $(VM_DIR)/policy-tag.yaml
