# CRI-O decryption in a disposable Ubuntu 24.04 VM, run with plain QEMU/KVM.
# kind only runs containerd, so CRI-O gets its own node. The runtime cases
# drive CRI-O through the CRI with crictl, the PullImage path the kubelet
# uses. A second, smaller VM runs the Arch Linux CRI-O package: the same
# CRI-O version, dynamically linked, for the PKCS#11 cases the static release
# binary fails. For site/, the first VM also runs a kubeadm cluster on the
# same CRI-O, which a worker VM joins.
#
# The VM and everything it needs live in build/crio. Nothing is installed on
# the host; CRI-O is installed inside the VM from the pinned release bundle,
# Kubernetes from the signed upstream apt repository at a pinned version.
# Configuration files copied into the VMs are in files/.

include ../common.mk

# Control plane VM. A second NIC links it to the worker VM of site/, and
# the API server is forwarded for kubectl on the host. The link carries the
# node addresses and the routes to the other node's pod subnet.
VM_DIR := $(BUILD)/crio
CP_MAC := 52:54:00:00:01:01
WORKER_MAC := 52:54:00:00:01:02
VM := VM_DIR=$(VM_DIR) VM_NAME=crio-poc VM_PORT=2210 VM_IMAGE=noble.img VM_MEM=8192 \
	VM_FWD=tcp:127.0.0.1:2213-:6443 VM_LINK="2220 2221 $(CP_MAC)" ./vm.sh
WORKER := $(CRIO_WORKER_VM) VM_LINK="2221 2220 $(WORKER_MAC)" ./vm.sh
WORKER_DIR := $(BUILD)/crio-worker
WORKER_NAME := crio-worker-poc
CP_IP := 192.168.100.1
WORKER_IP := 192.168.100.2
CP_PODS := 10.85.0.0/24
WORKER_PODS := 10.85.1.0/24

# Ubuntu 24.04 cloud image, release 20261017
IMAGE_URL := https://cloud-images.ubuntu.com/noble/20261017/noble-server-cloudimg-amd64.img
IMAGE_SHA256 := 04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94
CRIO_VERSION := 1.37.3
CRIO_URL := https://storage.googleapis.com/cri-o/artifacts/cri-o.amd64.v$(CRIO_VERSION).tar.gz
CRIO_SHA256 := d886154e107d57c87cb39740d43ae283b7fc24f42424d493e97e5b856a0c9457
# Repository in files/kubernetes.list
K8S_PKG := 1.37.2-1.1
K8S_KEY_URL := https://pkgs.k8s.io/core:/stable:/v1.37/deb/Release.key
# Pinned by fingerprint, not checksum: the key file changes whenever its
# expiry is extended. It must hold that key alone, as apt trusts every key
# in it.
K8S_KEY_FPR := DE15B14486CD377B9E876E1A234654DA9A296436
SOFTHSM_PKG := 2.6.1-2.2ubuntu3

# Arch Linux cloud image 20261115 and an Arch Linux Archive snapshot, which
# pins every package. The kernel stays at the image's version, so its modules
# remain loadable without a reboot.
ARCH_DIR := $(BUILD)/crio-arch
ARCH_VM := VM_DIR=$(ARCH_DIR) VM_NAME=crio-arch-poc VM_PORT=2211 VM_IMAGE=arch.qcow2 VM_MEM=2048 ./vm.sh
ARCH_IMAGE_URL := https://geo.mirror.pkgbuild.com/images/v20261115.625457/Arch-Linux-x86_64-cloudimg-20261115.625457.qcow2
ARCH_IMAGE_SHA256 := dbd02830f6eb0fe07ef6e5edaddbae8b577ce4296d9e79118904704cce0a1f60
ARCH_SNAPSHOT := https://archive.archlinux.org/repos/2026/11/15
ARCH_PKGS := cri-o=1.37.3-1 crictl=1.37.0-1 softhsm=2.7.0-2 swtpm=0.10.2-2 tpm2-abrmd=3.0.0-2 \
	tpm2-pkcs11=1.10.1-2 tpm2-pkcs11-tools=1.10.1-2 tpm2-tools=5.8-2

# The host as seen from the VM through QEMU user networking; also in
# files/50-poc-registry.conf.
VM_REGISTRY := 10.0.2.2:5010

.PHONY: all check-tools setup vm provision files images kubernetes \
	copy-keys runtime-tests arch-vm arch-provision distro-tests \
	worker-vm worker-provision worker test vm-stop clean

all:
	@echo "targets: test setup vm provision kubernetes runtime-tests arch-vm arch-provision"
	@echo "         distro-tests worker vm-stop clean"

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

# Named by version: a version bump downloads and checks the new archive.
CRIO_TAR := $(VM_DIR)/crio-$(CRIO_VERSION).tar.gz
$(CRIO_TAR):
	@mkdir -p $(VM_DIR)
	curl -sSfL -o $@.tmp $(CRIO_URL)
	echo "$(CRIO_SHA256)  $@.tmp" | sha256sum -c --quiet
	mv $@.tmp $@

$(ARCH_DIR)/arch.qcow2:
	@mkdir -p $(ARCH_DIR)
	curl -sSfL -o $@.tmp $(ARCH_IMAGE_URL)
	echo "$(ARCH_IMAGE_SHA256)  $@.tmp" | sha256sum -c --quiet
	mv $@.tmp $@

# $(call vm-files,vm command): copy files/ and vm-setup.sh to /tmp/poc-files
# in the VM.
define vm-files
	@$(1) ssh 'mkdir -p /tmp/poc-files'
	@for f in files/* vm-setup.sh; do $(1) scp $$f /tmp/poc-files/$${f##*/}; done
endef

# $(call setup,vm command,step...): a step of vm-setup.sh in the VM
setup = $(1) ssh 'bash /tmp/poc-files/vm-setup.sh $(2)'

# $(call crio-config,vm command): the registry and ocicrypt configuration
# and the keyprovider
define crio-config
	@$(1) scp $(PROVIDER) /tmp/poc-keyprovider
	@$(call setup,$(1),crio-config)
endef

# $(call vm-keys,vm command): key material for cases.sh in /tmp/poc-keys.
define vm-keys
	@$(1) ssh 'mkdir -p /tmp/poc-keys'
	@for f in enc.key enc.crt wrong.key; do $(1) scp $(KEYS)/$$f /tmp/poc-keys/$$f; done
	@$(1) scp files/enc.yaml /tmp/poc-keys/enc.yaml
	@$(1) scp files/tpm.yaml /tmp/poc-keys/tpm.yaml
	@$(1) scp $(KMS)/$(KMS_KEY).key /tmp/poc-keys/kms.key
	@$(1) scp $(PQ)/$(PQ_KEY).key /tmp/poc-keys/pq.key
endef

vm: check-tools $(VM_DIR)/noble.img
	@$(VM) start

files: vm
	$(call vm-files,$(VM))

# $(call crio-install,vm command): the pinned CRI-O release bundle, unless
# that version runs already
define crio-install
	@if ! $(1) ssh 'crio --version 2>/dev/null | grep -qx "crio version $(CRIO_VERSION)"'; then \
		$(1) scp $(CRIO_TAR) /tmp/crio.tar.gz; \
		$(1) ssh 'set -e; cd /tmp && tar xzf crio.tar.gz && cd cri-o && sudo bash ./install >/dev/null 2>&1'; \
	fi
endef

# Installs CRI-O only when the pinned version is not already running.
provision: files $(CRIO_TAR) $(PROVIDER)
	$(call crio-install,$(VM))
	@$(call setup,$(VM),softhsm $(SOFTHSM_PKG))
	$(call crio-config,$(VM))
	@$(VM) ssh 'crio --version | grep -qx "crio version $(CRIO_VERSION)"' || \
		{ echo "[FAIL] CRI-O in the VM is not $(CRIO_VERSION)"; exit 1; }
	@echo "OK: CRI-O $(CRIO_VERSION) running in the VM"

images:
	$(MAKE) -C ../encrypt encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 encrypt-dual provider-image pq-image \
		many-image

# The kubeadm cluster on the VM's CRI-O, its API server forwarded to the
# host on 127.0.0.1:2213.
kubernetes: provision
	@$(call setup,$(VM),link $(CP_MAC) $(CP_IP) $(WORKER_IP) $(WORKER_PODS))
	@$(call setup,$(VM),k8s-node $(CP_IP) $(CP_PODS) $(K8S_PKG) $(K8S_KEY_URL) $(K8S_KEY_FPR) kubelet kubeadm kubectl)
	@$(call setup,$(VM),kubeadm-init $(CP_IP))
	@(umask 077; $(VM) ssh 'cat ~/.kube/config' | sed 's|server: https://$(CP_IP):6443|server: https://127.0.0.1:2213|' \
		>$(VM_DIR)/kubeconfig)
	@echo "OK: Kubernetes $(K8S_PKG) on CRI-O in the VM, host kubeconfig $(VM_DIR)/kubeconfig"

worker-vm: check-tools $(VM_DIR)/noble.img
	@mkdir -p $(WORKER_DIR)
	@$(WORKER) start

# The worker gets CRI-O, access to the POC registry and Kubernetes; nothing
# for decryption, which the node-setup DaemonSet of site/ provides.
worker-provision: worker-vm $(CRIO_TAR)
	$(call vm-files,$(WORKER))
	$(call crio-install,$(WORKER))
	@$(call setup,$(WORKER),registry)
	@$(call setup,$(WORKER),link $(WORKER_MAC) $(WORKER_IP) $(CP_IP) $(CP_PODS))
	@$(call setup,$(WORKER),k8s-node $(WORKER_IP) $(WORKER_PODS) $(K8S_PKG) $(K8S_KEY_URL) $(K8S_KEY_FPR) kubelet kubeadm)

# Joins once, with a fresh token; a node object left by an earlier worker
# disk is deleted first.
worker: kubernetes worker-provision
	@$(WORKER) ssh 'test -f /etc/kubernetes/kubelet.conf' || { \
		$(VM) ssh 'kubectl delete node $(WORKER_NAME) --ignore-not-found >/dev/null'; \
		join=$$($(VM) ssh 'sudo kubeadm token create --print-join-command'); \
		$(WORKER) ssh "bash /tmp/poc-files/vm-setup.sh join $(WORKER_IP) $$join"; }
	@$(VM) ssh 'kubectl wait --for=condition=Ready node/$(WORKER_NAME) --timeout=180s >/dev/null'

setup: provision images

copy-keys: keys provider vm
	$(call vm-keys,$(VM))

runtime-tests: setup copy-keys
	@$(VM) scp cases.sh /tmp/cases.sh
	@$(VM) ssh 'bash /tmp/cases.sh $(VM_REGISTRY)/$(REPO) \
		$(shell skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,enc-jwe)) \
		$(shell skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -r '.rootfs.diff_ids[0]')'

arch-vm: check-tools $(ARCH_DIR)/arch.qcow2
	@$(ARCH_VM) start

# The Arch Linux snapshot packages, and the software TPM with the units of
# the kind tpm node.
arch-provision: arch-vm $(PROVIDER)
	$(call vm-files,$(ARCH_VM))
	@for f in swtpm.service tpm2-abrmd.service; do $(ARCH_VM) scp ../containerd/tpm/$$f /tmp/poc-files/$$f; done
	@$(call setup,$(ARCH_VM),arch-packages $(ARCH_SNAPSHOT) $(ARCH_PKGS))
	@$(call setup,$(ARCH_VM),tpm-units)
	$(call crio-config,$(ARCH_VM))
	@echo "OK: Arch Linux CRI-O package $$($(ARCH_VM) ssh 'pacman -Q cri-o') running in the second VM"

# The TPM token gets the replacement customer key, RSA 3072, wrapped as on
# the kind tpm node; the issuer side runs in the tpm node image.
distro-tests: arch-provision images keys provider
	$(MAKE) -C ../encrypt encrypt-next
	$(MAKE) -C ../containerd tpm-image
	@../containerd/tpm-deliver.sh "env $(ARCH_VM) ssh sudo sh" $(TPM_IMAGE) 1234 $(KEYS)/next.key next
	$(call vm-keys,$(ARCH_VM))
	@$(ARCH_VM) scp cases.sh /tmp/cases.sh
	@$(ARCH_VM) ssh 'bash /tmp/cases.sh $(VM_REGISTRY)/$(REPO) - - distro'

test: runtime-tests distro-tests
	@echo "[OK] crio: all tests passed"

vm-stop:
	@$(VM) stop
	@$(ARCH_VM) stop
	@$(WORKER) stop

# Removes the VM disks and their state; the downloaded images stay cached.
clean: vm-stop
	rm -f $(VM_DIR)/disk.qcow2 $(VM_DIR)/seed.iso $(VM_DIR)/user-data \
		$(VM_DIR)/known_hosts $(VM_DIR)/console.log \
		$(VM_DIR)/id_ed25519 $(VM_DIR)/id_ed25519.pub \
		$(VM_DIR)/kubeconfig
	rm -f $(ARCH_DIR)/disk.qcow2 $(ARCH_DIR)/seed.iso $(ARCH_DIR)/user-data \
		$(ARCH_DIR)/known_hosts $(ARCH_DIR)/console.log \
		$(ARCH_DIR)/id_ed25519 $(ARCH_DIR)/id_ed25519.pub
	rm -f $(WORKER_DIR)/disk.qcow2 $(WORKER_DIR)/seed.iso $(WORKER_DIR)/user-data \
		$(WORKER_DIR)/known_hosts $(WORKER_DIR)/console.log \
		$(WORKER_DIR)/id_ed25519 $(WORKER_DIR)/id_ed25519.pub
