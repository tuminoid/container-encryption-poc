# CRI-O decryption in a disposable Ubuntu 24.04 VM, run with plain QEMU/KVM.
# kind only runs containerd, so CRI-O gets its own node. The runtime cases
# drive CRI-O through the CRI with crictl, the PullImage path the kubelet
# uses. A second, smaller VM runs the Arch Linux CRI-O package: the same
# CRI-O version, dynamically linked, for the PKCS#11 cases the static release
# binary fails. For target/, the first VM also runs a kubeadm cluster on the
# same CRI-O, which a worker VM joins.
#
# The VM and everything it needs live in build/crio. Nothing is installed on
# the host; CRI-O is installed inside the VM from the pinned release bundle,
# Kubernetes from the signed upstream apt repository at a pinned version.
# Configuration files copied into the VMs are in files/.

include ../common.mk

# Control plane VM. A second NIC links it to the worker VM of target/, and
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
ARCH_NAMES := $(foreach p,$(ARCH_PKGS),$(firstword $(subst =, ,$(p))))
ARCH_HAVE = $$(pacman -Q $(ARCH_NAMES) 2>/dev/null | tr " " = | paste -sd " ")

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

# $(call vm-files,vm command): copy files/ to /tmp/poc-files in the VM.
define vm-files
	@$(1) ssh 'mkdir -p /tmp/poc-files'
	@for f in files/*; do $(1) scp $$f /tmp/poc-files/$${f#files/}; done
endef

# $(call crio-config,vm command): install the registry and ocicrypt
# configuration and the keyprovider, restart CRI-O only when the configuration
# changed. The keyprovider is a command CRI-O runs per pull, so replacing it
# needs no restart.
define crio-config
	@$(1) ssh 'set -e; \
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
	@$(1) scp $(PROVIDER) /tmp/poc-keyprovider
	@$(1) ssh 'cmp -s /tmp/poc-keyprovider /usr/local/bin/poc-keyprovider || \
		sudo install -m 0755 /tmp/poc-keyprovider /usr/local/bin/poc-keyprovider'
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
# SoftHSM2 stands in for an HSM vendor's PKCS#11 module.
provision: files $(CRIO_TAR) $(PROVIDER)
	$(call crio-install,$(VM))
	@$(VM) ssh 'set -e; \
		if ! dpkg-query -W -f "\$${Version}" softhsm2 2>/dev/null | grep -qx "$(SOFTHSM_PKG)"; then \
			sudo apt-get update -qq; \
			sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq softhsm2=$(SOFTHSM_PKG) >/dev/null 2>&1; fi'
	$(call crio-config,$(VM))
	@$(VM) ssh 'crio --version | grep -qx "crio version $(CRIO_VERSION)"' || \
		{ echo "[FAIL] CRI-O in the VM is not $(CRIO_VERSION)"; exit 1; }
	@echo "OK: CRI-O $(CRIO_VERSION) running in the VM"

images:
	$(MAKE) -C ../encrypt encrypt-pkcs7 encrypt-pkcs11 encrypt-dual encrypt-provider encrypt-pq \
		many-recipients

# $(call node-net,vm command,MAC,address,peer address,peer pod subnet): the
# link NIC's address and the route to the peer node's pods, in netplan
define node-net
	@$(1) ssh 'set -e; printf "%s\n" "network:" "  version: 2" "  ethernets:" "    poc-link:" \
		"      match: {macaddress: \"$(2)\"}" "      addresses: [$(3)/24]" \
		"      routes: [{to: $(5), via: $(4)}]" >/tmp/60-poc-link.yaml; \
		cmp -s /tmp/60-poc-link.yaml /etc/netplan/60-poc-link.yaml || { \
			sudo install -m 0600 /tmp/60-poc-link.yaml /etc/netplan/60-poc-link.yaml; sudo netplan apply; }'
endef

# $(call k8s-node,vm command,node address,pod subnet,packages): kernel
# modules and settings, the pinned Kubernetes packages, the kubelet's node
# address on the link, and the bridge CNI shipped in the CRI-O bundle with
# the node's own pod subnet
define k8s-node
	@$(1) ssh 'set -e; \
		printf "br_netfilter\noverlay\n" | sudo tee /etc/modules-load.d/90-k8s.conf >/dev/null; \
		sudo modprobe br_netfilter; sudo modprobe overlay; \
		sudo install -m 0644 /tmp/poc-files/90-k8s.conf /etc/sysctl.d/90-k8s.conf; sudo sysctl -q --system; \
		if ! dpkg-query -W -f "\$${Version}" kubelet 2>/dev/null | grep -qx "$(K8S_PKG)"; then \
			curl -fsSL -o /tmp/k8s-release.key $(K8S_KEY_URL); \
			sudo gpg --batch --yes --dearmor -o /etc/apt/keyrings/kubernetes.gpg /tmp/k8s-release.key; \
			sudo install -m 0644 /tmp/poc-files/kubernetes.list /etc/apt/sources.list.d/kubernetes.list; \
			sudo apt-get update -qq; \
			sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
				$(foreach p,$(4),$(p)=$(K8S_PKG)) >/dev/null 2>&1; fi; \
		echo "KUBELET_EXTRA_ARGS=--node-ip=$(2)" | sudo tee /etc/default/kubelet >/dev/null; \
		sed "s|10.85.0.0/16|$(3)|" /etc/cni/net.d/10-crio-bridge.conflist.disabled >/tmp/bridge.conflist; \
		sudo install -m 0644 /tmp/bridge.conflist /etc/cni/net.d/10-crio-bridge.conflist'
endef

# kubeadm cluster on the VM's CRI-O, advertised on the link, so that a worker
# VM can join; with 127.0.0.1 in the API server certificate for the
# forwarded port. A cluster advertised elsewhere, as a single-node cluster
# created before the link, is reset and created again.
kubernetes: provision
	$(call node-net,$(VM),$(CP_MAC),$(CP_IP),$(WORKER_IP),$(WORKER_PODS))
	$(call k8s-node,$(VM),$(CP_IP),$(CP_PODS),kubelet kubeadm kubectl)
	@$(VM) ssh 'set -e; \
		if ! sudo grep -qs -- "--advertise-address=$(CP_IP)$$" /etc/kubernetes/manifests/kube-apiserver.yaml; then \
			if [ -f /etc/kubernetes/admin.conf ]; then \
				sudo kubeadm reset -f --cri-socket=unix:///var/run/crio/crio.sock >/dev/null 2>&1; \
				sudo ip link delete cni0 2>/dev/null || true; fi; \
			sudo systemctl restart crio; \
			sudo kubeadm init --cri-socket=unix:///var/run/crio/crio.sock --pod-network-cidr=10.85.0.0/16 \
				--apiserver-advertise-address=$(CP_IP) --apiserver-cert-extra-sans=127.0.0.1 \
				--skip-token-print >/tmp/kubeadm.log 2>&1 || { tail -20 /tmp/kubeadm.log; exit 1; }; \
			mkdir -p ~/.kube; sudo install -m 0600 -o "$$(id -u)" -g "$$(id -g)" \
				/etc/kubernetes/admin.conf ~/.kube/config; \
			kubectl taint nodes -l node-role.kubernetes.io/control-plane node-role.kubernetes.io/control-plane- >/dev/null; \
		fi; \
		kubectl wait --for=condition=Ready node -l node-role.kubernetes.io/control-plane --timeout=180s >/dev/null'
	@(umask 077; $(VM) ssh 'cat ~/.kube/config' | sed 's|server: https://$(CP_IP):6443|server: https://127.0.0.1:2213|' \
		>$(VM_DIR)/kubeconfig)
	@echo "OK: Kubernetes $(K8S_PKG) on CRI-O in the VM, host kubeconfig $(VM_DIR)/kubeconfig"

worker-vm: check-tools $(VM_DIR)/noble.img
	@mkdir -p $(WORKER_DIR)
	@$(WORKER) start

# The worker gets CRI-O, access to the POC registry and Kubernetes; nothing
# for decryption, which the node-setup DaemonSet of target/ provides.
worker-provision: worker-vm $(CRIO_TAR)
	$(call vm-files,$(WORKER))
	$(call crio-install,$(WORKER))
	@$(WORKER) ssh 'set -e; sudo systemctl enable --now crio >/dev/null 2>&1; \
		cmp -s /tmp/poc-files/50-poc-registry.conf /etc/containers/registries.conf.d/50-poc.conf || { \
			sudo install -D -m 0644 /tmp/poc-files/50-poc-registry.conf /etc/containers/registries.conf.d/50-poc.conf; \
			sudo systemctl restart crio; }'
	$(call node-net,$(WORKER),$(WORKER_MAC),$(WORKER_IP),$(CP_IP),$(CP_PODS))
	$(call k8s-node,$(WORKER),$(WORKER_IP),$(WORKER_PODS),kubelet kubeadm)

# Joins once, tainted and labelled for the node-setup DaemonSet: a node that
# is not set up receives no workload that does not tolerate the taint.
worker: kubernetes worker-provision
	@$(WORKER) ssh 'test -f /etc/kubernetes/kubelet.conf' || { \
		$(VM) ssh 'kubectl delete node $(WORKER_NAME) --ignore-not-found >/dev/null'; \
		join=$$($(VM) ssh 'sudo kubeadm token create --print-join-command'); \
		set -- $$join; \
		{ echo 'apiVersion: kubeadm.k8s.io/v1beta4'; \
		echo 'kind: JoinConfiguration'; \
		echo 'discovery:'; \
		echo '  bootstrapToken:'; \
		echo "    apiServerEndpoint: $$3"; \
		echo "    token: $$5"; \
		echo "    caCertHashes: [$$7]"; \
		echo 'nodeRegistration:'; \
		echo '  criSocket: unix:///var/run/crio/crio.sock'; \
		echo '  kubeletExtraArgs:'; \
		echo '  - {name: node-ip, value: $(WORKER_IP)}'; \
		echo '  - {name: node-labels, value: poc.example.com/node-setup=enabled}'; \
		echo '  taints:'; \
		echo '  - {key: poc.example.com/node-setup, value: pending, effect: NoSchedule}'; \
		} > $(WORKER_DIR)/join.yaml; \
		$(WORKER) scp $(WORKER_DIR)/join.yaml /tmp/join.yaml; \
		$(WORKER) ssh 'sudo kubeadm join --config /tmp/join.yaml >/tmp/kubeadm.log 2>&1 || { tail -20 /tmp/kubeadm.log; exit 1; }'; \
		rm -f $(WORKER_DIR)/join.yaml; \
		echo "OK: $(WORKER_NAME) joined the cluster, tainted until set up"; }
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

# Upgrades the image to the archive snapshot once, installing the packages,
# when their versions differ from ARCH_PKGS. The software TPM runs with the
# units of the kind tpm node.
arch-provision: arch-vm $(PROVIDER)
	$(call vm-files,$(ARCH_VM))
	@$(ARCH_VM) ssh 'set -e; \
		[ "$(ARCH_HAVE)" = "$(ARCH_PKGS)" ] && exit 0; \
		echo "Server = $(ARCH_SNAPSHOT)/\$$repo/os/\$$arch" | sudo tee /etc/pacman.d/mirrorlist >/dev/null; \
		sudo pacman -Syu --noconfirm --needed --ignore linux $(ARCH_NAMES) >/tmp/pacman.log 2>&1 || \
			{ tail -20 /tmp/pacman.log; exit 1; }; \
		[ "$(ARCH_HAVE)" = "$(ARCH_PKGS)" ] || { echo "error: snapshot packages differ: $(ARCH_HAVE)"; exit 1; }; \
		sudo install -m 0644 /tmp/poc-files/crictl.yaml /etc/crictl.yaml'
	@for f in swtpm.service tpm2-abrmd.service; do $(ARCH_VM) scp ../k8s/tpm/$$f /tmp/poc-files/$$f; done
	@$(ARCH_VM) ssh 'set -e; sudo install -d -m 700 /etc/tpm2_pkcs11; \
		for f in swtpm.service tpm2-abrmd.service; do cmp -s /tmp/poc-files/$$f /etc/systemd/system/$$f || \
			sudo install -m 0644 /tmp/poc-files/$$f /etc/systemd/system/$$f; done; \
		sudo systemctl daemon-reload; sudo systemctl enable -q swtpm tpm2-abrmd; \
		sudo systemctl start swtpm tpm2-abrmd || { systemctl status --no-pager swtpm tpm2-abrmd; exit 1; }'
	$(call crio-config,$(ARCH_VM))
	@echo "OK: Arch Linux CRI-O package $$($(ARCH_VM) ssh 'pacman -Q cri-o') running in the second VM"

# The TPM token gets the next period's key, RSA 3072, wrapped as on the kind
# tpm node; the issuer side runs in the tpm node image.
distro-tests: arch-provision images keys provider
	$(MAKE) -C ../encrypt encrypt-next
	$(MAKE) -C ../k8s tpm-image
	@../k8s/tpm-deliver.sh "env $(ARCH_VM) ssh sudo sh" $(TPM_IMAGE) 1234 $(KEYS)/next.key next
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
