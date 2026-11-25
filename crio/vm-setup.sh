#!/usr/bin/env bash
# Provisioning steps inside a CRI-O VM, run by crio/Makefile over SSH as the
# poc user with sudo. vm-files copies this script and files/ to
# /tmp/poc-files first. Every step checks the state first and only changes
# what differs, so a re-run changes nothing.
#
# usage: vm-setup.sh crio-config
#        vm-setup.sh softhsm <package version>
#        vm-setup.sh registry
#        vm-setup.sh link <MAC> <address> <peer address> <peer pod subnet>
#        vm-setup.sh k8s-node <node address> <pod subnet> <package version> <key URL> <key fingerprint> <package>...
#        vm-setup.sh kubeadm-init <address>
#        vm-setup.sh join <node address> <kubeadm join command...>
#        vm-setup.sh arch-packages <archive snapshot URL> <name=version>...
#        vm-setup.sh tpm-units

# Command logs go to files of the poc user, not root.
# shellcheck disable=SC2024

set -euo pipefail

FILES=/tmp/poc-files
CRI_SOCKET=unix:///var/run/crio/crio.sock

# install_changed <source> <destination> <mode>: install when different;
# returns 1 when the destination was already the same
install_changed() {
    sudo cmp -s "$1" "$2" && return 1
    sudo install -D -m "$3" "$1" "$2"
}

# The registry and ocicrypt configuration and the keyprovider. CRI-O restarts
# only when its configuration changed; the keyprovider is a command CRI-O
# runs per pull, so replacing it needs no restart.
crio_config() {
    local f restart=
    sudo systemctl daemon-reload
    sudo systemctl enable --now crio >/dev/null 2>&1
    for f in 50-poc-registry.conf:/etc/containers/registries.conf.d/50-poc.conf \
        ocicrypt.conf:/etc/crio/ocicrypt.conf \
        ocicrypt_keyprovider.conf:/etc/crio/ocicrypt_keyprovider.conf \
        50-ocicrypt.conf:/etc/systemd/system/crio.service.d/50-ocicrypt.conf; do
        if install_changed "${FILES}/${f%%:*}" "${f#*:}" 0644; then restart=1; fi
    done
    if [[ -n "${restart}" ]]; then
        sudo systemctl daemon-reload
        sudo systemctl restart crio
    fi
    install_changed /tmp/poc-keyprovider /usr/local/bin/poc-keyprovider 0755 || true
}

# SoftHSM2 stands in for an HSM vendor's PKCS#11 module.
softhsm() {
    dpkg-query -W -f '${Version}' softhsm2 2>/dev/null | grep -qx "$1" && return
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "softhsm2=$1" >/dev/null 2>&1
}

# Only the POC registry, for the worker: nothing for decryption, which the
# node-setup DaemonSet of target/ provides.
registry() {
    sudo systemctl enable --now crio >/dev/null 2>&1
    if install_changed "${FILES}/50-poc-registry.conf" /etc/containers/registries.conf.d/50-poc.conf 0644; then
        sudo systemctl restart crio
    fi
}

# The link NIC's address and the route to the peer node's pods, in netplan.
link() {
    local mac="$1" address="$2" peer="$3" pods="$4"
    cat >/tmp/60-poc-link.yaml <<EOF
network:
  version: 2
  ethernets:
    poc-link:
      match: {macaddress: "${mac}"}
      addresses: [${address}/24]
      routes: [{to: ${pods}, via: ${peer}}]
EOF
    if install_changed /tmp/60-poc-link.yaml /etc/netplan/60-poc-link.yaml 0600; then sudo netplan apply; fi
}

# Kernel modules and settings, the pinned Kubernetes packages from the
# upstream apt repository, the kubelet's node address on the link, and the
# bridge CNI shipped in the CRI-O bundle with the node's own pod subnet. The
# repository key file must hold the pinned key alone, as apt trusts every
# key in it.
k8s_node() {
    local address="$1" pods="$2" version="$3" key_url="$4" fingerprint="$5" keys p packages=()
    shift 5
    for p in "$@"; do packages+=("${p}=${version}"); done
    printf 'br_netfilter\noverlay\n' | sudo tee /etc/modules-load.d/90-k8s.conf >/dev/null
    sudo modprobe br_netfilter
    sudo modprobe overlay
    sudo install -m 0644 "${FILES}/90-k8s.conf" /etc/sysctl.d/90-k8s.conf
    sudo sysctl -q --system
    if ! dpkg-query -W -f '${Version}' kubelet 2>/dev/null | grep -qx "${version}"; then
        curl -fsSL -o /tmp/k8s-release.key "${key_url}"
        keys="$(gpg --show-keys --with-colons /tmp/k8s-release.key | grep -A1 '^pub:' | grep '^fpr:')"
        [[ "${keys}" == "fpr:::::::::${fingerprint}:" ]] || {
            echo "error: ${key_url} is not key ${fingerprint} alone"
            exit 1
        }
        sudo gpg --batch --yes --dearmor -o /etc/apt/keyrings/kubernetes.gpg /tmp/k8s-release.key
        sudo install -m 0644 "${FILES}/kubernetes.list" /etc/apt/sources.list.d/kubernetes.list
        sudo apt-get update -qq
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${packages[@]}" >/dev/null 2>&1
    fi
    echo "KUBELET_EXTRA_ARGS=--node-ip=${address}" | sudo tee /etc/default/kubelet >/dev/null
    sed "s|10.85.0.0/16|${pods}|" /etc/cni/net.d/10-crio-bridge.conflist.disabled >/tmp/bridge.conflist
    sudo install -m 0644 /tmp/bridge.conflist /etc/cni/net.d/10-crio-bridge.conflist
}

# The control plane, advertised on the link so that a worker VM can join,
# with 127.0.0.1 in the API server certificate for the forwarded port. A
# cluster advertised elsewhere, as a single-node cluster created before the
# link, is reset and created again. The control plane runs workloads too.
kubeadm_init() {
    local address="$1"
    if ! sudo grep -qs -- "--advertise-address=${address}$" /etc/kubernetes/manifests/kube-apiserver.yaml; then
        if [[ -f /etc/kubernetes/admin.conf ]]; then
            sudo kubeadm reset -f --cri-socket="${CRI_SOCKET}" >/dev/null 2>&1
            sudo ip link delete cni0 2>/dev/null || true
        fi
        sudo systemctl restart crio
        sudo kubeadm init --cri-socket="${CRI_SOCKET}" --pod-network-cidr=10.85.0.0/16 \
            --apiserver-advertise-address="${address}" --apiserver-cert-extra-sans=127.0.0.1 \
            --skip-token-print >/tmp/kubeadm.log 2>&1 || {
            tail -20 /tmp/kubeadm.log
            exit 1
        }
        mkdir -p ~/.kube
        sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" /etc/kubernetes/admin.conf ~/.kube/config
        kubectl taint nodes -l node-role.kubernetes.io/control-plane node-role.kubernetes.io/control-plane- >/dev/null
    fi
    kubectl wait --for=condition=Ready node -l node-role.kubernetes.io/control-plane --timeout=180s >/dev/null
}

# Joins once, tainted and labelled for the node-setup DaemonSet: a node that
# is not set up receives no workload that does not tolerate the taint. The
# command is what kubeadm token create --print-join-command prints:
# kubeadm join <endpoint> --token <token> --discovery-token-ca-cert-hash <hash>
join() {
    local address="$1"
    [[ -f /etc/kubernetes/kubelet.conf ]] && return
    cat >/tmp/join.yaml <<EOF
apiVersion: kubeadm.k8s.io/v1beta4
kind: JoinConfiguration
discovery:
  bootstrapToken:
    apiServerEndpoint: $4
    token: $6
    caCertHashes: [$8]
nodeRegistration:
  criSocket: ${CRI_SOCKET}
  kubeletExtraArgs:
  - {name: node-ip, value: ${address}}
  - {name: node-labels, value: poc.example.com/node-setup=enabled}
  taints:
  - {key: poc.example.com/node-setup, value: pending, effect: NoSchedule}
EOF
    sudo kubeadm join --config /tmp/join.yaml >/tmp/kubeadm.log 2>&1 || {
        tail -20 /tmp/kubeadm.log
        exit 1
    }
    rm -f /tmp/join.yaml
    echo "OK: $(hostname) joined the cluster, tainted until set up"
}

# Upgrades the Arch Linux image to the archive snapshot once, installing the
# packages, when their versions differ. The kernel stays at the image's
# version, so its modules remain loadable without a reboot.
arch_packages() {
    local snapshot="$1" names=() p
    shift
    for p in "$@"; do names+=("${p%%=*}"); done
    have() { pacman -Q "${names[@]}" 2>/dev/null | tr ' ' = | paste -sd ' '; }
    [[ "$(have)" == "$*" ]] && return
    # shellcheck disable=SC2016
    echo "Server = ${snapshot}"'/$repo/os/$arch' | sudo tee /etc/pacman.d/mirrorlist >/dev/null
    sudo pacman -Syu --noconfirm --needed --ignore linux "${names[@]}" >/tmp/pacman.log 2>&1 || {
        tail -20 /tmp/pacman.log
        exit 1
    }
    [[ "$(have)" == "$*" ]] || {
        echo "error: snapshot packages differ: $(have)"
        exit 1
    }
    sudo install -m 0644 "${FILES}/crictl.yaml" /etc/crictl.yaml
}

# The software TPM and its access broker, with the units of the kind tpm node.
tpm_units() {
    local f
    sudo install -d -m 700 /etc/tpm2_pkcs11
    for f in swtpm.service tpm2-abrmd.service; do
        install_changed "${FILES}/${f}" "/etc/systemd/system/${f}" 0644 || true
    done
    sudo systemctl daemon-reload
    sudo systemctl enable -q swtpm tpm2-abrmd
    sudo systemctl start swtpm tpm2-abrmd || {
        systemctl status --no-pager swtpm tpm2-abrmd
        exit 1
    }
}

step="${1:?step}"
shift
"${step//-/_}" "$@"
