#!/usr/bin/env bash
# Disposable cloud-image VM for the CRI-O tests, run with plain QEMU/KVM and
# user-mode networking: no root, no daemon, everything under VM_DIR. Inside
# the guest the host is 10.0.2.2, so the POC registry is 10.0.2.2:5010. SSH
# is forwarded to 127.0.0.1:VM_PORT.
#
# usage: vm.sh start | stop | ssh <cmd> | scp <src> <dst>
# environment: VM_DIR, VM_NAME, VM_PORT, VM_IMAGE (cloud image file in VM_DIR),
#              VM_MEM (MiB), optional:
#              VM_FWD   further user-mode forwards, e.g. tcp:127.0.0.1:2213-:6443
#              VM_LINK  "<local port> <remote port> <MAC>": a second NIC on a
#                       point-to-point link to another VM, as UDP datagrams on
#                       127.0.0.1, which needs no root either
# A running VM whose QEMU command line differs, as after adding a device, is
# powered off and started again.

set -eu

DIR="${VM_DIR:?VM_DIR must point at the VM directory in build/}"
NAME="${VM_NAME:?VM_NAME}"
PORT="${VM_PORT:?VM_PORT}"
BASE="${DIR}/${VM_IMAGE:?VM_IMAGE}"
MEM="${VM_MEM:?VM_MEM}"
DISK="${DIR}/disk.qcow2"
SEED="${DIR}/seed.iso"
KEY="${DIR}/id_ed25519"
PID="${DIR}/qemu.pid"
SSH_OPTS=(-i "${KEY}" -o BatchMode=yes -o LogLevel=ERROR
    -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=${DIR}/known_hosts")

QEMU=(qemu-system-x86_64 -name "${NAME}" -machine accel=kvm -cpu host -smp 4 -m "${MEM}"
    -drive "file=${DISK},if=virtio,format=qcow2"
    -drive "file=${SEED},if=virtio,format=raw,readonly=on"
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${PORT}-:22${VM_FWD:+,hostfwd=${VM_FWD}}"
    -device "virtio-net-pci,netdev=net0")
if [[ -n "${VM_LINK:-}" ]]; then
    read -r lport rport mac <<<"${VM_LINK}"
    QEMU+=(-netdev "dgram,id=net1,local.type=inet,local.host=127.0.0.1,local.port=${lport},remote.type=inet,remote.host=127.0.0.1,remote.port=${rport}"
        -device "virtio-net-pci,netdev=net1,mac=${mac}")
fi
QEMU+=(-display none -serial "file:${DIR}/console.log" -daemonize -pidfile "${PID}")

# The pidfile is trusted only if that PID is QEMU running this VM's disk;
# after a crash or reboot it may name an unrelated process.
running() {
    local pid
    [[ -f "${PID}" ]] || return 1
    pid="$(cat "${PID}")"
    [[ -r "/proc/${pid}/cmdline" ]] &&
        tr '\0' ' ' <"/proc/${pid}/cmdline" | grep -q -- "-name ${NAME} .*file=${DISK},"
}

vm_ssh() {
    ssh "${SSH_OPTS[@]}" -p "${PORT}" poc@127.0.0.1 "$@"
}

start() {
    if running; then
        [[ "$(tr '\0' ' ' <"/proc/$(cat "${PID}")/cmdline")" == "${QEMU[*]} " ]] && return 0
        echo "OK: VM ${NAME} powered off for a changed QEMU command line"
        vm_ssh 'sudo systemctl poweroff' 2>/dev/null || true
        for _ in $(seq 1 90); do running || break; sleep 1; done
        if running; then kill "$(cat "${PID}")"; sleep 2; fi
    fi
    rm -f "${PID}"
    [[ -f "${KEY}" ]] || ssh-keygen -q -t ed25519 -N '' -C "poc@${NAME}" -f "${KEY}"
    if [[ ! -f "${DISK}" ]]; then
        qemu-img create -q -f qcow2 -F qcow2 -b "${BASE}" "${DISK}" 20G
        rm -f "${DIR}/known_hosts"
        cat >"${DIR}/user-data" <<EOF
#cloud-config
hostname: ${NAME}
users:
- name: poc
  sudo: ALL=(ALL) NOPASSWD:ALL
  shell: /bin/bash
  ssh_authorized_keys:
  - $(cat "${KEY}.pub")
ssh_pwauth: false
EOF
        cloud-localds "${SEED}" "${DIR}/user-data"
    fi
    "${QEMU[@]}"
    for _ in $(seq 1 90); do
        vm_ssh true 2>/dev/null && { echo "OK: VM up, ssh -p ${PORT} poc@127.0.0.1"; return 0; }
        sleep 2
    done
    echo "error: VM did not come up, see ${DIR}/console.log"
    exit 1
}

stop() {
    if running; then
        kill "$(cat "${PID}")"
        echo "OK: VM stopped"
    elif [[ -f "${PID}" ]]; then
        echo "OK: stale pidfile removed, nothing signalled"
    fi
    rm -f "${PID}"
}

case "${1:-}" in
    start) start ;;
    stop) stop ;;
    ssh) shift; vm_ssh "$@" ;;
    scp) scp "${SSH_OPTS[@]}" -P "${PORT}" -q "$2" "poc@127.0.0.1:$3" ;;
    *) echo "usage: vm.sh start|stop|ssh <cmd>|scp <src> <dst>"; exit 1 ;;
esac
