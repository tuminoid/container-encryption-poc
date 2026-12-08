#!/bin/sh
# Cuts a node off from every destination but private, loopback and
# link-local addresses, as at an air-gapped site, or restores it. Runs as root
# on the node: site/cases.sh sends it to bash -s after "set -- on|off".
#
# The registry, the cluster networks and, in the CRI-O VMs, the host at
# 10.0.2.2 stay reachable; the internet does not.

set -eu

off() {
    for t in iptables ip6tables; do
        "${t}" -D OUTPUT -j AIRGAP 2>/dev/null || true
        "${t}" -D FORWARD -j AIRGAP 2>/dev/null || true
        "${t}" -F AIRGAP 2>/dev/null || true
        "${t}" -X AIRGAP 2>/dev/null || true
    done
}

case "${1:?on|off}" in
    on)
        off
        iptables -N AIRGAP
        for d in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16; do
            iptables -A AIRGAP -d "${d}" -j RETURN
        done
        iptables -A AIRGAP -j REJECT
        ip6tables -N AIRGAP
        for d in fc00::/7 fe80::/10 ::1/128; do ip6tables -A AIRGAP -d "${d}" -j RETURN; done
        ip6tables -A AIRGAP -j REJECT
        for t in iptables ip6tables; do
            "${t}" -I OUTPUT 1 -j AIRGAP
            "${t}" -I FORWARD 1 -j AIRGAP
        done
        ;;
    off) off ;;
    *) echo "usage: airgap.sh on|off" >&2; exit 1 ;;
esac
