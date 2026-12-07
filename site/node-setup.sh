#!/bin/sh
# Sets a node up to decrypt images. Runs in the privileged init container of
# the node-setup DaemonSet, with the host root at /host and the host PID
# namespace, so host commands run through nsenter; busybox sh. Detects the
# runtime, installs what it needs, places the node case from /config, and
# lifts the node's setup taint when the configuration is in effect.
#
#   /config/keys      private keys, exactly these files in the runtime key
#                     directory; empty for a node that uses the key service
#   /config/node      ocicrypt_keyprovider.conf, the key service the node calls
#   /config/tls       ca.crt, client.crt, client.key for the key service
#
# containerd: ctd-decoder, and a version 3 or later configuration migrated
# from the node's original one, with the local pull path selected and
# unpacked layers kept explicitly. CRI-O: the service drop-in that hands
# ocicrypt the keyprovider configuration; ocicrypt reads that file when the
# runtime starts, so a change restarts CRI-O. Restarts leave running
# containers alone.
# shellcheck shell=busybox

set -eu

H=/host
TAINT=poc.example.com/node-setup
CONF=/config/node/ocicrypt_keyprovider.conf
NODE="${NODE:?node name}"
restart=

host() { nsenter -t 1 -m -- "$@"; }

# put <src> <host path> <mode>: install when different, then flag a restart
put() {
    if ! cmp -s "$1" "${H}$2" 2>/dev/null; then
        install -D -m "$3" "$1" "${H}$2"
        restart=1
    fi
}

# sync <src dir> <host dir>: the host directory holds exactly the files of
# the source. Secret volume files are symlinks; install copies their content,
# as CRI-O rejects symlinked keys.
sync() {
    mkdir -p "${H}$2"
    chmod 700 "${H}$2"
    for f in "${H}$2"/*; do
        if [[ -e "${f}" && ! -e "$1/${f##*/}" ]]; then rm -f "${f}"; fi
    done
    for f in "$1"/*; do
        if [[ -f "${f}" ]] && ! cmp -s "${f}" "${H}$2/${f##*/}"; then install -m 600 "${f}" "${H}$2/${f##*/}"; fi
    done
}

sync /config/tls /etc/poc-keyprovider

if [[ -S "${H}/run/containerd/containerd.sock" ]]; then
    cfg=/etc/containerd/config.toml
    [[ -f "${H}${cfg}.pre-node-setup" ]] || cp "${H}${cfg}" "${H}${cfg}.pre-node-setup"
    host containerd -c "${cfg}.pre-node-setup" config migrate 2>/dev/null |
        sed -e 's/discard_unpacked_layers = true/discard_unpacked_layers = false/' \
            -e 's/use_local_image_pull = false/use_local_image_pull = true/' >/tmp/config.toml
    put /tmp/config.toml "${cfg}" 644
    put /payload/ctd-decoder /usr/local/bin/ctd-decoder 755
    # Read by every ctd-decoder run: no restart needed.
    sync /config/keys /etc/containerd/ocicrypt/keys
    if ! cmp -s "${CONF}" "${H}/etc/containerd/ocicrypt/ocicrypt_keyprovider.conf"; then
        install -m 644 "${CONF}" "${H}/etc/containerd/ocicrypt/ocicrypt_keyprovider.conf"
    fi
    if [[ -n "${restart}" ]]; then host systemctl restart containerd; fi
    host containerd config dump 2>/dev/null >/tmp/effective.toml
    if ! grep -q 'use_local_image_pull = true' /tmp/effective.toml ||
        ! grep -q 'discard_unpacked_layers = false' /tmp/effective.toml; then
        echo "containerd: local pull configuration not effective"
        exit 1
    fi
    echo "containerd set up${restart:+, restarted}"
elif [[ -S "${H}/run/crio/crio.sock" ]]; then
    sync /config/keys /etc/crio/keys
    put "${CONF}" /etc/crio/ocicrypt_keyprovider.conf 644
    printf '[Service]\nEnvironment=OCICRYPT_KEYPROVIDER_CONFIG=/etc/crio/ocicrypt_keyprovider.conf\n' >/tmp/dropin
    put /tmp/dropin /etc/systemd/system/crio.service.d/50-poc-node-setup.conf 644
    if [[ -n "${restart}" ]]; then
        host systemctl daemon-reload
        host systemctl restart crio
    fi
    if ! host systemctl show crio -p Environment |
        grep -q 'OCICRYPT_KEYPROVIDER_CONFIG=/etc/crio/ocicrypt_keyprovider.conf'; then
        echo "CRI-O: keyprovider configuration not in the service environment"
        exit 1
    fi
    echo "CRI-O set up${restart:+, restarted}"
else
    echo "no containerd or CRI-O socket on the node"
    exit 1
fi

if [[ -n "$(kubectl get node "${NODE}" -o jsonpath="{.spec.taints[?(@.key==\"${TAINT}\")].key}")" ]]; then
    kubectl taint node "${NODE}" "${TAINT}:NoSchedule-" >/dev/null
    echo "taint ${TAINT} removed from ${NODE}"
fi
