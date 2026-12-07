# kind node image for the hsm worker: the pinned node image plus SoftHSM2,
# standing in for an HSM vendor's PKCS#11 module, and pkcs11-tool for the
# wrapped key import. Built locally by make.
ARG NODE_IMAGE
FROM ${NODE_IMAGE}
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        softhsm2=2.6.1-3 opensc=0.26.1-2 >/dev/null
# The module allow-list. OCICRYPT_CONFIG on containerd points at the first
# copy; the second sits at the path the ocicrypt source comment documents.
COPY ocicrypt.conf /etc/containerd/ocicrypt/ocicrypt.conf
COPY ocicrypt.conf /etc/ocicrypt-pkcs11.conf
COPY 50-ocicrypt.conf /etc/systemd/system/containerd.service.d/50-ocicrypt.conf
