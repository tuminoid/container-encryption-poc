# kind node image for the tpm worker: the pinned node image plus a software
# TPM, swtpm, as the PKCS#11 token through tpm2-pkcs11, with its access
# broker tpm2-abrmd on the system D-Bus; tpm2-pkcs11 finds the broker and
# its store in /etc/tpm2_pkcs11 by default. tpm2-tools import the wrapped
# key. Built locally by make, with containerd/ as the context.
ARG NODE_IMAGE
FROM ${NODE_IMAGE}
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        swtpm=0.7.1-1.5 tpm2-tools=5.7-1 tpm2-abrmd=3.0.0-1.2 libtss2-tcti-tabrmd0=3.0.0-1.2 \
        dbus=1.16.2-2 libtpm2-pkcs11-1=1.9.1-0.1 libtpm2-pkcs11-tools=1.9.1-0.1 >/dev/null && \
    install -d -m 700 /etc/tpm2_pkcs11
COPY tpm/swtpm.service tpm/tpm2-abrmd.service /etc/systemd/system/
RUN systemctl enable swtpm.service tpm2-abrmd.service
# The module allow-list, named by OCICRYPT_CONFIG on containerd.
COPY tpm/ocicrypt.conf /etc/containerd/ocicrypt/ocicrypt.conf
COPY hsm/50-ocicrypt.conf /etc/systemd/system/containerd.service.d/50-ocicrypt.conf
