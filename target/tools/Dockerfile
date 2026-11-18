# Node setup and key service image: busybox for the setup script, kubectl to
# lift the node taint, ctd-decoder for containerd nodes, and the keyprovider.
# Deliberately not based on the alpine image the POC encrypts: a containerd
# node holding the same plaintext base layer would skip decryption.
FROM registry.k8s.io/kubectl:v1.37.2@sha256:d85a5b8b12b50020cc8e3f748cec093cc3746ca250c2b5ed34646b764cf927dc AS kubectl
FROM docker.io/library/busybox:1.37.0-musl@sha256:5624bb6777cf469b1fb50ae3f981b15d2715ee2fffaf20b9998cfb7843726835
COPY --from=kubectl /bin/kubectl /bin/kubectl
COPY ctd-decoder /payload/ctd-decoder
COPY poc-keyprovider node-setup.sh /bin/
