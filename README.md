# Container Image Encryption POC

<!-- cSpell:ignore ocicrypt,imgcrypt,containerd,skopeo,kyverno,keyprovider -->
<!-- cSpell:ignore snapshotter,dedup,crio,softhsm,pkcs,hpke,mlkem,swtpm -->
<!-- cSpell:ignore kubeadm,trivy,etcd -->

Can a container image be encrypted when it is built, stay encrypted in
registries and on the way to an operator, and still run on Kubernetes using
only upstream open source tools? This POC answers that end to end, and
records where it breaks. Signing is out of scope here:
[container-signing-poc](https://github.com/tuminoid/container-signing-poc)
covers it.

Yes, with conditions:

1. Images are encrypted after build with `skopeo`, or on promotion into a
   release repository, and travel as registry copies or OCI archives with
   the digest kept.
1. Nodes decrypt at pull, using only the container runtime: containerd with
   upstream `ctd-decoder`, or CRI-O. The key can be a file, or stay in an
   HSM or a TPM through PKCS#11, on containerd and on dynamically linked
   CRI-O 1.37 or later; on both runtimes the runtime can instead call a key
   service over mutually authenticated TLS, or run a keyprovider command
   that fetches the key from a KMS or unwraps it post-quantum.
1. Kubernetes workloads set the nodes up: a DaemonSet installs and
   configures decryption on containerd and CRI-O nodes, which join tainted
   until it is done.
1. Kyverno admits only images whose every layer is encrypted, without ever
   holding the decryption key.
1. The conditions: containerd needs one configuration change, and CRI-O only
   decrypts images referenced by tag. Details in
   [What the POC shows](#what-the-poc-shows).

The production flow and key lifecycle it simulates are in [FLOW.md](FLOW.md).

```mermaid
flowchart LR
    build(Plaintext image)
    enc(skopeo encrypt, ocicrypt)
    reg(Registry or OCI archive, layers stay encrypted)
    adm(Kyverno admission, encrypted only, no key)
    node(containerd or CRI-O node, set up by a DaemonSet)
    run(Decrypt at pull, run)

    build-->enc-->reg-->adm-->node-->run
```

## How image encryption works

An encrypted image is an ordinary OCI image whose layer blobs are encrypted.
The manifest and the image config stay plaintext, so registries, copy tools
and admission handle the image without a key. The format is
[ocicrypt](https://github.com/containers/ocicrypt)'s, which skopeo,
containerd's `ctd-decoder` and CRI-O all use:

1. Each layer is encrypted with a random key of its own, the layer key, and
   its media type gets the suffix `+encrypted`.
1. The layer key is wrapped once for every recipient and stored in the
   layer's annotations in the manifest, one annotation per scheme: `jwe`,
   `pkcs7` and `pkcs11` wrap it to an RSA public key, a `provider` recipient
   leaves the wrap to a keyprovider, here to a KMS key or a post-quantum key.
1. At pull, the runtime unwraps the layer key with a key it holds for one of
   the recipients, decrypts the layer and unpacks it. From then on the layer
   is plaintext in the node's storage.

```mermaid
flowchart LR
    subgraph build[Build side: public keys or KMS wrap access]
        layer(Plaintext layer)
        lk(Random layer key)
    end
    subgraph image[Encrypted image]
        manifest(Manifest, plaintext: layer digests, media types +encrypted, wrapped layer keys)
        config(Config, plaintext: diff IDs of the plaintext layers)
        blob(Layer blobs: ciphertext)
    end
    subgraph node[Node runtime]
        key(Key: file, PKCS#11 token, keyprovider or key service)
        unwrap(Unwrap the layer key)
        dec(Decrypt and unpack: plaintext in node storage)
    end
    layer-->blob
    lk-->blob
    lk-->|wrapped per recipient|manifest
    manifest-->unwrap
    key-->unwrap
    unwrap-->dec
    blob-->dec
```

Where a node keeps the key that unwraps:

| Key on the node | The node holds | Proven by |
| -- | -- | -- |
| Key file | The private key in the runtime's key directory | `k8s` `decrypt-tests`, `crio` |
| PKCS#11 token, an HSM or a TPM | A `pkcs11:` URI with the PIN; the token holds the key and unwraps | `k8s` `hsm-tests`, `tpm-tests`, `crio` `distro-tests` |
| Keyprovider command | A command ocicrypt runs per layer, with its own key or KMS access | `k8s` `provider-tests`, `pq-tests` |
| Key service | A client certificate; a gRPC service unwraps over mutual TLS | `target` `key-service-tests` |

The terms used here are in [Terms](#terms).

## Quick start

On a Linux host with Docker:

```bash
make test
```

The first run checks for the tools it needs and stops with the install command
for the first one missing; see [Requirements](#requirements). It then downloads
about 1.8 GB, builds a local registry, two kind clusters, two Ubuntu VMs with
CRI-O and an Arch Linux VM with its CRI-O package, and runs every test.
Expect about 20 minutes from clean.

Each check prints one line:

1. `[OK] ...` is a passing check. Many checks expect a failure, such as a pull
   without the key, so `pullfail`, `denied` or `fail` inside an `[OK]` line is
   the expected result.
1. `FINDING: ...` introduces an asserted finding: behaviour worth knowing,
   which the checks below it prove. If upstream changes the behaviour, the
   check fails.
1. `[FAIL] ...` or a non-zero exit is a real failure.

A green run ends with `[OK] all POC tests done, see findings above`.

The clusters, VMs and registry stay up after the run for inspection;
[AGENTS.md](AGENTS.md) "State" lists them with their ports and paths. Remove
everything with:

```bash
make clean
```

## Requirements

Linux host with Docker and buildx, nothing run as root. Each directory's
`check-tools` reports anything missing, with the install command.

| Tool | Version |
| -- | -- |
| skopeo | 1.25.1 or later, built with cgo for PKCS#11: `CGO_ENABLED=1 go install -tags "containers_image_openpgp exclude_graphdriver_btrfs" go.podman.io/skopeo/cmd/skopeo@v1.25.1` |
| kind | 0.33.0, node image Kubernetes 1.37.0, containerd 2.3.4 |
| go | 1.26 or later, for `crypto/hpke` |
| helm | 4.2 tested; OCI registry support needs 3.8 or later |
| kubectl, gcc, git, jq, openssl, curl | current |
| qemu-system-x86, qemu-utils, cloud-image-utils | Ubuntu 24.04 packages, QEMU 8.2 or later for the `dgram` link between the CRI-O VMs, plus read-write `/dev/kvm` |

The kind clusters need `fs.inotify.max_user_instances` of at least 512;
`k8s` `check-tools` prints the `sysctl` command when it is lower. Ports
`127.0.0.1:5010` (registry), `127.0.0.1:2210` to `2213` (VM SSH and the
CRI-O cluster API) and UDP `127.0.0.1:2220` and `2221` (the link between the
CRI-O VMs) must be free. The Ubuntu VMs need network access to
`pkgs.k8s.io`, the Arch Linux VM to `archive.archlinux.org`.

## Running parts

`make test` runs the four directories in order. Each directory, and each
target inside it, also runs standalone: it builds whatever it needs first,
such as keys, the registry, the encrypted images or the cluster, and reuses it
when it already exists. Every target is idempotent; a second run re-uses the
encrypted images, clusters, VMs and Kyverno installs.

```bash
make test              # everything below, in order
make -C encrypt test   # encryption, recipients, transport, what an image reveals; no cluster
make -C k8s test       # containerd nodes in kind: key file, HSM, TPM, keyprovider
make -C crio test      # CRI-O in VMs: the release binary and the Arch Linux package
make -C target test    # both runtimes, set up by Kubernetes workloads only

# Single cases inside a directory, for example:
make -C k8s decrypt-tests       # node cases only
make -C k8s hsm-tests           # PKCS#11 cases only
make -C k8s tpm-tests           # software TPM cases only
make -C k8s provider-tests      # KMS keyprovider cases only
make -C k8s pq-tests            # post-quantum keyprovider cases only
make -C crio runtime-tests      # CRI-O through crictl only
make -C crio distro-tests       # PKCS#11 on the Arch Linux CRI-O package only
make -C target flow             # the target-level flow, both runtimes
make -C target flow-crio        # one runtime: append -containerd or -crio

make lint           # shellcheck, gofmt, go vet and markdownlint
make clean          # deletes the clusters, VMs, registry, keys/ and build/
```

`make -C <dir>` without a target lists the targets of that directory.

## What the POC shows

Grouped by area; the [Findings](#findings) table below lists every asserted
finding with its test.

### Encryption and transport

1. Encryption with `skopeo copy --encryption-key` works for `jwe` and `pkcs7`
   recipients and for multiple recipients. A `pkcs7` recipient certificate
   is never validated: an expired one that allows signatures only is
   accepted. skopeo does not warn when it leaves
   an image unencrypted, so every encrypt is followed by
   `scripts/assert-encrypted.sh`.
1. Recipients scale with the manifest: every layer carries a wrapped key per
   recipient, under 1 KB each with RSA keys. A ten-layer image with 100
   recipients, the matching key last, decrypts on both runtimes, and takes
   about twice as long to decrypt as with one recipient, since every
   recipient before the matching one is tried. At about 4 MiB, roughly 430
   recipients on ten layers, `registry:3` refuses the manifest. The number of
   recipients is readable from the annotations by anyone holding the image.
1. `--encrypt-layer` encrypts selected layers only. The `app` product image
   is tested both ways: all layers encrypted, and only the product layer, with
   the base layer left as the identical public alpine blob. Both decrypt and
   run with the key; without it, the partly encrypted image fails to pull.
1. Only container images encrypt. skopeo copies a Helm chart stored as an
   OCI artifact unchanged, but refuses to encrypt it: ocicrypt encryption is
   limited to image layer media types, and SBOMs or other artifacts with
   their own media types follow the same rule. Wrapped as the layer of a
   scratch image the chart encrypts and decrypts, but Helm only pulls its own
   media types, so the operator decrypts and extracts the chart with skopeo
   before `helm install`.
1. Encryption is not deterministic: each run draws a new layer key and gives a
   new digest. Encrypt once, and keep the result.
1. Recipients are fixed at encryption. skopeo cannot add one to an encrypted
   image, so changing recipients means decrypt, then re-encrypt with new
   layer blobs and a new digest.
1. `oci-archive` transport keeps the manifest digest for a disconnected
   hand-off. `docker-archive` refuses encrypted images.
1. A whole release travels as one OCI layout: four encrypted images copied
   as tags into an `oci:` directory and archived with `tar`. skopeo loads
   each image from the tar by name into another repository with its digest
   unchanged, and every image decrypts to the exact plaintext layer blobs.
   skopeo reads any image from such a tar as `oci-archive:`, but every copy
   to an `oci-archive:` destination replaces the archive, so the release is
   assembled in an `oci:` directory. Encrypted layers do not deduplicate:
   the same alpine layer is a separate blob in each image encrypted with it.
1. Release images can be encrypted on promotion: the plaintext build image
   is copied into the release repository and encrypted on the way, for a
   KMS key of the keyprovider, then exported as an `oci-archive` and
   imported at the site with the digest kept; the site copy decrypts to the
   build layers.

### containerd

The decision a containerd node makes for an encrypted layer at pull:

```mermaid
flowchart TD
    pull(Kubelet pulls an encrypted image)
    path{Pull path}
    transfer(Transfer Service, the default since 2.1: fails, though the node has the key)
    have{Plaintext layer already on the node, by diff ID}
    skip(Unpack skipped: runs without decrypting, even without a key)
    key{Usable key for a recipient}
    fail(Pull fails; the error varies)
    run(ctd-decoder decrypts; plaintext layer in the snapshotter; runs)

    pull-->path
    path-->|default|transfer
    path-->|use_local_image_pull = true, or kind's fallback|have
    have-->|yes|skip
    have-->|no|key
    key-->|no|fail
    key-->|yes|run
```

1. containerd decrypts at pull with stock stream processors, upstream
   `ctd-decoder` and a key file in `/etc/containerd/ocicrypt/keys`. No other
   node software is needed, but containerd 2.1+ must be configured with
   `use_local_image_pull = true` in a version 3 or later configuration. Pods on
   nodes with the wrong or no key fail to pull.

### HSM and TPM

1. With PKCS#11 the containerd node holds no key file, only a `pkcs11:` URI
   into an HSM token; SoftHSM2 stands in for the HSM. Encryption for a
   `pkcs11` recipient needs only the public key. One image encrypted for
   both `jwe` and `pkcs11` recipients of the same key pair runs on key-file
   and HSM nodes alike, while a `jwe`-only image does not run on the HSM
   node. This needs a cgo build of `ctd-decoder`, and `OCICRYPT_CONFIG`
   pointing at the module allow-list in the containerd environment.
   On CRI-O the same works with a dynamically linked build, here the Arch
   Linux package; the static release binary cannot load the module.
   SoftHSM2 2.6 unwraps RSA-OAEP only with SHA-1, so the POC encrypts with
   `OCICRYPT_OAEP_HASHALG=sha1`; the hash is recorded in the image, so nodes
   need no such setting, and a real HSM keeps the SHA-256 default.
1. A new key period works at an HSM site without the image key ever being in
   plaintext there: the token generates an import key pair, the issuer wraps
   the next period's key to it (an AES-256 transport key under RSA PKCS#1
   v1.5, the key under AES key wrap with padding, RFC 5649), and the token
   unwraps it. With a `pkcs11:` URI per period the node runs both periods'
   releases.
   Destroying the old key in the token retires the old release, while the
   new one keeps running with the old URI file still in place.
1. The key can stay in the node's TPM. A software TPM, swtpm, serves as
   the PKCS#11 token through tpm2-pkcs11 and its access broker. The issuer
   wraps the image key offline to the public part of the TPM's storage key
   with `tpm2_duplicate`, without a TPM; the TPM imports it and the token
   links it, so the key is never in plaintext on the node. containerd and
   the dynamically linked CRI-O decrypt with a `pkcs11:` URI, as with
   SoftHSM2. The TPM takes RSA 2048 and 3072 keys, not RSA 4096: the TPM
   node holds the next period's RSA 3072 key.

### Keyprovider and post-quantum

1. A keyprovider, here `keyprovider/`, a small Go command that wraps the
   layer key with AES-256-GCM under a KMS key, replaces node keys entirely:
   the node holds only the provider and its configuration, and the image
   carries only a KMS key ID. Both runtimes run it, including the static
   CRI-O binary that cannot load PKCS#11 modules. Every decryption then needs
   the KMS: with it unreachable the pull fails, and so does encryption,
   without pushing anything. Cached images and, on containerd, plaintext
   layers already on the node skip decryption and so the KMS too. containerd
   reads the configuration from its default path; CRI-O needs
   `OCICRYPT_KEYPROVIDER_CONFIG` on the service.
1. Post-quantum key wrapping works through the same provider, in its `pq`
   mode: HPKE (RFC 9180) with the X-Wing hybrid KEM, ML-KEM-768 plus X25519,
   from the Go 1.26 standard library. The build side encrypts with the public
   key only; nodes need the provider and the private key, in the provider's
   own directory. Both runtimes decrypt. A post-quantum image is only
   protected as such when it has no other recipient: a `jwe` recipient next
   to it lets the RSA key alone decrypt.

### CRI-O

1. CRI-O decrypts with a key file in `/etc/crio/keys`, but only for images
   pulled by tag. Unlike containerd it decrypts even when the plaintext
   layers are already on the node.

### Target level: Kubernetes workloads only

How a node of `target/` gets set up and decrypts, on either runtime:

```mermaid
sequenceDiagram
    participant N as Node, joins tainted
    participant D as node-setup DaemonSet
    participant P as Workload pod
    participant R as Runtime and ocicrypt
    participant K as Key service, control plane
    N->>D: DaemonSet pod tolerates the setup taint
    D->>N: ctd-decoder and containerd configuration, or the CRI-O drop-in, plus keyprovider configuration and client certificate
    D->>N: restart the runtime if changed, lift the taint
    P->>N: scheduled once the taint is gone
    N->>R: pull the encrypted image
    R->>K: UnWrapKey over TLS 1.3 with the client certificate
    K->>K: unwrap the layer key with the KMS key from its Secret
    K->>R: layer key
    R->>N: decrypt, unpack, run
```

1. On the target level nothing reaches a node by hand, and both runtimes
   pass the same cases. `target/` runs a three-node kind cluster on the
   stock node image, and a kubeadm cluster on the CRI-O VM with a second VM
   that joins after the setup exists. Nodes join with a taint. A privileged
   DaemonSet installs `ctd-decoder` and a migrated version 4 containerd
   configuration with the local pull path set explicitly, or the CRI-O
   service drop-in, places the node case, restarts the runtime when the
   configuration changed, and lifts the taint. Before it runs, a pod for
   the encrypted image waits on the taint, and forced onto the node fails
   to pull; after it, the same pod starts, without kind's implicit
   fallback to the local pull path.
1. The keyprovider also runs as a gRPC key service, the ocicrypt
   `KeyProviderService`, over TLS 1.3 with a required client certificate,
   once as a Deployment on the control plane behind a Service with a fixed
   cluster IP, and once as a host network DaemonSet serving its own node on
   `127.0.0.1`. With the Deployment the decrypting node holds the client
   certificate and the keyprovider configuration, no image key or KMS key,
   and decrypts on both runtimes; the service logs one unwrap per layer,
   with the client's certificate name and the key ID. The DaemonSet mounts
   the KMS key on the node it serves, so it shows the local transport only,
   and runs there only for its own cases.
   With the service down a pull fails, while a cached image still starts.
   A client certificate from another CA is refused in the handshake. The
   service reads the KMS key from a Kubernetes Secret: without encryption
   at rest configured on the API server, as in both clusters here, etcd
   stores it in plaintext, and anyone who reads etcd, its backups or the
   Secret through the API holds the key. A KMS provider for encryption at
   rest, RBAC limited to the service account, and etcd access control
   protect it.
1. Encryption-only admission is expressible: a Kyverno
   ImageValidatingPolicy reads the manifest with `getImageData` and
   requires every layer media type to end in `+encrypted`. It admits the
   release, by digest on containerd and by tag on CRI-O, and denies a
   plaintext image, an image with a public base layer, and a plaintext init
   or ephemeral container. Its image glob must match every image: Kyverno
   evaluates only the images it matches, and admits the rest unchecked. The
   policy schema requires an attestor although no rule verifies a
   signature, so the policy declares one it never uses, and turns
   `required` off, or Kyverno denies every image the policy verifies no
   signature for. It cannot cover the namespace of the node setup and the
   key service, whose images must run before any key is in place.

### What an encrypted image reveals

1. Without the key a scanner sees nothing: trivy fails on an encrypted
   layer. Its cache, though, is keyed by the diff IDs in the image config,
   which stays unencrypted, so after a scan of the plaintext image trivy
   reports the plaintext packages for the encrypted one. A `jwe` recipient
   entry carries only `alg: RSA-OAEP` and the wrapped key, no key ID; the
   size of the wrapped key reveals the RSA key size.

### Findings

Each finding is asserted by a test, unless marked otherwise, so a behaviour
change upstream breaks the build. The second column names the directory and
the test.

| Finding | Where |
| -- | -- |
| containerd's Transfer Service pull path, the default since 2.1, does not decrypt, though the node has the key: `could not UnmarshalAny() the decrypt data`, or, varying between pulls, the empty-stream diff ID mismatch. Decryption works only on the local pull path. kind falls back to it because it sets `discard_unpacked_layers = true`; elsewhere set `use_local_image_pull = true`, which takes effect only in a version 3 or later config; in a version 2 file it is silently ignored (observed while building, not a test) | `k8s` `decrypt-tests`, `transfer` and `local` nodes |
| A node without the key runs an encrypted image when it already has the identical plaintext layers: unpack is skipped by diff ID and no decryption happens | `k8s` `decrypt-tests`, `dedup` node |
| A cached, decrypted image keeps running after the key is removed from the node | `k8s` `cached-image` |
| Unpacked layers are plaintext in the node snapshotter | `k8s` `plaintext-at-rest` |
| Without a usable key the pull error varies: decoder error, or a diff ID mismatch on an empty stream (`sha256:e3b0c442...`) | `k8s` `decrypt-tests`, accepting either, so a fix fails no test |
| The recipient count of every layer is readable from the manifest without any key | `encrypt` `many-recipients` |
| Past 4 MiB, here 450 recipients on ten layers, `registry:3` refuses the manifest: `manifest invalid`, `http: request body too large` in the registry log | `encrypt` `many-recipients` |
| skopeo refuses to encrypt a Helm chart artifact: `encryption specified but no counterpart for mediatype: "application/vnd.cncf.helm.chart.content.v1.tar+gzip"`; nothing is stored | `encrypt` `artifacts` |
| Helm cannot pull a chart wrapped in an encrypted image layer: `manifest does not contain minimum number of descriptors`; decryption is a separate operator step | `encrypt` `artifacts` |
| skopeo cannot add a recipient to an encrypted image: `--encryption-key and --decryption-key cannot be specified together` | `encrypt` `rewrap` |
| Every copy to an `oci-archive:` destination replaces the archive, as documented in `containers-transports(5)`, though skopeo reads any image from a multi-image one. A release of several images is assembled in an `oci:` layout and archived with `tar` | `encrypt` `layout` |
| Each encrypted copy of a layer is a blob of its own, and the plaintext image config names its diff ID: the alpine layer is stored four times in a four-image layout, and every config shows it is the public alpine layer, without any key | `encrypt` `layout` |
| trivy cannot scan an encrypted layer: `failed to extract the archive`. After a scan of the plaintext image it reports the plaintext packages for the encrypted image: its layer cache is keyed by the unencrypted diff IDs in the image config | `encrypt` `scan` |
| A `jwe` recipient entry does not identify its key: headers `{"alg":"RSA-OAEP"}` only, no `kid`; the wrapped key length gives the RSA key size | `encrypt` `jwe-recipient` |
| A classical recipient next to a post-quantum one voids the post-quantum protection: every recipient wraps the same layer key, so `enc.key` alone decrypts a `jwe` plus `pq` image, without any provider | `encrypt` `encrypt-pq` |
| `pkcs7` decryption needs the recipient certificate next to the private key | `crio` `pkcs7-without-cert`; the certificate is installed with the key everywhere |
| A `pkcs7` recipient certificate is never validated: an expired certificate whose key usage allows digital signatures only is accepted for encryption, so nothing in the tooling keeps signing keys out of encryption, and a CRL plays no part | `encrypt` `recipient-cert` |
| CRI-O cannot pull an encrypted image by digest: `should be decrypted, but we can't modify the manifest: Destination specifies a digest`. Decryption rewrites the manifest, which a digest reference forbids | `crio` |
| CRI-O, unlike containerd, decrypts even when the plaintext layers are present, so a node without the key cannot run the image | `crio` |
| On CRI-O too, a cached decrypted image runs without the key and layers are plaintext in storage | `crio` |
| CRI-O rejects symlinked key files | `crio` |
| A wrapped RSA 4096 private key cannot be imported with OpenSC `pkcs11-tool` 0.26: its unwrap reads at most 2048 bytes, the wrapped key is 2384, and SoftHSM2 refuses the truncated input with `CKR_GENERAL_ERROR`; RSA 3072, 1808 bytes, unwraps. Fixed in OpenSC [#3696](https://github.com/OpenSC/OpenSC/pull/3696), not in 0.26 or 0.27. The image key of the next period is RSA 3072, while `enc.key`, RSA 4096, is imported into the token in plaintext | `k8s` `key-period-tests` |
| Without a readable `OCICRYPT_CONFIG` file, a PKCS#11 key file in the keys directory breaks all decryption on the node, key files included: `No ocicrypt config file was found`. The `/etc/ocicrypt-pkcs11.conf` named in the ocicrypt source comment is not read | `k8s` `hsm-tests` |
| The software TPM, swtpm 0.7.1 on Debian and 0.10.2 on Arch Linux, takes RSA 2048 and 3072, not RSA 4096: `tpm2_testparms rsa4096` fails on both, and on Debian `tpm2_import` of a key duplicated to it fails with `value is out of range`. The TPM nodes hold the next period's RSA 3072 key | `k8s` `tpm-tests`; `tpm2_testparms` also `crio` `distro-tests` |
| ocicrypt hands a keyprovider every private key file in the node key directory (`privkeys`), so a KMS provider receives the node's local keys on every unwrap | `k8s` `provider-tests` |
| A private key ocicrypt does not know, here an X-Wing key, in the node key directory breaks all decryption on the node: `Unknown decryption key type`; on CRI-O, which reads the key directory on every pull, plaintext images fail too. Post-quantum keys cannot use the standard key file delivery path | `k8s` `pq-tests`, `crio` |
| The CRI-O release binary is statically linked and cannot load a PKCS#11 module: `Please check module path`. The Arch Linux package of the same version, dynamically linked, decrypts with the same key file and configuration | `crio` `runtime-tests`, `distro-tests` |
| CRI-O before 1.37 cannot use a PKCS#11 key file at all, however it is linked: ocicrypt before 1.3.1 sorts it as a plain private key, so the PKCS#11 unwrapper is never tried and the pull fails with `missing private key`. Fedora 44 packages CRI-O 1.32.0 | Checked by hand on Fedora 44, not a test; ocicrypt [#139](https://github.com/containers/ocicrypt/pull/139) |
| A stock node cannot decrypt: containerd has no stream processor for encrypted layers, `failed to get stream processor`; CRI-O without a key or a key service fails with `missing private key` | `target` `node-setup-tests` |
| A client certificate from a CA the key service does not trust is never sent: the Go TLS client offers only certificates issued by the CAs the server names, so the server logs `client didn't provide a certificate` and the pull fails. Presented by `openssl s_client`, the service refuses it: `certificate signed by unknown authority` | `target` `key-service-tests` |
| ocicrypt sends the remote key service every private key file on the node too, as the keyprovider command: the service received both key files, over the network | `target` `key-service-tests` |
| The key service's KMS key, a Kubernetes Secret, is stored in plaintext in etcd when the API server has no encryption at rest configured, the kubeadm and kind default | `target` `secret-at-rest` |
| An ImageValidatingPolicy without an attestor is refused, `spec.attestors: Required value`, even when no rule verifies a signature: an encryption-only policy declares an attestor it never uses, and sets `required: false`, or it denies every image with `no policy performed a signature or attestation check on it` (the attestor tested, `required` observed while building) | `target` `encrypted-only-tests` |
| An ImageValidatingPolicy matching `pods/ephemeralcontainers` never turns ready unless background evaluation is off: the Kyverno reports controller cannot list the subresource | Observed while building, not a test |
| A policy requiring every layer to be `+encrypted` denies a plaintext image, an image with a public base layer, a plaintext init or ephemeral container, and the node setup image that must run before any key is in place | `target` `encrypted-only-tests` |

## How it is built

What a run builds on the host, with the ports it uses:

```mermaid
flowchart LR
    subgraph host[Host, no root]
        reg(Registry container, 127.0.0.1:5010)
        tools(skopeo, the keyprovider, keys/ and build/)
        subgraph kind1[kind cluster encryption-poc]
            w1(Nine containerd workers, one per poc-key case)
        end
        subgraph kind2[kind cluster encryption-poc-target]
            w2(Control plane with the key service, two tainted workers)
        end
        subgraph vms[QEMU VMs, user networking]
            cp(crio-poc: CRI-O and the kubeadm control plane, SSH 2210, API 2213)
            wk(crio-worker-poc: CRI-O worker, SSH 2212)
            arch(crio-arch-poc: Arch Linux CRI-O package, SSH 2211)
        end
    end
    tools-->reg
    reg-->|kind network|w1
    reg-->|kind network|w2
    reg-->|10.0.2.2:5010|cp
    reg-->|10.0.2.2:5010|wk
    reg-->|10.0.2.2:5010|arch
    cp<-->|UDP 2220 and 2221|wk
```

| Directory | Content |
| -- | -- |
| `encrypt/` | Encryption with skopeo: the images in `Makefile`, the checks in `cases.sh`; the product image in `app/`, the ten-layer image in `layers/`, the Helm chart in `chart/` |
| `k8s/` | The kind cluster of decrypting containerd nodes: `node.sh` sets nodes up and runs the cases that change a node, `expect-pod.sh` runs a pod and asserts its outcome, `clear-node.sh` removes its images first; `hsm/` and `tpm/` derive the node images with SoftHSM2 and a software TPM, `hsm-deliver.sh` and `tpm-deliver.sh` deliver a key wrapped into their tokens |
| `keyprovider/` | Keyprovider command, Go standard library only: `kms` mode with a key directory standing in for the KMS, `pq` mode with X-Wing HPKE, `keygen`, and `serve`, the `kms` unwrap as a gRPC key service with mutual TLS |
| `crio/` | The CRI-O VMs: `vm.sh` runs them, `vm-setup.sh` provisions them over SSH with the files in `files/`, `cases.sh` runs the cases inside them with `crictl` |
| `target/` | The target level on both runtimes: `node-setup.sh` and its DaemonSet, the key service manifests, `policy.sh` for the encryption policy, the tools image, `cases.sh` for the cases |
| `scripts/` | `genkeys.sh` for every key, `assert-encrypted.sh` after every encrypt |

The Makefiles hold the order and the images; each case is a function of a
script, so it reads and runs as plain shell. Every script names its usage
and environment in its header.

Workers in the kind cluster, selected by the `poc-key` node label:

| Label | Key | Purpose |
| -- | -- | -- |
| `right` | decryption key | Decrypts and runs |
| `wrong` | unrelated key | Pull fails |
| `none` | no key | Pull fails |
| `transfer` | decryption key | Transfer Service pull path |
| `dedup` | no key | Plaintext layers already present |
| `local` | decryption key | `use_local_image_pull = true` set explicitly, the production node configuration |
| `hsm` | `pkcs11:` URI, key in a SoftHSM2 token | Decryption through PKCS#11, no key file; wrapped delivery and a key period change |
| `provider` | none; keyprovider command, KMS key and X-Wing private key | Decryption through a keyprovider, no key file |
| `tpm` | `pkcs11:` URI, key in a software TPM | Decryption through tpm2-pkcs11, no key file; wrapped delivery to the TPM |

The CRI-O VMs run with QEMU user networking, so they need no root on the
host; inside them the registry is `10.0.2.2:5010`. Runtime cases drive
CRI-O with `crictl`, the CRI `PullImage` path the kubelet uses. For
`target/` the first VM also runs a kubeadm cluster on the same CRI-O; its
worker VM reaches the control plane over a point-to-point link of UDP
datagrams on the host, again without root, and each node routes the
other's pod subnet over it.

In `k8s/` and `crio/` keys reach nodes as plain files at the runtime
default path, through bind mounts or SSH; on real platforms the node
configuration mechanism (MachineConfig, Cluster API `KubeadmConfig` files,
Ignition) writes the same file. In `target/` the node-setup DaemonSet does
it, from Secrets.

Every component is pinned, images by digest, downloads by checksum,
packages by version; the pins are in the Makefiles and Dockerfiles.

## Terms

| Term | Meaning |
| -- | -- |
| Layer key | The random AES-256 key one layer is encrypted with |
| Recipient | A party a layer key is wrapped for; one annotation entry per recipient and layer |
| `jwe`, `pkcs7` | ocicrypt recipients for an RSA key pair: JSON Web Encryption, or PKCS#7 with a certificate |
| `pkcs11` | A recipient whose private key stays in a PKCS#11 token, an HSM or a TPM |
| Keyprovider | A command or gRPC service ocicrypt calls to wrap and unwrap layer keys, `provider:<name>` recipients |
| Key service | The keyprovider as a network service, here over TLS 1.3 with client certificates |
| `ctd-decoder` | imgcrypt's stream processor that decrypts layers for containerd |
| Transfer Service, local pull path | containerd's two image pull implementations; only the local one decrypts |
| Diff ID | The digest of an uncompressed layer, listed in the plaintext image config |
| Snapshotter | containerd's storage of unpacked layers |
| X-Wing, HPKE | A hybrid post-quantum KEM, ML-KEM-768 plus X25519, and the public key encryption scheme built on it |
| Key period | The lifetime of an image key; a new period means a new key delivered to sites |
