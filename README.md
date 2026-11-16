# Container Image Encryption POC

<!-- cSpell:ignore ocicrypt,imgcrypt,containerd,skopeo,keyprovider,snapshotter -->
<!-- cSpell:ignore dedup,crio,softhsm,pkcs,hpke,mlkem -->

Can a container image be encrypted when it is built, stay encrypted in
registries and on the way to an operator, and still run on Kubernetes using
only upstream open source tools? This POC answers that end to end, and
records where it breaks. Signing is out of scope here:
[container-signing-poc](https://github.com/tuminoid/container-signing-poc)
covers it, and a combined POC brings both together.

Yes, with conditions:

1. Images are encrypted after build with `skopeo`, and travel as registry
   copies or OCI archives with the digest kept.
1. Nodes decrypt at pull, using only the container runtime and a key file:
   containerd with upstream `ctd-decoder`, or CRI-O. The key can instead
   stay in an HSM, through PKCS#11, on containerd and on dynamically linked
   CRI-O 1.37 or later, and on both runtimes a keyprovider command can fetch
   it from a KMS or unwrap it post-quantum.
1. The conditions: containerd needs one configuration change, and CRI-O only
   decrypts images referenced by tag. Details in
   [What the POC shows](#what-the-poc-shows).

The production flow and key lifecycle it simulates are in [FLOW.md](FLOW.md).

```mermaid
flowchart LR
    build(Plaintext image)
    enc(skopeo encrypt, ocicrypt)
    reg(Registry or OCI archive, layers stay encrypted)
    node(containerd or CRI-O node, key file)
    run(Decrypt at pull, run)

    build-->enc-->reg-->node-->run
```

## Quick start

On a Linux host with Docker:

```bash
make test
```

The first run checks for the tools it needs and stops with the install command
for the first one missing; see [Requirements](#requirements). It then downloads
about 1.4 GB, builds a local registry, a nine-node kind cluster, an Ubuntu VM
with CRI-O and an Arch Linux VM with its CRI-O package, and runs every test.
Expect about ten minutes from clean and four minutes on later runs.

Each check prints one line:

1. `[OK] ...` is a passing check. Many checks expect a failure, such as a pull
   without the key, so `pullfail`, `denied` or `fail` inside an `[OK]` line is
   the expected result.
1. `FINDING: ...` introduces an asserted finding: behaviour worth knowing,
   which the checks below it prove. If upstream changes the behaviour, the
   check fails.
1. `[FAIL] ...` or a non-zero exit is a real failure.

A green run ends with `[OK] all POC tests done, see findings above`.

The cluster, VM and registry stay up after the run for inspection. Remove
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
| qemu-system-x86, qemu-utils, cloud-image-utils | Ubuntu 24.04 packages, plus read-write `/dev/kvm` |

The kind cluster needs `fs.inotify.max_user_instances` of at least 512;
`k8s` `check-tools` prints the `sysctl` command when it is lower. Ports
`127.0.0.1:5010` (registry), `127.0.0.1:2210` and `127.0.0.1:2211` (VM SSH)
must be free. The Arch Linux VM needs network access to
`archive.archlinux.org`.

## Running parts

`make test` runs the three directories in order. Each directory, and each
target inside it, also runs standalone: it builds whatever it needs first,
such as keys, the registry, the encrypted images or the cluster, and reuses it
when it already exists. Every target is idempotent; a second run re-uses the
encrypted images, cluster and VMs.

```bash
make test           # everything below, in order, about ten minutes from clean

# encrypt: skopeo and ocicrypt only, no cluster, about a minute from clean.
# Shows encryption for jwe, pkcs7, pkcs11, jwe plus pkcs11 of the same key
# pair, a KMS keyprovider, a post-quantum keyprovider, two and 100
# recipients and the manifest size limit, a decrypt round trip that restores
# the exact plaintext layers, wrong and missing keys, that recipients are
# fixed at encryption, per-layer encryption, that oci-archive keeps the
# digest while docker-archive refuses encrypted images, a release of several
# images as one OCI layout, and that a Helm chart cannot be encrypted as an
# OCI artifact.
make -C encrypt test

# k8s: kind cluster with nine containerd nodes, about three minutes.
# Shows which nodes can run an encrypted image (key, wrong key, no key,
# Transfer Service, explicit local pull, plaintext layers already present,
# key in a SoftHSM2 token, keyprovider with a KMS key or a post-quantum key),
# a key period change with the new key delivered wrapped into the token,
# cached images and plaintext at rest.
make -C k8s test

# crio: Ubuntu VM with CRI-O, under three minutes. Shows CRI-O decryption
# with key files and its limits: no digest references, no PKCS#11 in the
# release binary; both keyprovider modes work. A second VM runs the same
# CRI-O version from the Arch Linux package, dynamically linked, and
# decrypts with the key in a SoftHSM2 token.
make -C crio test

# Single cases inside a directory, for example:
make -C k8s decrypt-tests       # node cases only
make -C k8s hsm-tests           # PKCS#11 cases only
make -C k8s provider-tests      # KMS keyprovider cases only
make -C k8s pq-tests            # post-quantum keyprovider cases only
make -C crio runtime-tests      # CRI-O through crictl only
make -C crio distro-tests       # PKCS#11 on the Arch Linux CRI-O package only

make lint           # shellcheck and markdownlint
make clean          # deletes the cluster, VMs, registry, keys/ and build/
```

`make -C <dir>` without a target lists the targets of that directory.

## What the POC shows

1. Encryption with `skopeo copy --encryption-key` works for `jwe` and `pkcs7`
   recipients and for multiple recipients. skopeo does not warn when it leaves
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
1. containerd decrypts at pull with stock stream processors, upstream
   `ctd-decoder` and a key file in `/etc/containerd/ocicrypt/keys`. No other
   node software is needed, but containerd 2.1+ must be configured with
   `use_local_image_pull = true` in a version 3 or later configuration. Pods on
   nodes with the wrong or no key fail to pull.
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
   the next period's key to it (an AES-256 transport key under RSA, the key
   under AES key wrap with padding, RFC 5649), and the token unwraps it. With
   a `pkcs11:` URI per period the node runs both periods' releases.
   Destroying the old key in the token retires the old release, while the
   new one keeps running with the old URI file still in place.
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
1. CRI-O decrypts with a key file in `/etc/crio/keys`, but only for images
   pulled by tag. Unlike containerd it decrypts even when the plaintext
   layers are already on the node.

### Findings

Each finding is asserted by a test, unless marked otherwise, so a behaviour
change upstream breaks the build. The second column names the directory and
the test.

| Finding | Where |
| -- | -- |
| containerd's Transfer Service pull path, the default since 2.1, does not decrypt, though the node has the key: `could not UnmarshalAny() the decrypt data`, or, varying between pulls, the empty-stream diff ID mismatch. Decryption works only on the local pull path. kind falls back to it because it sets `discard_unpacked_layers = true`; elsewhere set `use_local_image_pull = true`, which takes effect only in a version 3 or later config; in a version 2 file it is silently ignored | `k8s` `decrypt-tests`, `transfer` and `local` nodes |
| A node without the key runs an encrypted image when it already has the identical plaintext layers: unpack is skipped by diff ID and no decryption happens | `k8s` `decrypt-tests`, `dedup` node |
| A cached, decrypted image keeps running after the key is removed from the node | `k8s` `cached-image` |
| Unpacked layers are plaintext in the node snapshotter | `k8s` `plaintext-at-rest` |
| Without a usable key the pull error varies: decoder error, or a diff ID mismatch on an empty stream (`sha256:e3b0c442...`) | `k8s` `decrypt-tests` |
| The recipient count of every layer is readable from the manifest without any key | `encrypt` `many-recipients` |
| Past 4 MiB, here 450 recipients on ten layers, `registry:3` refuses the manifest: `manifest invalid`, `http: request body too large` in the registry log | `encrypt` `many-recipients` |
| skopeo refuses to encrypt a Helm chart artifact: `encryption specified but no counterpart for mediatype: "application/vnd.cncf.helm.chart.content.v1.tar+gzip"`; nothing is stored | `encrypt` `artifacts` |
| Helm cannot pull a chart wrapped in an encrypted image layer: `manifest does not contain minimum number of descriptors`; decryption is a separate operator step | `encrypt` `artifacts` |
| Every copy to an `oci-archive:` destination replaces the archive, as documented in `containers-transports(5)`, though skopeo reads any image from a multi-image one. A release of several images is assembled in an `oci:` layout and archived with `tar` | `encrypt` `layout` |
| Each encrypted copy of a layer is a blob of its own, and the plaintext image config names its diff ID: the alpine layer is stored four times in a four-image layout, and every config shows it is the public alpine layer, without any key | `encrypt` `layout` |
| skopeo cannot add a recipient to an encrypted image: `--encryption-key and --decryption-key cannot be specified together` | `encrypt` `rewrap` |
| `pkcs7` decryption needs the recipient certificate next to the private key | `crio` `pkcs7-without-cert`; the certificate is installed with the key everywhere |
| CRI-O cannot pull an encrypted image by digest: `should be decrypted, but we can't modify the manifest: Destination specifies a digest`. Decryption rewrites the manifest, which a digest reference forbids | `crio` |
| CRI-O, unlike containerd, decrypts even when the plaintext layers are present, so a node without the key cannot run the image | `crio` |
| On CRI-O too, a cached decrypted image runs without the key and layers are plaintext in storage | `crio` |
| CRI-O rejects symlinked key files, and `pkcs7` needs the certificate next to the key | `crio` |
| SoftHSM2 2.6.1 cannot unwrap a wrapped RSA 4096 private key: `CKR_GENERAL_ERROR`; RSA 3072 unwraps. The image key of the next period is RSA 3072, while `enc.key`, RSA 4096, is imported into the token in plaintext | `k8s` `key-period-tests` |
| Without a readable `OCICRYPT_CONFIG` file, a PKCS#11 key file in the keys directory breaks all decryption on the node, key files included: `No ocicrypt config file was found`. The `/etc/ocicrypt-pkcs11.conf` named in the ocicrypt source comment is not read | `k8s` `hsm-tests` |
| ocicrypt hands a keyprovider every private key file in the node key directory (`privkeys`), so a KMS provider receives the node's local keys on every unwrap | `k8s` `provider-tests` |
| A classical recipient next to a post-quantum one voids the post-quantum protection: every recipient wraps the same layer key, so `enc.key` alone decrypts a `jwe` plus `pq` image, without any provider | `encrypt` `encrypt-pq` |
| A private key ocicrypt does not know, here an X-Wing key, in the node key directory breaks all decryption on the node: `Unknown decryption key type`. Post-quantum keys cannot use the standard key file delivery path | `k8s` `pq-tests`, `crio` |
| The CRI-O release binary is statically linked and cannot load a PKCS#11 module: `Please check module path`. The Arch Linux package of the same version, dynamically linked, decrypts with the same key file and configuration | `crio` `runtime-tests`, `distro-tests` |
| CRI-O before 1.37 cannot use a PKCS#11 key file at all, however it is linked: ocicrypt before 1.3.1 sorts it as a plain private key, so the PKCS#11 unwrapper is never tried and the pull fails with `missing private key`. Fedora 44 packages CRI-O 1.32.0 | Checked by hand on Fedora 44, not a test; ocicrypt [#139](https://github.com/containers/ocicrypt/pull/139) |

## How it is built

| Directory | Content |
| -- | -- |
| `encrypt/` | Encrypt, assert, decrypt round trip, negative cases, re-encryption, transport, a release as one OCI layout, per-layer encryption of `app/`, many recipients on the ten-layer `layers/`, the Helm chart in `chart/` |
| `k8s/` | kind cluster with decrypting containerd nodes; `hsm/` derives the node image with SoftHSM2, `hsm-deliver.sh` delivers a key wrapped into its token |
| `keyprovider/` | Keyprovider command, Go standard library only: `kms` mode with a key directory standing in for the KMS, `pq` mode with X-Wing HPKE, and `keygen` |
| `crio/` | Ubuntu 24.04 QEMU VM with CRI-O; an Arch Linux VM with the distribution's CRI-O package |
| `scripts/` | Key generation, encryption assertion |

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

The CRI-O VMs run with QEMU user networking, so they need no root on the
host; inside them the registry is `10.0.2.2:5010`. Runtime cases drive CRI-O with
`crictl`, the CRI `PullImage` path the kubelet uses.

Keys reach nodes as plain files at the runtime default path. Here they are bind
mounts; on real platforms the node configuration mechanism (MachineConfig,
Cluster API `KubeadmConfig` files, Ignition) writes the same file.

Pinned components: `registry:3.1.2`, `alpine:3.22` by digest, imgcrypt
`ctd-decoder` v2.0.3 built from source with cgo, Ubuntu 24.04 cloud image
20261017 and the CRI-O v1.37.3 release bundle by checksum, SoftHSM2 2.6.1-3
and OpenSC 0.26.1-2 (Debian) on the `hsm` node and SoftHSM2 2.6.1-2.2ubuntu3
in the VM by package version, the Arch Linux cloud image 20261115.625457 by
checksum with packages from the Arch Linux Archive snapshot of 2026-11-15:
`cri-o` 1.37.3-1, `crictl` 1.37.0-1, `softhsm` 2.7.0-2.
