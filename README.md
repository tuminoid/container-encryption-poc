# Container Image Encryption POC

<!-- cSpell:ignore ocicrypt,imgcrypt,containerd,skopeo,kyverno,keyprovider -->
<!-- cSpell:ignore snapshotter,dedup,crio,softhsm,pkcs,swtpm -->
<!-- cSpell:ignore kubeadm,trivy,etcd,libtpms,secretbox,autogen -->

Container image encryption with upstream open source only, for teams that
ship images through registries and archives they do not control: an image
is encrypted when it is released, stays encrypted in every registry, archive
and transfer on the way to a site, and is decrypted only by the container
runtime of a node that holds the key. The POC encrypts with skopeo, moves
the images, and decrypts at pull on Kubernetes with containerd and CRI-O,
the key in a file, an HSM or TPM, or a key service. Nothing at a site needs
the internet. Signing is out of scope here:
[container-signing-poc](https://github.com/tuminoid/container-signing-poc)
covers it.

## Bottom line

Works, with upstream tools and no internet access at the site:

- skopeo encrypts an image, multi-arch included, after build or on
  promotion into the release repository, for a key set of customer keys, up
  to 100 tested, with the build side holding public keys or KMS wrap access
  only.
- Encrypted images travel as registry copies, as an OCI archive, or a whole
  release as one OCI layout, with their digests kept and their layers
  encrypted everywhere.
- containerd and CRI-O decrypt at pull with the key in a file, in an HSM or
  a TPM through PKCS#11, or behind a key service over mutual TLS, so no node
  holds the customer key. The key service holds the customer key delivered
  wrapped to a delivery key of its own, and decrypts on both runtimes.
- Kubernetes workloads alone set nodes up: a DaemonSet installs decryption,
  also on nodes already running workloads, and Kyverno 1.19.2 and 1.20.0
  admit only images whose every layer is encrypted, without a key.
- An installed site moves from plaintext images in place: node setup, the
  encrypted release, then the encrypted-only policy.
- Encryption keeps the image config, so its digest links the shipped
  encrypted image to the plaintext image that was tested.

Does not work, or only with conditions:

- containerd decrypts only on its local pull path,
  `use_local_image_pull = true`. CRI-O decrypts only images referenced by
  tag.
- Decrypted layers are plaintext in node storage, and an image once pulled
  keeps running after its key is removed.
- ocicrypt stops all decryption on a node over one file in its key
  directory it does not take for a key, and sends a key service every key
  file on the node.
- RSA 4096 customer keys cannot be delivered wrapped into the tested HSM tool
  or the software TPM; RSA 3072 works everywhere tested.
- The key set is fixed at encryption and every image carries all of it, a
  recipient per key and type on every layer. With RSA 3072 keys a ten-layer
  image fits about 550 keys of one type, 281 with `jwe` and `pkcs11`, and
  190 with `jwe`, `pkcs11` and `provider`. Helm charts and other artifacts
  do not encrypt.
- ocicrypt calls a key service only for `provider` recipients, so a site
  with a key service needs images with a `provider` recipient per customer
  key, beside the `jwe` and `pkcs11` ones for key-file and HSM sites.
- The key service's KMS key, a Kubernetes Secret, is plaintext in etcd
  unless the API server encrypts Secrets at rest. The delivered customer key
  stays wrapped in its Secret, but the key service decrypts for any holder
  of a node client certificate, and the node client key is a Secret too:
  whoever reads it can have every image decrypted. The delivery key is a
  file on the key service's node here, where a site would keep it in an
  HSM or TPM.

## Where to read

| You are | Read |
| -- | -- |
| Product or program manager | the bottom line above, then [Migration and air gap](#migration-and-air-gap) |
| R&D, building and releasing images | [Encrypting a release](#encrypting-a-release) and [What an encrypted image reveals](#what-an-encrypted-image-reveals); [FLOW.md](FLOW.md) for the production flow |
| Key issuer or PKI | [Keys](#keys-hsm-tpm-and-delivery), [FLOW.md](FLOW.md) for the keys and their lifecycle |
| Delivery, moving images to sites | [Moving encrypted images](#moving-encrypted-images) |
| Deployer, installing and upgrading sites | [A site](#a-site-node-setup-key-service-admission), [Migration and air gap](#migration-and-air-gap) |
| Platform, running the clusters | [Decryption on the nodes](#decryption-on-the-nodes), [A site](#a-site-node-setup-key-service-admission) |
| Running the POC | [Running it](#running-it) |

## Running it

On a Linux host with Docker:

```bash
make test
```

The first run checks for the tools it needs and stops with the install
command for the first one missing; see [Requirements](#requirements). It
then downloads about 1.8 GB, starts a local registry, two kind clusters, two
Ubuntu VMs with CRI-O and an Arch Linux VM with its CRI-O package, and runs
every use case. With the VMs already provisioned a run takes about 15
minutes.

Each check prints one line:

1. `[OK] ...` is a passing check. Many checks expect a failure, such as a pull
   without the key, so `pullfail`, `denied` or `fail` inside an `[OK]` line is
   the expected result.
1. `FINDING: ...` introduces an asserted finding: behaviour worth knowing,
   which the checks below it prove. If upstream changes the behaviour, the
   check fails.
1. `[FAIL] ...` or a non-zero exit is a real failure.

A green run ends with `[OK] all POC tests done, see findings above`. The
clusters, VMs and registry stay up for inspection; [AGENTS.md](AGENTS.md)
"State" lists them with their ports and paths. `make clean` removes
everything.

The use cases, each a target that runs on its own and builds what it needs
first:

| Use case | Shows | Target | Where |
| -- | -- | -- | -- |
| Encrypting a release | recipients, selected layers, multi-arch images, the link to the plaintext image, encryption on promotion, a scanner and the manifest without the key, artifacts | `build` | [encrypt](encrypt/Makefile) |
| Moving | registry copies, an OCI archive, a release as one OCI layout, docker-archive refused | `move` | [encrypt](encrypt/Makefile) |
| Keys | the customer key in an HSM and a TPM, delivered wrapped, a key replaced | `node-keys` | [containerd](containerd/Makefile), [crio](crio/Makefile) |
| Nodes | containerd and CRI-O at pull with a key file, a keyprovider or no key | `nodes` | [containerd](containerd/Makefile), [crio](crio/Makefile) |
| Site | node setup by a DaemonSet, a key service with keys delivered wrapped, encrypted-only admission, Secrets at rest, the flow end to end, on both runtimes | `site` | [site](site/Makefile) |
| Migration | an installed site moved from plaintext to encrypted images in place | `migration` | [site](site/Makefile) |
| Air gap | the site with no egress from any node | `airgap` | [site](site/Makefile) |

Each directory also runs on its own, `make -C <dir> test`, and each test
target inside it, such as `make -C containerd hsm-tests`; `make -C <dir>`
lists them. Targets on both runtimes in `site/` take a `-containerd` or
`-crio` suffix for one. `make lint` runs shellcheck, gofmt, go vet and
markdownlint.

### Requirements

Linux host with Docker and buildx, nothing run as root. Each directory's
`check-tools` reports anything missing, with the install command.

| Tool | Version |
| -- | -- |
| skopeo | 1.25.1 or later, built with cgo for PKCS#11: `CGO_ENABLED=1 go install -tags "containers_image_openpgp exclude_graphdriver_btrfs" go.podman.io/skopeo/cmd/skopeo@v1.25.1` |
| kind | 0.33.0, node image Kubernetes 1.37.0, containerd 2.3.4 |
| go | 1.26.3 or later, for the imgcrypt build |
| helm | 4.2 tested; OCI registry support needs 3.8 or later |
| kubectl, gcc, git, jq, openssl, curl | current |
| qemu-system-x86, qemu-utils, cloud-image-utils | Ubuntu 24.04 packages, QEMU 8.2 or later for the `dgram` link between the CRI-O VMs, plus read-write `/dev/kvm` |

The kind clusters need `fs.inotify.max_user_instances` of at least 512;
`containerd` `check-tools` prints the `sysctl` command when it is lower.
Ports `127.0.0.1:5010` (registry), `127.0.0.1:2210` to `2213` (VM SSH and
the CRI-O cluster API) and UDP `127.0.0.1:2220` and `2221` (the link between
the CRI-O VMs) must be free. The Ubuntu VMs need network access to
`pkgs.k8s.io`, the Arch Linux VM to `archive.archlinux.org`, until the air
gap cases cut it.

## How it fits together

```mermaid
flowchart LR
    build(Plaintext image, tested)
    enc(skopeo encrypt, ocicrypt)
    reg(Registry or OCI layout, layers stay encrypted)
    adm(Kyverno admission, encrypted only, no key)
    node(containerd or CRI-O node, set up by a DaemonSet)
    key(Key: file, HSM or TPM, or key service)
    run(Decrypt at pull, run)

    build-->enc-->reg-->adm-->node-->run
    key-->node
```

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
   leaves the wrap to a keyprovider, here to a KMS key or the key set.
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

| Key on the node | The node holds | Asserted by |
| -- | -- | -- |
| Key file | The private key in the runtime's key directory | `containerd` `decrypt-tests`, `crio` |
| PKCS#11 token, an HSM or a TPM | A `pkcs11:` URI with the PIN; the token holds the key and unwraps | `containerd` `hsm-tests`, `tpm-tests`, `crio` `distro-tests` |
| Keyprovider command | A command ocicrypt runs per layer, with its own key or KMS access | `containerd` `provider-tests` |
| Key service | A client certificate; a gRPC service unwraps over mutual TLS | `site` `key-service-tests`, `key-set-tests` |

The production flow and key lifecycle the POC simulates, and the target
that simulates each step, are in [FLOW.md](FLOW.md).

## Findings

Each finding names the test that asserts it, `<directory>` `<target>`,
unless marked otherwise, so a behaviour change upstream fails the run.

### Encrypting a release

| Finding | Asserted by |
| -- | -- |
| `skopeo copy --encryption-key` encrypts for `jwe`, `pkcs7` and `pkcs11` recipients, and for several at once; a `pkcs11` recipient needs only the public key. Every encrypt step is followed by `scripts/assert-encrypted.sh`, as skopeo is reported elsewhere to leave an image unencrypted without a warning (not reproduced here) | `encrypt` `encrypt-jwe`, `encrypt-pkcs7`, `encrypt-pkcs11`, `multi-recipient` |
| A `pkcs7` recipient certificate is never validated: an expired certificate whose key usage allows digital signatures only is accepted for encryption, so nothing in the tooling keeps signing keys out of encryption | `encrypt` `recipient-cert` |
| Encryption keeps the image config: an encrypted image's config digest is that of the plaintext image it came from, readable without a key, for every recipient scheme, selected layers and encryption on promotion. The config digest links the shipped digest to the tested image; decrypted, the layer blobs are those of the plaintext image | `encrypt` `config-link`, `decrypt` |
| A multi-arch image encrypts with `--multi-arch all`: the index stays plaintext and lists the platforms, every platform image is encrypted with the config of its plaintext platform, and each decrypts to the exact plaintext blobs. Without `--multi-arch all` skopeo encrypts the host platform alone and writes it as a single image, with nothing on stderr | `encrypt` `multi-arch` |
| `--encrypt-layer` encrypts selected layers only: the product image with only its product layer encrypted keeps the public alpine base layer as the identical blob; it decrypts and runs with the key, and without it fails to pull | `encrypt` `encrypt-layers`; `containerd` `decrypt-tests` |
| Release images can be encrypted on promotion: the plaintext build image is copied into the release repository and encrypted on the way, for a KMS key of the keyprovider, then exported as an `oci-archive` and imported at the site with the digest kept; the site copy decrypts to the build layers | `encrypt` `promote` |
| Encryption is not deterministic: each run draws new layer keys and gives a new digest. Encrypt once and keep the result | Observed while building, not a test; every `encrypt` target re-uses its image |
| skopeo cannot add a recipient to an encrypted image: `--encryption-key and --decryption-key cannot be specified together`. Changing recipients means decrypt and re-encrypt, with new layer blobs and a new digest | `encrypt` `rewrap` |
| A key set is a recipient per customer key and type on every layer: a ten-layer image encrypted to 100 keys, the matching key last, decrypts on both runtimes. Per RSA 3072 key and layer a `jwe` recipient takes 755 bytes, `pkcs11` 733 with SHA-1 OAEP, and the keyprovider's `rsa` mode 713 | `encrypt` `many-recipients`; `containerd` `decrypt-tests`; `crio` |
| The 4 MiB manifest limit of `registry:3` bounds the key set. On a ten-layer image 190 RSA 3072 keys with `jwe`, `pkcs11` and `provider` recipients each fit; with 191 the push is refused, `manifest invalid`, `http: request body too large` in the registry log. Computed from the measured sizes, about 553 keys fit with `jwe` only, 571 with `pkcs11`, 586 with `provider` and 281 with `jwe` and `pkcs11` | `encrypt` `many-recipients` |
| skopeo refuses to encrypt a Helm chart artifact: `encryption specified but no counterpart for mediatype: "application/vnd.cncf.helm.chart.content.v1.tar+gzip"`; nothing is stored. Wrapped as the layer of a scratch image the chart encrypts, but Helm cannot pull it, `manifest does not contain minimum number of descriptors`: decryption is a separate operator step | `encrypt` `artifacts` |

### What an encrypted image reveals

| Finding | Asserted by |
| -- | -- |
| The recipient count of every layer is readable from the manifest without any key | `encrypt` `many-recipients` |
| A `jwe` recipient entry does not identify its key: headers `{"alg":"RSA-OAEP"}` only, no `kid`; the wrapped key length gives the RSA key size | `encrypt` `jwe-recipient` |
| trivy cannot scan an encrypted layer: `failed to extract the archive`. After a scan of the plaintext image it reports the plaintext packages for the encrypted image: its layer cache is keyed by the unencrypted diff IDs in the image config | `encrypt` `scan` |
| Each encrypted copy of a layer is a blob of its own, and the plaintext image config names its diff ID: the alpine layer is stored four times in a four-image layout, and every config shows it is the public alpine layer, without any key | `encrypt` `layout` |

### Moving encrypted images

| Finding | Asserted by |
| -- | -- |
| `oci-archive` transport and a copy into another repository keep the manifest digest; a copy without a key stays encrypted | `encrypt` `transport`, `decrypt-expect-fail` |
| A release travels as one OCI layout: four encrypted images copied as tags into an `oci:` directory and archived with `tar` load into another repository with their digests kept, and every image decrypts to the exact plaintext blobs. Every copy to an `oci-archive:` destination replaces the archive, as documented in `containers-transports(5)`, though skopeo reads any image from a multi-image one, so a release is assembled in an `oci:` layout | `encrypt` `layout` |
| `docker-archive` refuses encrypted images | `encrypt` `transport-docker-archive` |

### Keys: HSM, TPM and delivery

| Finding | Asserted by |
| -- | -- |
| With PKCS#11 the containerd node holds no key file, only a `pkcs11:` URI into a token; SoftHSM2 stands in for the HSM. One image encrypted for `jwe` and `pkcs11` recipients of the same key pair runs on key-file and HSM nodes alike; a `jwe`-only image does not run on the HSM node. This needs a cgo build of `ctd-decoder` and `OCICRYPT_CONFIG` naming the module allow-list. SoftHSM2 2.6 unwraps RSA-OAEP only with SHA-1, so the POC encrypts with `OCICRYPT_OAEP_HASHALG=sha1`; the hash is recorded in the image, and a real HSM keeps the SHA-256 default | `containerd` `hsm-tests` |
| Without a readable `OCICRYPT_CONFIG` file, a PKCS#11 key file in the keys directory breaks all decryption on the node, key files included: `No ocicrypt config file was found`. The `/etc/ocicrypt-pkcs11.conf` named in the ocicrypt source comment is not read | `containerd` `hsm-tests` |
| A customer key reaches an HSM site without ever being in plaintext there: the token generates the delivery key pair, the issuer wraps the customer key to it (an AES-256 transport key under RSA PKCS#1 v1.5, the key under AES key wrap with padding, RFC 5649), and the token unwraps it. A replacement key is delivered the same way beside the old one; with a `pkcs11:` URI per key the node runs releases encrypted to either, and destroying the old key in the token retires its release | `containerd` `key-change-tests` |
| A wrapped RSA 4096 private key cannot be imported with OpenSC `pkcs11-tool` 0.26: SoftHSM2 refuses the input with `CKR_GENERAL_ERROR`, while RSA 3072 unwraps. The cause, observed while building: the tool reads at most 2048 bytes, and the wrapped RSA 4096 key is 2384, RSA 3072 1808. Fixed in OpenSC [#3696](https://github.com/OpenSC/OpenSC/pull/3696), not in 0.26 or 0.27. The replacement customer key is RSA 3072, while `enc.key`, RSA 4096, is imported into the token in plaintext | `containerd` `key-change-tests` |
| The key can stay in the node's TPM: a software TPM, swtpm, serves as the PKCS#11 token through tpm2-pkcs11 and its access broker. The issuer wraps the customer key offline to the public part of the TPM's storage key with `tpm2_duplicate`, without a TPM; the TPM imports it, so the key is never in plaintext on the node. containerd and the dynamically linked CRI-O decrypt with a `pkcs11:` URI | `containerd` `tpm-tests`; `crio` `distro-tests` |
| The software TPM, libtpms 0.9.2 with swtpm 0.7.1 on Debian and libtpms 0.10.2 on Arch Linux, takes RSA 2048 and 3072, not RSA 4096: `tpm2_testparms rsa4096` fails on both, and on Debian `tpm2_import` of a key duplicated to it fails with `value is out of range`. The TPM nodes hold the RSA 3072 replacement customer key | `containerd` `tpm-tests`; `tpm2_testparms` also `crio` `distro-tests` |

### Decryption on the nodes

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

| Finding | Asserted by |
| -- | -- |
| containerd's Transfer Service pull path, the default since 2.1, does not decrypt, though the node has the key: `could not UnmarshalAny() the decrypt data`, or, varying between pulls, the empty-stream diff ID mismatch. Decryption works only on the local pull path, with stock stream processors and upstream `ctd-decoder`. kind falls back to it because it sets `discard_unpacked_layers = true`; elsewhere set `use_local_image_pull = true`, which takes effect only in a version 3 or later config; in a version 2 file it is silently ignored (observed while building, not a test) | `containerd` `decrypt-tests`, `transfer` and `local` nodes |
| A node without the key runs an encrypted image when it already has the identical plaintext layers: unpack is skipped by diff ID and no decryption happens | `containerd` `decrypt-tests`, `dedup` node |
| A cached, decrypted image keeps running after the key is removed from the node, on both runtimes | `containerd` `cached-image`; `crio` |
| Unpacked layers are plaintext in node storage, on both runtimes | `containerd` `plaintext-at-rest`; `crio` |
| Without a usable key the pull error varies: decoder error, or a diff ID mismatch on an empty stream (`sha256:e3b0c442...`) | `containerd` `decrypt-tests`, accepting either, so a fix fails no test |
| A keyprovider, here `keyprovider/`, a small Go command that wraps the layer key with AES-256-GCM under a KMS key, replaces node keys: the node holds only the provider and its configuration, and the image carries only a KMS key ID. Both runtimes run it, the static CRI-O binary included. With the KMS unreachable a pull fails, and so does encryption, without pushing anything | `containerd` `provider-tests`; `encrypt` `encrypt-provider`; `crio` |
| ocicrypt hands a keyprovider every private key file in the node key directory (`privkeys`), so a KMS provider receives the node's local keys on every unwrap | `containerd` `provider-tests` |
| A file in the node key directory that ocicrypt does not take for a private key, certificate, GPG key ring or PKCS#11 key file, here a public key beside its private key, breaks all decryption on the node: `Unknown decryption key type`; on CRI-O, which reads the key directory on every pull, plaintext images fail too | `containerd` `provider-tests`; `crio` |
| CRI-O cannot pull an encrypted image by digest: `should be decrypted, but we can't modify the manifest: Destination specifies a digest`. Decryption rewrites the manifest, which a digest reference forbids | `crio` |
| CRI-O, unlike containerd, decrypts even when the plaintext layers are present, so a node without the key cannot run the image | `crio` |
| CRI-O rejects symlinked key files; `pkcs7` decryption needs the recipient certificate next to the private key | `crio`, cases `jwe-symlinked-key`, `pkcs7-without-cert` |
| The CRI-O release binary is statically linked and cannot load a PKCS#11 module: `Please check module path`. The Arch Linux package of the same version, dynamically linked, decrypts with the same key file and configuration | `crio` `runtime-tests`, `distro-tests` |
| CRI-O before 1.37 cannot use a PKCS#11 key file at all, however it is linked: ocicrypt before 1.3.1 sorts it as a plain private key, so the PKCS#11 unwrapper is never tried and the pull fails with `missing private key`. Fedora 44 packages CRI-O 1.32.0 | Checked by hand on Fedora 44, not a test; ocicrypt [#139](https://github.com/containers/ocicrypt/pull/139) |

### A site: node setup, key service, admission

How a node of `site/` gets set up and decrypts, on either runtime:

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
    K->>K: unwrap the layer key with the KMS key from its Secret, or a delivered key
    K->>R: layer key
    R->>N: decrypt, unpack, run
```

`site/` runs a three-node kind cluster on the stock node image, with Kyverno
1.19.2 and Secrets encrypted at rest, and a kubeadm cluster on the CRI-O VM
with a second VM that joins after the setup exists, with Kyverno 1.20.0 and
Secrets at the kubeadm default. Nothing decryption-related reaches a node by
hand.

| Finding | Asserted by |
| -- | -- |
| A stock node cannot decrypt: containerd has no stream processor for encrypted layers, `failed to get stream processor`; CRI-O without a key or a key service fails with `missing private key`. A node that joins tainted is set up by a privileged DaemonSet, which installs `ctd-decoder` and a migrated version 4 containerd configuration with the local pull path set explicitly, or the CRI-O service drop-in, and lifts the taint; a pod waiting on the taint then starts, without kind's implicit fallback to the local pull path | `site` `node-setup-tests` |
| The keyprovider runs as a gRPC key service, ocicrypt's `KeyProviderService`, over TLS 1.3 with a required client certificate, as a Deployment behind a Service and as a host network DaemonSet serving its own node. With the Deployment the node holds a client certificate and the keyprovider configuration, no customer key or KMS key, and decrypts on both runtimes; the service answers `UnWrapKey`, not `WrapKey`. With the service down a pull fails, while a cached image still starts | `site` `key-service-tests` |
| A client certificate from a CA the key service does not trust is never sent: the Go TLS client offers only certificates issued by the CAs the server names, so the server logs `client didn't provide a certificate` and the pull fails. Presented by `openssl s_client`, the service refuses it: `certificate signed by unknown authority` | `site` `key-service-tests` |
| ocicrypt sends the remote key service every private key file on the node too, as the keyprovider command: the service received both key files, over the network | `site` `key-service-tests` |
| The key service holds a customer key of the key set, delivered wrapped: it generates an RSA 3072 delivery key pair on its node when first asked, the issuer wraps the key to it, and the Secret holding it has no private key; on the CRI-O site, with Secrets unencrypted at rest, etcd holds it wrapped only. An image encrypted to the key set of 99 keys as `provider` recipients decrypts through the service on both runtimes, the node holding no customer key, only its client key, a Secret whose reader can have the service unwrap | `site` `key-set-tests` |
| An image encrypted to the key set without the site's customer key does not decrypt: the key service holds none of its keys. And ocicrypt calls a key service only for `provider` recipients: an image with a `jwe` recipient of the very key the service holds fails to pull, and the service gets no call | `site` `key-set-tests` |
| The key service's KMS key, a Kubernetes Secret, is stored in plaintext in etcd when the API server has no encryption at rest configured, the kubeadm default. With an `EncryptionConfiguration` on the API server, here `secretbox` standing in for a KMS v2 provider, etcd holds it encrypted, `k8s:enc:secretbox:v1:key1`, and the key service works the same | `site` `secret-at-rest` |
| An ImageValidatingPolicy without an attestor is refused, `spec.attestors: Required value`, even when no rule verifies a signature: an encryption-only policy declares an attestor it never uses, and sets `required: false`, or it denies every image with `no policy performed a signature or attestation check on it` (the attestor tested, `required` observed while building) | `site` `encrypted-only-tests` |
| A policy requiring every layer to be `+encrypted`, reading the manifest with `getImageData`, admits the release, by digest on containerd and by tag on CRI-O, on Kyverno 1.19.2 and 1.20.0. It denies a plaintext image, an image with a public base layer, a plaintext init or ephemeral container, and the node setup image that must run before any key is in place, so it cannot cover the namespace of the node setup and the key service. Its image glob must match every image: Kyverno admits an image it does not match unchecked (observed while building, not a test) | `site` `encrypted-only-tests` |
| A multi-arch encrypted image is admitted and runs: the node pulls its platform from the index and decrypts it through the key service; a plaintext multi-arch image is denied | `site` `multi-arch-tests` |
| An ImageValidatingPolicy matching `pods/ephemeralcontainers` never turns ready unless background evaluation is off: the Kyverno reports controller cannot list the subresource | Observed while building, not a test |

### Migration and air gap

| Finding | Asserted by |
| -- | -- |
| A node in service, untainted and running a plaintext release, is set up in place: the DaemonSet restarts containerd or CRI-O under the running pod, which keeps running in the same container, unrestarted | `site` `installed-site-tests` |
| An encrypted-only policy turned on while the plaintext release runs leaves the running pod alone, as admission does not check it again, and denies its replacement, so the policy comes after the move to the encrypted release. The release then moves to the encrypted image, admitted and decrypted through the key service | `site` `installed-site-tests` |
| Under the policy a rollback to the plaintext release is denied, and the encrypted pod keeps running. Kyverno 1.20.0 refuses the Deployment change itself; 1.19.2, whose autogen is off for a policy matching `pods/ephemeralcontainers`, applies the change and denies its pods | `site` `installed-site-tests` |
| With every node cut off from the internet and Kyverno restarted, admission, the key service and decryption need nothing public, on Kyverno 1.19.2 and 1.20.0: the encrypted image runs, the plaintext one is denied. The policy's unused attestor needs no fetch of the public Sigstore TUF root. Kyverno's own images come from the site, pre-pulled here | `site` `airgap-tests` |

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
        subgraph kind2[kind cluster encryption-poc-site]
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
| `containerd/` | The kind cluster of decrypting containerd nodes: `node.sh` sets nodes up and runs the cases that change a node, `expect-pod.sh` runs a pod and asserts its outcome, `clear-node.sh` removes its images first; `hsm/` and `tpm/` derive the node images with SoftHSM2 and a software TPM, `hsm-deliver.sh` and `tpm-deliver.sh` deliver a key wrapped into their tokens |
| `keyprovider/` | Keyprovider command, Go standard library only: `kms` mode with a key directory standing in for the KMS, `rsa` mode for a key set, `delivery-key` and `deliver` for wrapped delivery, and `serve`, a mode's unwrap as a gRPC key service with mutual TLS |
| `crio/` | The CRI-O VMs: `vm.sh` runs them, `vm-setup.sh` provisions them over SSH with the files in `files/`, `cases.sh` runs the cases inside them with `crictl` |
| `site/` | A site on both runtimes: `node-setup.sh` and its DaemonSet, the key service manifests, `policy.sh` for the encryption policy, `airgap.sh` to cut egress, the tools image, `cases.sh` for the cases |
| `scripts/` | `genkeys.sh` for every key, `assert-encrypted.sh` after every encrypt |

The Makefiles hold the order and the images; each case is a function of a
script, so it reads and runs as plain shell. Every script names its usage
and environment in its header.

Workers in the `containerd/` kind cluster, selected by the `poc-key` node
label:

| Label | Key | Purpose |
| -- | -- | -- |
| `right` | decryption key | Decrypts and runs |
| `wrong` | unrelated key | Pull fails |
| `none` | no key | Pull fails |
| `transfer` | decryption key | Transfer Service pull path |
| `dedup` | no key | Plaintext layers already present |
| `local` | decryption key | `use_local_image_pull = true` set explicitly, the production node configuration |
| `hsm` | `pkcs11:` URI, key in a SoftHSM2 token | Decryption through PKCS#11, no key file; wrapped delivery and a replaced customer key |
| `provider` | none; keyprovider command and KMS key | Decryption through a keyprovider, no key file |
| `tpm` | `pkcs11:` URI, key in a software TPM | Decryption through tpm2-pkcs11, no key file; wrapped delivery to the TPM |

The CRI-O VMs run with QEMU user networking, so they need no root on the
host; inside them the registry is `10.0.2.2:5010`. Runtime cases drive
CRI-O with `crictl`, the CRI `PullImage` path the kubelet uses. For `site/`
the first VM also runs a kubeadm cluster on the same CRI-O; its worker VM
reaches the control plane over a point-to-point link of UDP datagrams on the
host, again without root, and each node routes the other's pod subnet over
it.

In `containerd/` and `crio/` keys reach nodes as plain files at the runtime
default path, through bind mounts or SSH; on real platforms the node
configuration mechanism (MachineConfig, Cluster API `KubeadmConfig` files,
Ignition) writes the same file. In `site/` the node-setup DaemonSet does it,
from Secrets.

Every component is pinned, images by digest, downloads by checksum,
packages by version; the pins are in the Makefiles and Dockerfiles.
Kyverno's own images are the exception: its release manifest, checksum
verified, names them by tag.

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
| Config digest | The digest of the image config, which encryption does not change |
| Snapshotter | containerd's storage of unpacked layers |
| Key set | The issuer's customer key pairs; every release is encrypted to all of their public keys |
| Customer key | The private key of one key pair of the set, assigned to one customer and delivered to its sites |
| Delivery key pair | A key pair the site generates, in its HSM or TPM or its key service; the customer key travels wrapped to it |
| Installed site | A site already running plaintext releases, moved to encrypted ones in place |
