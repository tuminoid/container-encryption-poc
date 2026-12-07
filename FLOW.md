# How it is supposed to work

<!-- cSpell:ignore ocicrypt,containerd,skopeo,kyverno,softhsm,pkcs,swtpm,etcd -->

The production flow this POC is built to verify, and the target that
simulates each step. Findings and conditions are in [README.md](README.md).
Signing is out of scope here; see the README.

## Roles

| Role | Holds | Does |
| -- | -- | -- |
| Key issuer | Image key pairs, one per product and key period | Publishes the public key to build pipelines; delivers the private key to entitled sites only |
| Build pipeline | Public image key, or wrap access to a KMS key | Builds, encrypts, asserts, packages |
| Transport | Encrypted images | Registry copy or OCI layout archive; never a key |
| Site delivery | Site import key, in the site HSM or TPM, or a delivery key pair | Receives the image key wrapped to it, once per key period |
| Site operations | Node configuration | Runs the node-setup DaemonSet that installs decryption and places the key file, `pkcs11:` URI or key service configuration |
| Key service | The image key, or a KMS key | Unwraps layer keys for nodes that present a client certificate |
| Admission | Nothing secret | Admits encrypted images only; never a key |
| Node runtime | Image key as a file, in an HSM or TPM, or a key service client certificate | Unwraps layer keys, decrypts at pull |

## Keys

| Key | What | Lifetime |
| -- | -- | -- |
| Layer key | Random AES-256 per layer and encryption run, wrapped per recipient into the manifest | One image |
| Image key pair | RSA; the public half wraps layer keys, the private half sits on nodes or in the key service | Key period |
| Site import key | Key pair the site generates, in its HSM or TPM where it has one; the image key travels wrapped to it | Per delivery, per HSM or per TPM |
| Key service client certificate | Per node, from the key service CA | Node lifetime |

## Flow

```mermaid
sequenceDiagram
    participant I as Key issuer
    participant B as Build pipeline
    participant T as Transport
    participant S as Site delivery
    participant O as Site operations
    participant A as Admission
    participant N as Node runtime
    I->>B: public image key, or KMS wrap access
    B->>B: build, encrypt on promotion, assert +encrypted
    B->>T: registry copy or OCI layout
    S->>I: site import public key
    I->>S: image key wrapped to it, once per key period
    S->>O: unwrapped in the HSM or TPM, or into the key service
    O->>N: node-setup DaemonSet: decoder, runtime configuration, key reference
    T->>N: encrypted image
    A->>A: require +encrypted on every layer, no key
    A->>N: pod admitted
    N->>N: unwrap layer key, locally or by the key service, decrypt, unpack, run
```

| Step | Simulated by |
| -- | -- |
| Issue image keys | `scripts/genkeys.sh`: key files stand in for the issuer |
| Encrypt with the public key or a KMS key, assert | `encrypt` `encrypt-*`, `scripts/assert-encrypted.sh` |
| Encrypt on promotion into the release repository | `encrypt` `promote` |
| Encrypt a multi-arch release, every platform | `encrypt` `multi-arch`; at the site `site` `multi-arch-tests` |
| Record which tested plaintext image an encrypted digest came from | Its config digest, unchanged by encryption: `encrypt` `config-link` |
| Transport, connected or as an archive | `encrypt` `transport`, `layout`, `promote` |
| Deliver the image key wrapped into the site HSM or TPM | `containerd/hsm-deliver.sh`, `containerd/tpm-deliver.sh`, `containerd` `key-period-tests`, `tpm-tests` |
| Write the key file or URI to nodes | Bind mounts on kind; copied over SSH into the CRI-O VMs; the node-setup DaemonSet in `site` `node-setup-tests` |
| Unwrap through a key service | `site` `key-service-tests` |
| Admit encrypted images only | `site` `encrypted-only-tests`, on Kyverno 1.19.2 and 1.20.0 |
| Decrypt at pull | `containerd` `decrypt-tests`, `hsm-tests`, `tpm-tests`, `crio` |
| Per-pull KMS instead of node keys | `containerd` `provider-tests`, the keyprovider's `kms` mode; as a service, `site` `key-service-tests` |
| The whole flow in order | `site` `flow` |
| The same with no egress from the site | `site` `airgap-tests` |

## Lifecycle

| Event | Action | Simulated by |
| -- | -- | -- |
| New release, same key period | Encrypt to the current public key, ship; no key action | `encrypt` |
| New key period | Deliver the new image key; nodes hold both keys until the old period's images retire | `containerd` `key-period-tests` |
| Old period retired | Destroy the old key in the HSM or remove its file, then remove its images from nodes | `containerd` `key-period-tests`, `cached-image` |
| Site moves from plaintext to encrypted releases | Set nodes up in place, move the release to the encrypted image, then turn the encrypted-only policy on; a rollback to plaintext is then denied | `site` `installed-site-tests` |
| Node joins or is replaced | Joins tainted; the node-setup DaemonSet sets it up and lifts the taint; an HSM or TPM node needs its own delivery | `site` `node-setup-tests` |
| Key service unavailable | New pulls fail; cached images keep running | `site` `key-service-tests` |
| Recipient change | Decrypt and re-encrypt: new layer blobs, new digest | `encrypt` `rewrap` |
| Image key leaked | Every image of its key period readable; start a new key period | Not simulated |

## Not covered

1. The issuer is key files, not a KMS or PKI service.
1. A KMS that grants wrap and unwrap separately: the simulated KMS is one
   key file, so `encrypt` `promote` and the key service hold the same key.
1. Per-node key service client certificates: all nodes share one.
1. Entitlement, authentication and audit of the delivery channel.
1. A real HSM or TPM: SoftHSM2 and swtpm stand in, with their limits
   recorded as findings.
1. A KMS behind the key service: it reads its key from a Kubernetes Secret,
   encrypted at rest on the kind site by `secretbox`, a key file on the
   control plane, where production uses a KMS v2 provider.
1. Disconnected delivery of the key; images travel as an OCI layout.
1. Signing and signature verification.
