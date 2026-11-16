# How it is supposed to work

<!-- cSpell:ignore ocicrypt,containerd,skopeo,softhsm,pkcs -->

The production flow this POC is built to verify, and the target that
simulates each step. Findings and conditions are in [README.md](README.md).
Signing is out of scope here; see the README.

## Roles

| Role | Holds | Does |
| -- | -- | -- |
| Key issuer | Image key pairs, one per product and key period | Publishes the public key to build pipelines; delivers the private key to entitled sites only |
| Build pipeline | Public image key | Builds, encrypts, asserts, packages |
| Transport | Encrypted images | Registry copy or OCI layout archive; never a key |
| Site delivery | Site import key, in the site HSM or a delivery key pair | Receives the image key wrapped to it, once per key period |
| Site operations | Node configuration | Writes the key file or `pkcs11:` URI to nodes |
| Node runtime | Image key, as a file or in an HSM | Unwraps layer keys, decrypts at pull |

## Keys

| Key | What | Lifetime |
| -- | -- | -- |
| Layer key | Random AES-256 per layer and encryption run, wrapped per recipient into the manifest | One image |
| Image key pair | RSA; the public half wraps layer keys, the private half sits on nodes | Key period |
| Site import key | Key pair the site generates, in its HSM where it has one; the image key travels wrapped to it | Per delivery or per HSM |

## Flow

```mermaid
sequenceDiagram
    participant I as Key issuer
    participant B as Build pipeline
    participant T as Transport
    participant S as Site delivery
    participant O as Site operations
    participant N as Node runtime
    I->>B: public image key
    B->>B: build, encrypt, assert +encrypted
    B->>T: registry copy or OCI layout
    S->>I: site import public key
    I->>S: image key wrapped to it, once per key period
    S->>O: unwrapped in the HSM, or as a key file
    O->>N: node configuration: key file or pkcs11 URI
    T->>N: encrypted image
    N->>N: unwrap layer key, decrypt, unpack, run
```

| Step | Simulated by |
| -- | -- |
| Issue image keys | `scripts/genkeys.sh`: key files stand in for the issuer |
| Encrypt with the public key only, assert | `encrypt` `encrypt-*`, `scripts/assert-encrypted.sh` |
| Transport, connected or as an archive | `encrypt` `transport`, `layout` |
| Deliver the image key wrapped into the site HSM | `k8s/hsm-deliver.sh`, `k8s` `key-period-tests` |
| Write the key file or URI to nodes | Bind mounts on kind; copied over SSH into the CRI-O VMs |
| Decrypt at pull | `k8s` `decrypt-tests`, `hsm-tests`, `crio` |
| Per-pull KMS instead of node keys | `k8s` `provider-tests`, the keyprovider's `kms` mode |

## Lifecycle

| Event | Action | Simulated by |
| -- | -- | -- |
| New release, same key period | Encrypt to the current public key, ship; no key action | `encrypt` |
| New key period | Deliver the new image key; nodes hold both keys until the old period's images retire | `k8s` `key-period-tests` |
| Old period retired | Destroy the old key in the HSM or remove its file, then remove its images from nodes | `k8s` `key-period-tests`, `cached-image` |
| Node replaced | Node configuration writes the key again; an HSM node needs its own delivery | Not simulated |
| Recipient change | Decrypt and re-encrypt: new layer blobs, new digest | `encrypt` `rewrap` |
| Image key leaked | Every image of its key period readable; start a new key period | Not simulated |

## Not covered

1. The issuer is key files, not a KMS or PKI service.
1. Entitlement, authentication and audit of the delivery channel.
1. A real HSM: SoftHSM2 stands in, with its limits recorded as findings.
1. Disconnected delivery of the key; images travel as an OCI layout.
1. Signing and signature verification.
