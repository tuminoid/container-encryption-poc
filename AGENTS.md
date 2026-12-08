# AGENTS.md

Guidance for AI agents working in this repository. See README.md for what the
POC does and what it found. Encryption only: signing belongs to
container-signing-poc and the combined POC, not here.

## Rules

1. Public repository. Only upstream FOSS components and generic example
   identities (`example.com`). No vendor, product or internal names.
1. Run everything through Make: `make test`, `make -C <dir> test`,
   `make lint`. Never run the underlying tools directly to produce state that
   a target owns.
1. Every target is idempotent. Check state first, act only when needed, and
   keep encrypted images stable across runs: encryption is not
   deterministic, so re-encrypting changes every digest.
1. Every encrypt step is followed by `scripts/assert-encrypted.sh`.
1. Missing tools fail `check-tools` with the generic install command
   (`go install ...@<version>`, `sudo apt install ...`, or the upstream docs
   URL). Never install tools from a target.
1. Pin versions: images by digest, downloads by checksum, sources by tag.
1. A finding is asserted by a test and printed with a `FINDING:` line, so an
   upstream behaviour change fails the build.
1. Makefiles hold the order, the images and short recipes; the logic of a
   case goes in a function of the directory's script, so it reads as plain
   shell.
1. `make lint` passes: shellcheck on scripts, gofmt and go vet on Go,
   markdownlint-cli2 on Markdown.
   Plain ASCII, no emojis, Mermaid instead of ASCII art.

## State

| Path | Content |
| -- | -- |
| `keys/` | Generated key material, `keys/kms/` the keyprovider's KMS keys, `keys/many/` the key set, 99 RSA 3072 customer keys, `keys/kp-tls/` the key service TLS CA and certificates, `keys/signing-ca/` the state that backdates `signing.crt`, `keys/etcd/` the site API server's Secret encryption key, git-ignored |
| `build/` | ctd-decoder, keyprovider, imgcrypt checkout, node files, manifests, git-ignored |
| container `encryption-poc-registry` | Shared registry on `127.0.0.1:5010` |
| kind cluster `encryption-poc` | Control plane plus nine workers, the `poc-key` cases, kubeconfig `build/kubeconfig` |
| kind cluster `encryption-poc-site` | Control plane plus two workers for `site/`, kubeconfig in `build/site`; the key service delivery key in `/var/lib/poc-keyprovider` of the control plane, as on `crio-poc` |
| images `encryption-poc-node-hsm`, `encryption-poc-node-tpm` | Local kind node images with SoftHSM2 and a software TPM, for the `hsm` and `tpm` workers |
| QEMU VM `crio-poc` | CRI-O node with a kubeadm cluster, disk and state in `build/crio`, SSH on `127.0.0.1:2210`, API on `127.0.0.1:2213` |
| QEMU VM `crio-worker-poc` | CRI-O worker of that cluster for `site/`, disk and state in `build/crio-worker`, SSH on `127.0.0.1:2212`, linked to `crio-poc` over UDP `127.0.0.1:2220` and `2221` |
| QEMU VM `crio-arch-poc` | Arch Linux CRI-O package node for the PKCS#11 cases, disk and state in `build/crio-arch`, SSH on `127.0.0.1:2211` |

`make clean` removes all of it.
