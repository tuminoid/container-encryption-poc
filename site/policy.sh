#!/usr/bin/env bash
# Print a Kyverno ImageValidatingPolicy, encrypted-<namespace>, that admits
# pods of one namespace only when every layer media type of every image, of
# containers, init and ephemeral containers, ends in +encrypted, read from
# the registry with getImageData. The images variable holds only the images
# matchImageReferences matches, so the glob matches all of them.
#
# usage: policy.sh <namespace> [attestor]
#   attestor  none leaves the attestor out, which the schema refuses
#
# The schema requires an attestor, though no rule verifies a signature: the
# policy declares one it never uses. required is off, or Kyverno denies every
# image the policy verifies no signature for, "no policy performed a
# signature or attestation check on it"; the digest settings are off, as
# CRI-O cannot decrypt an image referenced by digest. Background evaluation
# is off: the policy is for admission, and with it on the policy never turns
# ready, as the Kyverno reports controller cannot list
# pods/ephemeralcontainers.

set -eu

NS="${1:?namespace}"

cat <<EOT
apiVersion: policies.kyverno.io/v1beta1
kind: ImageValidatingPolicy
metadata:
  name: encrypted-${NS}
spec:
  webhookConfiguration:
    timeoutSeconds: 30
  failurePolicy: Fail
  validationActions: [Deny]
  evaluation:
    background:
      enabled: false
  matchConstraints:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: ${NS}
    resourceRules:
    - apiGroups: [""]
      apiVersions: [v1]
      operations: [CREATE, UPDATE]
      resources: [pods, pods/ephemeralcontainers]
  matchImageReferences:
  - glob: "*"
  credentials:
    allowInsecureRegistry: true
  validations:
  - expression: >-
      (images.containers + images.initContainers + images.ephemeralContainers).all(image,
      getImageData(image).manifest.layers.all(l, l.mediaType.endsWith('+encrypted')))
    message: not every image layer is encrypted
  validationConfigurations:
    required: false
    mutateDigest: false
    verifyDigest: false
EOT
[[ "${2:-}" != none ]] || exit 0
cat <<EOT
  attestors:
  - name: unused
    cosign:
      key:
        data: unused
EOT
