#!/usr/bin/env bash
# Print a Kyverno ImageValidatingPolicy that admits pods of one namespace
# only when every layer media type of every container image ends in
# +encrypted, read from the registry with getImageData.
#
# usage: policy.sh <namespace> <image glob> [attestor]
#   attestor  none leaves the attestor out, which the schema refuses
#
# The schema requires an attestor, though no rule verifies a signature: the
# policy declares one it never uses. required is off, or Kyverno denies every
# image the policy verifies no signature for, "no policy performed a
# signature or attestation check on it"; the digest settings are off, as
# CRI-O cannot decrypt an image referenced by digest.

set -eu

NS="${1:?namespace}"
GLOB="${2:?image glob}"

cat <<EOT
apiVersion: policies.kyverno.io/v1beta1
kind: ImageValidatingPolicy
metadata:
  name: encrypted
spec:
  webhookConfiguration:
    timeoutSeconds: 30
  failurePolicy: Fail
  validationActions: [Deny]
  matchConstraints:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: ${NS}
    resourceRules:
    - apiGroups: [""]
      apiVersions: [v1]
      operations: [CREATE, UPDATE]
      resources: [pods]
  matchImageReferences:
  - glob: "${GLOB}"
  credentials:
    allowInsecureRegistry: true
  validations:
  - expression: >-
      images.containers.all(image,
      getImageData(image).manifest.layers.all(l, l.mediaType.endsWith('+encrypted')))
    message: not every image layer is encrypted
  validationConfigurations:
    required: false
    mutateDigest: false
    verifyDigest: false
EOT
[[ "${3:-}" != none ]] || exit 0
cat <<EOT
  attestors:
  - name: unused
    cosign:
      key:
        data: unused
EOT
