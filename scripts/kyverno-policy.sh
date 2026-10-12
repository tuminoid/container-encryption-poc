#!/usr/bin/env bash
# Print a Kyverno ClusterPolicy that requires a legacy Cosign signature from
# the BYO-PKI chain on pods in one namespace.
#
# usage: kyverno-policy.sh <name> <namespace> <image glob> <chain.pem> <digest>
#   digest: "pin" keeps Kyverno's defaults, mutateDigest and verifyDigest on,
#           which rewrite image tags to digests; "tag" turns both off.
#
# ClusterPolicy verifyImages is deprecated in favour of ImageValidatingPolicy,
# which cannot verify BYO-PKI signatures without a timestamp authority.

set -eu

NAME="${1:?name}"
NS="${2:?namespace}"
GLOB="${3:?image glob}"
CHAIN="${4:?chain.pem}"
case "${5:?pin|tag}" in
    pin) DIGEST=true ;;
    tag) DIGEST=false ;;
    *) echo "digest must be pin or tag" >&2; exit 1 ;;
esac

cat <<EOF
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: ${NAME}
spec:
  webhookTimeoutSeconds: 30
  failurePolicy: Fail
  rules:
  - name: verify-signature
    match:
      any:
      - resources:
          kinds: [Pod]
          namespaces: [${NS}]
    verifyImages:
    - type: Cosign
      failureAction: Enforce
      mutateDigest: ${DIGEST}
      verifyDigest: ${DIGEST}
      imageReferences:
      - "${GLOB}"
      attestors:
      - count: 1
        entries:
        - certificates:
            rekor:
              ignoreTlog: true
            ctlog:
              ignoreSCT: true
            certChain: |-
EOF
sed 's/^/              /' "${CHAIN}"
