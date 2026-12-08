# Image encryption with skopeo and ocicrypt: encrypt, inspect, decrypt,
# negative cases, re-encryption, transport and a release as one OCI layout,
# encryption on promotion, and what an encrypted image reveals without the
# key. All images live in the shared local registry.

include ../common.mk

# The checks are functions of cases.sh; it reads these from the environment.
CASES := ./cases.sh
BUILD_REPO := $(REGISTRY)/build/$(REPO)
RELEASE_REPO := $(REGISTRY)/release/$(REPO)
SITE_RELEASE := $(REGISTRY)/site/release
CHART_REF := docker://$(REGISTRY)/charts/poc-chart
CHART_LAYER := application/vnd.cncf.helm.chart.content.v1.tar+gzip
export REGISTRY REPO REGISTRY_NAME KEYS BUILD ASSERT \
	BUILD_REPO RELEASE_REPO SITE_RELEASE CHART_REF CHART_LAYER SRC_IMAGE SRC_IMAGE_ARM64 KMS_KEY

.PHONY: all check-tools setup test encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 \
	recipient-cert encrypt-dual encrypt-next encrypt-provider multi-recipient decrypt decrypt-expect-fail transport transport-docker-archive \
	app-plain encrypt-layers layers-plain many-keys many-recipients \
	chart-artifact chart-image artifacts jwe-recipient scan rewrap layout promote \
	multi-plain multi-arch config-link \
	provider-image layers-image many-image release-image multi-image keyset-image

all:
	@echo "targets: test setup encrypt-jwe encrypt-pkcs7 recipient-cert encrypt-pkcs11 encrypt-dual"
	@echo "         encrypt-next encrypt-provider multi-recipient decrypt"
	@echo "         decrypt-expect-fail transport transport-docker-archive"
	@echo "         app-plain encrypt-layers layers-plain many-keys many-recipients"
	@echo "         chart-artifact chart-image artifacts jwe-recipient scan rewrap layout promote"
	@echo "         multi-plain multi-arch config-link"
	@echo "images only, for the other directories, no checks:"
	@echo "         provider-image layers-image many-image release-image multi-image"
	@echo "         keyset-image"

# pkcs11 recipients are compiled out of skopeo builds without cgo.
check-tools: check-base
	$(call require,go,https://go.dev/doc/install)
	$(call require,helm,https://helm.sh/docs/intro/install/)
	$(call min-version,go,$(shell go env GOVERSION 2>/dev/null | sed 's/^go//'),$(GO_MIN))
	@go version -m "$$(command -v skopeo)" | grep -q 'CGO_ENABLED=1' || { \
		echo "error: skopeo built without cgo, no pkcs11 support. Install with gcc present:"; \
		echo "  CGO_ENABLED=1 go install -tags \"containers_image_openpgp exclude_graphdriver_btrfs\" go.podman.io/skopeo/cmd/skopeo@v$(SKOPEO_MIN)"; \
		exit 1; }

setup: check-tools keys plain

# $(call docker-image,tag,context[,Dockerfile]): build and push an image to
# the POC repository, once
define docker-image
	@skopeo inspect --tls-verify=false $(call REF,$(1)) >/dev/null 2>&1 || { \
		docker build -q --provenance=false --sbom=false -t $(REGISTRY)/$(REPO):$(1) \
			$(if $(3),-f $(3)) $(2) >/dev/null; \
		docker push -q $(REGISTRY)/$(REPO):$(1) >/dev/null; \
		echo "OK: $(1) at $(REGISTRY)/$(REPO):$(1)"; }
endef

test: setup encrypt-jwe encrypt-pkcs7 recipient-cert encrypt-pkcs11 encrypt-dual encrypt-next encrypt-provider \
	multi-recipient jwe-recipient decrypt \
	decrypt-expect-fail transport transport-docker-archive encrypt-layers \
	many-recipients artifacts scan rewrap layout promote multi-arch config-link
	@echo "[OK] encrypt: all tests passed"

encrypt-jwe: setup
	$(call encrypt,enc-jwe,jwe,--encryption-key jwe:$(KEYS)/enc.pub)

encrypt-pkcs7: setup
	$(call encrypt,enc-pkcs7,pkcs7,--encryption-key pkcs7:$(KEYS)/enc.crt)

# ocicrypt checks neither the validity nor the key usage of a pkcs7
# recipient certificate.
recipient-cert: setup
	@echo "FINDING: a pkcs7 recipient certificate is never validated: an expired certificate"
	@echo "         that allows digital signatures only is accepted for encryption:"
	$(call encrypt,enc-signing,pkcs7,--encryption-key pkcs7:$(KEYS)/signing.crt)
	@$(CASES) recipient-cert

# pkcs11 recipients take the plain public key: the build side needs no HSM.
# ocicrypt still requires a PKCS#11 configuration to encrypt; "internal" is
# its built-in default. SoftHSM2 2.6 only unwraps RSA-OAEP with SHA-1, so the
# wrap uses SHA-1; a real HSM keeps the SHA-256 default. The hash is recorded
# in the image, so the node needs no such setting.
encrypt-pkcs11 encrypt-dual encrypt-next: export OCICRYPT_CONFIG := internal
encrypt-pkcs11 encrypt-dual encrypt-next: export OCICRYPT_OAEP_HASHALG := sha1

encrypt-pkcs11: setup
	$(call encrypt,enc-pkcs11,pkcs11,--encryption-key pkcs11:$(KEYS)/enc.pub)

# One image for both key-file and HSM sites: jwe and pkcs11 recipients of the
# same key pair.
encrypt-dual: setup
	$(call encrypt,enc-dual,jwe pkcs11,--encryption-key jwe:$(KEYS)/enc.pub --encryption-key pkcs11:$(KEYS)/enc.pub)

# A release encrypted to the customer key that replaces enc.key, next.pub.
encrypt-next: setup
	$(call encrypt,enc-next,pkcs11,--encryption-key pkcs11:$(KEYS)/next.pub)

# Keyprovider recipient: ocicrypt runs the provider command to wrap and
# unwrap the layer key, configured by OCICRYPT_KEYPROVIDER_CONFIG. The KMS
# key ID is the only recipient material in the image.
provider-image encrypt-provider: export OCICRYPT_KEYPROVIDER_CONFIG := $(KEYPROVIDER_CONF)

$(KEYPROVIDER_CONF): Makefile
	$(call kp-conf,$@,poc,kms,$(KMS))

provider-image: setup provider $(KEYPROVIDER_CONF)
	$(call encrypt,enc-provider,provider.poc,--encryption-key provider:poc:$(KMS_KEY))

encrypt-provider: provider-image
	@$(CASES) provider

multi-recipient: setup
	$(call encrypt,enc-multi,jwe,--encryption-key jwe:$(KEYS)/enc.pub --encryption-key jwe:$(KEYS)/alt.pub)
	@$(CASES) multi-recipient

jwe-recipient: multi-recipient
	@$(CASES) jwe-recipient

scan: encrypt-jwe layers-image
	@$(CASES) scan

# Decrypted layers must be identical to the plaintext ones: the layer blob
# digests are compared, as the config is the same encrypted or not.
decrypt: encrypt-jwe encrypt-pkcs7
	@$(CASES) decrypt

decrypt-expect-fail: encrypt-jwe
	@$(CASES) decrypt-expect-fail

transport: encrypt-jwe
	@$(CASES) transport

transport-docker-archive: encrypt-jwe
	@$(CASES) transport-docker-archive

# Recipients are fixed at encryption. skopeo cannot add a recipient to an
# encrypted image, so changing recipients means decrypt and re-encrypt: a new
# layer key, new layer blobs and a new digest. (ocicrypt itself can re-wrap in
# place, through containerd tooling; that also changes the digest, since the
# wrapped keys are manifest annotations.)
rewrap: decrypt
	@$(CASES) rewrap
	$(call encrypt,enc-rewrap,jwe,--encryption-key jwe:$(KEYS)/enc.pub --encryption-key jwe:$(KEYS)/alt.pub,dec-jwe)
	@$(CASES) rewrap-new

layout: encrypt-jwe encrypt-pkcs7 layers-image
	@$(CASES) layout

# Promotion: the plaintext build output is copied into the release
# repository and encrypted on the way, for the KMS key of the keyprovider;
# then exported as an oci-archive and imported at the site, which keeps the
# digest. site/ runs the site copy.
release-image promote: export OCICRYPT_KEYPROVIDER_CONFIG := $(KEYPROVIDER_CONF)
release-image: setup provider $(KEYPROVIDER_CONF)
	@skopeo inspect --tls-verify=false docker://$(BUILD_REPO):plain >/dev/null 2>&1 || \
		skopeo copy -q $(TLS) $(call REF,plain) docker://$(BUILD_REPO):plain
	@$(ASSERT) docker://$(RELEASE_REPO):flow provider.poc >/dev/null 2>&1 || \
		skopeo copy -q $(TLS) --encryption-key provider:poc:$(KMS_KEY) \
			docker://$(BUILD_REPO):plain docker://$(RELEASE_REPO):flow
	@$(ASSERT) docker://$(RELEASE_REPO):flow provider.poc
	@rm -f $(BUILD)/release.tar
	@skopeo copy -q $(TLS) docker://$(RELEASE_REPO):flow oci-archive:$(BUILD)/release.tar:flow
	@skopeo copy -q $(TLS) oci-archive:$(BUILD)/release.tar:flow docker://$(SITE_RELEASE):flow

promote: release-image
	@$(CASES) promote

# A multi-arch image, linux/amd64 and linux/arm64, encrypted for the KMS key
# of the release: skopeo copies one platform unless told --multi-arch all.
multi-plain: setup
	@skopeo inspect --raw --tls-verify=false $(call REF,multi-plain) >/dev/null 2>&1 || $(CASES) multi-plain

multi-image multi-arch: export OCICRYPT_KEYPROVIDER_CONFIG := $(KEYPROVIDER_CONF)
multi-image: multi-plain provider $(KEYPROVIDER_CONF)
	@$(ASSERT) $(call REF,multi-enc) provider.poc >/dev/null 2>&1 || \
		skopeo copy -q --multi-arch all $(TLS) --encryption-key provider:poc:$(KMS_KEY) \
			$(call REF,multi-plain) $(call REF,multi-enc)
	@$(ASSERT) $(call REF,multi-enc) provider.poc

multi-arch: multi-image
	@$(CASES) multi-arch

# The link from a shipped encrypted digest to the tested plaintext image.
config-link: encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 encrypt-dual provider-image layers-image release-image
	@$(CASES) config-link

# Two-layer product image, app/Dockerfile: the pinned public alpine base plus
# one product layer. Built and pushed with docker once; the push keeps the
# base layer as the same blob as alpine:plain.
app-plain: setup
	$(call docker-image,app-plain,app)

# Both ways: every layer encrypted, or only the product layer, the last one,
# with --encrypt-layer -1. A base layer that is public anyway gains nothing
# from encryption and costs registry dedup and a decryption on every pull.
# assert-encrypted.sh requires every layer encrypted, so app-enc-top has a
# check of its own.
layers-image: app-plain
	$(call encrypt,app-enc-all,jwe,--encryption-key jwe:$(KEYS)/enc.pub,app-plain)
	@skopeo inspect --raw --tls-verify=false $(call REF,app-enc-top) >/dev/null 2>&1 || \
		skopeo copy -q $(TLS) --encryption-key jwe:$(KEYS)/enc.pub --encrypt-layer -1 \
			$(call REF,app-plain) $(call REF,app-enc-top)
	@$(CASES) app-top

encrypt-layers: layers-image
	@$(CASES) encrypt-layers

# Ten-layer image for the many-recipient cases, built and pushed once.
layers-plain: setup
	$(call docker-image,layers-plain,layers)

# 99 further RSA 3072 public keys, standing in for other recipients.
MANY := $(KEYS)/many
many-keys: keys
	@mkdir -p -m 700 $(MANY)
	@for i in $$(seq -w 1 99); do \
		[ -f $(MANY)/r$$i.pub ] && continue; \
		openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out $(MANY)/r$$i.key 2>/dev/null; \
		openssl pkey -in $(MANY)/r$$i.key -pubout -out $(MANY)/r$$i.pub; \
	done

# The 99 keys of MANY are also the key set of the rsa keyprovider, which
# wraps to their public keys; the site's customer key is SITE_KEY.
RSA_CONF := $(BUILD)/rsa.json
MANY_IDS = $(sort $(basename $(notdir $(wildcard $(MANY)/*.pub))))
# $(call recipients,scheme,key IDs): an --encryption-key per key of MANY
recipients = $(foreach i,$(2),--encryption-key $(if $(filter provider,$(1)),provider:rsa:$(i),$(1):$(MANY)/$(i).pub))
export SITE_KEY

$(RSA_CONF): Makefile
	$(call kp-conf,$@,rsa,rsa,$(MANY))

many-image many-recipients keyset-image: export OCICRYPT_KEYPROVIDER_CONFIG := $(RSA_CONF)
many-image many-recipients: export OCICRYPT_CONFIG := internal
many-image many-recipients: export OCICRYPT_OAEP_HASHALG := sha1

# enc-many-1: one recipient. enc-many-100: the 99 others and enc.pub last.
# For the size of a recipient by type: one key and all 99 as pkcs11 and as
# provider recipients, and one key as jwe and pkcs11, and as all three.
MANY_KEYS = $(foreach k,$(sort $(wildcard $(MANY)/*.pub)),--encryption-key jwe:$(k)) --encryption-key jwe:$(KEYS)/enc.pub
many-image: layers-plain many-keys provider $(RSA_CONF)
	$(call encrypt,enc-many-1,jwe,--encryption-key jwe:$(KEYS)/enc.pub,layers-plain)
	$(call encrypt,enc-many-100,jwe,$(MANY_KEYS),layers-plain)
	$(call encrypt,enc-many-1-pkcs11,pkcs11,$(call recipients,pkcs11,$(SITE_KEY)),layers-plain)
	$(call encrypt,enc-many-99-pkcs11,pkcs11,$(call recipients,pkcs11,$(MANY_IDS)),layers-plain)
	$(call encrypt,enc-many-1-rsa,provider.rsa,$(call recipients,provider,$(SITE_KEY)),layers-plain)
	$(call encrypt,enc-many-99-rsa,provider.rsa,$(call recipients,provider,$(MANY_IDS)),layers-plain)
	$(call encrypt,enc-many-1-dual,jwe pkcs11,$(call recipients,jwe,$(SITE_KEY)) $(call recipients,pkcs11,$(SITE_KEY)),layers-plain)
	$(call encrypt,enc-many-1-all,jwe pkcs11 provider.rsa,$(call recipients,jwe,$(SITE_KEY)) \
		$(call recipients,pkcs11,$(SITE_KEY)) $(call recipients,provider,$(SITE_KEY)),layers-plain)

# For the site's key service: the key set as provider recipients, the set
# without the site's customer key, and the site's key as a jwe recipient.
keyset-image: setup many-keys provider $(RSA_CONF)
	$(call encrypt,enc-keyset,provider.rsa,$(call recipients,provider,$(MANY_IDS)))
	$(call encrypt,enc-keyset-others,provider.rsa,$(call recipients,provider,$(filter-out $(SITE_KEY),$(MANY_IDS))))
	$(call encrypt,enc-keyset-jwe,jwe,$(call recipients,jwe,$(SITE_KEY)))

many-recipients: many-image
	@$(CASES) many-recipients
	@$(CASES) manifest-limit

# A minimal Helm chart from chart/, pushed as an OCI artifact with Helm's own
# media types, once.
CHART_DIR := $(BUILD)/chart
CHART_TGZ := $(CHART_DIR)/poc-chart-0.1.0.tgz

$(CHART_TGZ): chart/Chart.yaml chart/templates/configmap.yaml
	@mkdir -p $(CHART_DIR)
	@helm package chart -d $(CHART_DIR) >/dev/null

chart-artifact: setup $(CHART_TGZ)
	@skopeo inspect --raw --tls-verify=false $(CHART_REF):0.1.0 >/dev/null 2>&1 || \
		helm push $(CHART_TGZ) oci://$(REGISTRY)/charts --plain-http >/dev/null

# The work-around: the packaged chart as the only layer of a scratch image.
chart-image: setup $(CHART_TGZ)
	$(call docker-image,chart-plain,$(CHART_DIR),chart.Dockerfile)

artifacts: chart-artifact chart-image
	@$(CASES) artifacts
	$(call encrypt,chart-enc,jwe,--encryption-key jwe:$(KEYS)/enc.pub,chart-plain)
	@$(CASES) chart-image
