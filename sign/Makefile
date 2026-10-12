# Cosign BYO-PKI signatures over the ENCRYPTED manifest digest, in both
# formats. Verification needs no decryption key.
#
#   legacy  simplesigning payload on the sha256-<digest>.sig tag. The format
#           Kyverno ClusterPolicy verifyImages and container-libs policy.json
#           consume today. Cosign v4 removes it; until then it is the only
#           format that passes Kyverno admission with a private PKI, see k8s/.
#   bundle  Sigstore bundle v0.3 as an OCI referrer, the Cosign v4 format, as
#           in container-signing-poc cosign-v4-pre.
#
# Each format signs its own encrypted image (enc-jwe, enc-bundle), so neither
# signature can make the other's verification pass.

include ../common.mk

SIGN := $(BUILD)/sign
COSIGN := cosign
export COSIGN_PASSWORD :=

digest = $(shell skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,$(1)))
REF_AT = $(REGISTRY)/$(REPO)@$(call digest,$(1))

IDENTITY := --certificate-identity=https://signing.example.com \
	--certificate-oidc-issuer-regexp '.*' --insecure-ignore-tlog --insecure-ignore-sct

# Legacy: full chain on the command line, deprecated flags that Cosign v4 drops.
LEGACY_VERIFY := --new-bundle-format=false --certificate-chain=$(SIGN)/chain.pem $(IDENTITY)
# Bundle: root-only trusted root, intermediate travels in the bundle.
BUNDLE_VERIFY := --allow-certificate-chain --trusted-root=$(SIGN)/trusted-root.json $(IDENTITY)

.PHONY: all check-tools setup sign-legacy verify-legacy sign-bundle \
	verify-bundle verify-expect-fail unsigned-image rewrap-invalidates test

all:
	@echo "targets: test setup sign-legacy verify-legacy sign-bundle verify-bundle"
	@echo "         verify-expect-fail rewrap-invalidates"

check-tools: check-base
	$(call require,$(COSIGN),go install github.com/sigstore/cosign/v3/cmd/cosign@v$(COSIGN_MIN))
	$(call min-version,cosign,$(shell $(COSIGN) version 2>/dev/null | awk '/GitVersion/{print $$2}' | tr -d v),$(COSIGN_MIN))

$(SIGN)/chain.pem: | keys
	@mkdir -p $(SIGN)
	cat $(KEYS)/sub-ca.crt $(KEYS)/ca.crt > $@

# The fulcio url key is required but never contacted.
$(SIGN)/trusted-root.json: | keys
	@mkdir -p $(SIGN)
	$(COSIGN) trusted-root create \
		--fulcio="url=https://private.local,certificate-chain=$(KEYS)/ca.crt" --out=$@

# Empty signing config: no Fulcio, Rekor or timestamp authority.
$(SIGN)/signing-config.json:
	@mkdir -p $(SIGN)
	$(COSIGN) signing-config create --out=$(SIGN)/signing-config.tmp
	jq 'del(.rekorTlogUrls)' $(SIGN)/signing-config.tmp > $@

# Imported under a scratch prefix and moved into place, so an interrupted run
# never leaves a half-written key that cosign then refuses to overwrite.
$(SIGN)/leaf-imported.key: | keys
	@mkdir -p $(SIGN)
	$(COSIGN) import-key-pair --yes --key $(KEYS)/leaf.key --output-key-prefix $(SIGN)/import-tmp
	mv $(SIGN)/import-tmp.pub $(SIGN)/leaf-imported.pub
	mv $(SIGN)/import-tmp.key $@

setup: check-tools keys
	$(MAKE) -C ../encrypt encrypt-jwe
	$(call encrypt,enc-bundle,jwe,--encryption-key jwe:$(KEYS)/enc.pub)
	@$(MAKE) -s --no-print-directory $(SIGN)/chain.pem $(SIGN)/trusted-root.json \
		$(SIGN)/signing-config.json $(SIGN)/leaf-imported.key

# Every sign target verifies first and signs only when needed, so re-runs
# add no signatures.
sign-legacy: setup
	@$(COSIGN) verify $(LEGACY_VERIFY) $(call REF_AT,enc-jwe) >/dev/null 2>&1 || \
		$(COSIGN) sign --new-bundle-format=false --use-signing-config=false --tlog-upload=false \
			--key=$(SIGN)/leaf-imported.key --certificate=$(KEYS)/leaf.crt \
			--certificate-chain=$(SIGN)/chain.pem --yes $(call REF_AT,enc-jwe) 2>&1 | \
			grep -v -e 'has been deprecated' -e '^$$'
	@echo "[OK] legacy-signed $(call REF_AT,enc-jwe)"

verify-legacy: sign-legacy
	@$(COSIGN) verify $(LEGACY_VERIFY) $(call REF_AT,enc-jwe) >/dev/null 2>$(SIGN)/verify.log || \
		{ cat $(SIGN)/verify.log; exit 1; }
	@echo "[OK] legacy signature over encrypted digest verifies, no decryption key used"

sign-bundle: setup
	@$(COSIGN) verify $(BUNDLE_VERIFY) $(call REF_AT,enc-bundle) >/dev/null 2>&1 || \
		$(COSIGN) sign --key=$(SIGN)/leaf-imported.key \
			--certificate=$(KEYS)/leaf.crt --certificate-chain=$(KEYS)/sub-ca.crt \
			--signing-config=$(SIGN)/signing-config.json \
			--trusted-root=$(SIGN)/trusted-root.json --yes $(call REF_AT,enc-bundle)
	@echo "[OK] bundle-signed $(call REF_AT,enc-bundle)"

verify-bundle: sign-bundle
	@$(COSIGN) verify $(BUNDLE_VERIFY) $(call REF_AT,enc-bundle) >/dev/null 2>$(SIGN)/verify.log || \
		{ cat $(SIGN)/verify.log; exit 1; }
	@echo "[OK] bundle signature over encrypted digest verifies, no decryption key used"

unsigned-image:
	$(MAKE) -C ../encrypt encrypt-pkcs7

# enc-pkcs7 is encrypted but never signed: neither format may verify it. The
# digest is resolved after unsigned-image ran, and must not be empty.
verify-expect-fail: setup unsigned-image
	@d=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,enc-pkcs7)); \
	[ -n "$$d" ] || { echo "[FAIL] enc-pkcs7 has no digest"; exit 1; }; \
	for flags in "$(LEGACY_VERIFY)" "$(BUNDLE_VERIFY)"; do \
		if eval $(COSIGN) verify $$flags $(REGISTRY)/$(REPO)@$$d >/dev/null 2>&1; then \
			echo "[FAIL] unsigned image verified"; exit 1; fi; \
	done
	@echo "[OK] unsigned encrypted image does not verify in either format"

# Recipients are fixed at encryption. skopeo cannot add a recipient to an
# encrypted image, so changing recipients means decrypt and re-encrypt: a new
# layer key, new layer blobs, a new digest, and a re-sign. (ocicrypt itself can
# re-wrap in place, through containerd tooling; that also changes the digest,
# since the wrapped keys are manifest annotations.)
rewrap-invalidates: sign-legacy
	$(MAKE) -C ../encrypt decrypt
	@echo "FINDING: skopeo cannot add a recipient to an encrypted image:"
	@if skopeo copy -q $(TLS) --decryption-key $(KEYS)/enc.key --encryption-key jwe:$(KEYS)/alt.pub \
		$(call REF,enc-jwe) $(call REF,enc-rewrap-inplace) 2>$(SIGN)/rewrap.err; then \
		echo "[FAIL] skopeo re-wrapped in place"; exit 1; fi
	@grep -q 'cannot be specified together' $(SIGN)/rewrap.err || { cat $(SIGN)/rewrap.err; exit 1; }
	@echo "[OK] in-place re-wrap refused: $$(sed 's/.*msg="//; s/"$$//' $(SIGN)/rewrap.err)"
	@$(ASSERT) $(call REF,enc-rewrap) jwe >/dev/null 2>&1 || \
		skopeo copy -q $(TLS) --encryption-key jwe:$(KEYS)/enc.pub --encryption-key jwe:$(KEYS)/alt.pub \
			$(call REF,dec-jwe) $(call REF,enc-rewrap)
	@$(ASSERT) $(call REF,enc-rewrap) jwe
	@a=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,enc-jwe)); \
	b=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,enc-rewrap)); \
	la=$$(skopeo inspect --raw --tls-verify=false $(call REF,enc-jwe) | jq -c '[.layers[].digest]'); \
	lb=$$(skopeo inspect --raw --tls-verify=false $(call REF,enc-rewrap) | jq -c '[.layers[].digest]'); \
	[ -n "$$a" ] && [ -n "$$b" ] && [ "$$a" != "$$b" ] || { echo "[FAIL] new recipients kept the digest"; exit 1; }; \
	[ "$$la" != "$$lb" ] || { echo "[FAIL] re-encryption kept the layer blobs"; exit 1; }; \
	if $(COSIGN) verify $(LEGACY_VERIFY) $(REGISTRY)/$(REPO)@$$b >/dev/null 2>&1; then \
		echo "[FAIL] re-encrypted image verified without re-signing"; exit 1; fi; \
	echo "[OK] new recipients: new layer blobs, digest $$a -> $$b, old signature does not apply"

test: verify-legacy verify-bundle verify-expect-fail rewrap-invalidates
	@echo "[OK] sign: all tests passed"
