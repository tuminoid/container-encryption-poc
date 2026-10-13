# Image encryption with skopeo and ocicrypt: encrypt, inspect, decrypt,
# negative cases and transport. All images live in the shared local registry.

include ../common.mk

.PHONY: all check-tools setup test encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 \
	encrypt-dual encrypt-provider encrypt-pq multi-recipient decrypt decrypt-expect-fail transport transport-docker-archive \
	app-plain encrypt-layers

all:
	@echo "targets: test setup encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 encrypt-dual"
	@echo "         encrypt-provider encrypt-pq multi-recipient decrypt"
	@echo "         decrypt-expect-fail transport transport-docker-archive"
	@echo "         app-plain encrypt-layers"

# pkcs11 recipients are compiled out of skopeo builds without cgo.
check-tools: check-base
	$(call require,go,https://go.dev/doc/install)
	$(call min-version,go,$(shell go env GOVERSION 2>/dev/null | sed 's/^go//'),$(GO_MIN))
	@go version -m "$$(command -v skopeo)" | grep -q 'CGO_ENABLED=1' || { \
		echo "error: skopeo built without cgo, no pkcs11 support. Install with gcc present:"; \
		echo "  CGO_ENABLED=1 go install -tags \"containers_image_openpgp exclude_graphdriver_btrfs\" go.podman.io/skopeo/cmd/skopeo@v$(SKOPEO_MIN)"; \
		exit 1; }

setup: check-tools keys plain

test: setup encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 encrypt-dual encrypt-provider encrypt-pq \
	multi-recipient decrypt \
	decrypt-expect-fail transport transport-docker-archive encrypt-layers
	@echo "[OK] encrypt: all tests passed"

encrypt-jwe: setup
	$(call encrypt,enc-jwe,jwe,--encryption-key jwe:$(KEYS)/enc.pub)

encrypt-pkcs7: setup
	$(call encrypt,enc-pkcs7,pkcs7,--encryption-key pkcs7:$(KEYS)/enc.crt)

# pkcs11 recipients take the plain public key: the build side needs no HSM.
# ocicrypt still requires a PKCS#11 configuration to encrypt; "internal" is
# its built-in default. SoftHSM2 2.6 only unwraps RSA-OAEP with SHA-1, so the
# wrap uses SHA-1; a real HSM keeps the SHA-256 default. The hash is recorded
# in the image, so the node needs no such setting.
encrypt-pkcs11 encrypt-dual: export OCICRYPT_CONFIG := internal
encrypt-pkcs11 encrypt-dual: export OCICRYPT_OAEP_HASHALG := sha1

encrypt-pkcs11: setup
	$(call encrypt,enc-pkcs11,pkcs11,--encryption-key pkcs11:$(KEYS)/enc.pub)

# One image for both key-file and HSM sites: jwe and pkcs11 recipients of the
# same key pair.
encrypt-dual: setup
	$(call encrypt,enc-dual,jwe pkcs11,--encryption-key jwe:$(KEYS)/enc.pub --encryption-key pkcs11:$(KEYS)/enc.pub)

# Keyprovider recipient: ocicrypt runs the provider command to wrap and
# unwrap the layer key, configured by OCICRYPT_KEYPROVIDER_CONFIG. The KMS
# key ID is the only recipient material in the image.
KEYPROVIDER_CONF := $(BUILD)/keyprovider.json
encrypt-provider: export OCICRYPT_KEYPROVIDER_CONFIG := $(KEYPROVIDER_CONF)

$(KEYPROVIDER_CONF): Makefile
	$(call kp-conf,$@,poc,kms,$(KMS))

# Round trip through the provider, then a KMS outage at build time: skopeo
# must fail rather than push an image, encrypted or not.
encrypt-provider: setup provider $(KEYPROVIDER_CONF)
	$(call encrypt,enc-provider,provider.poc,--encryption-key provider:poc:$(KMS_KEY))
	@skopeo copy -q $(TLS) --decryption-key provider:poc $(call REF,enc-provider) $(call REF,dec-provider)
	@want=$$(skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -c .rootfs.diff_ids); \
	have=$$(skopeo inspect --config --tls-verify=false $(call REF,dec-provider) | jq -c .rootfs.diff_ids); \
	[ "$$have" = "$$want" ] || { echo "[FAIL] dec-provider diff_ids differ from plaintext"; exit 1; }; \
	echo "[OK] dec-provider matches plaintext layers"
	@if skopeo copy -q $(TLS) --encryption-key provider:poc:absent \
		$(call REF,plain) $(call REF,enc-provider-nokms) 2>$(BUILD)/provider-nokms.err; then \
		echo "[FAIL] encrypted with an unavailable KMS key"; exit 1; fi
	@grep -q 'KMS unavailable' $(BUILD)/provider-nokms.err || \
		{ echo "[FAIL] unexpected error: $$(cat $(BUILD)/provider-nokms.err)"; exit 1; }
	@if skopeo inspect --raw --tls-verify=false $(call REF,enc-provider-nokms) >/dev/null 2>&1; then \
		echo "[FAIL] an image was pushed despite the KMS outage"; exit 1; fi
	@echo "[OK] KMS unavailable at encryption: skopeo fails, nothing pushed"

# Post-quantum wrap through the pq keyprovider. The build side holds only the
# public key: PQ_BUILD has a copy of the .pub file and nothing else. The node
# side holds the private key; PQ_WRONG holds another key pair with the same ID.
PQ_BUILD := $(BUILD)/pq-build
PQ_WRONG := $(BUILD)/pq-wrong
PQ_CONF := $(BUILD)/pq
encrypt-pq: export OCICRYPT_KEYPROVIDER_CONFIG := $(PQ_CONF)/build.json

$(PQ_CONF)/%.json: Makefile
	$(call kp-conf,$@,pq,pq,$(if $(filter build,$*),$(PQ_BUILD),$(if $(filter wrong,$*),$(PQ_WRONG),$(PQ))))

encrypt-pq: setup provider $(PQ_CONF)/build.json $(PQ_CONF)/node.json $(PQ_CONF)/wrong.json
	@mkdir -p $(PQ_BUILD)
	@install -m 644 $(PQ)/$(PQ_KEY).pub $(PQ_BUILD)/$(PQ_KEY).pub
	@$(PROVIDER) keygen $(PQ_WRONG) $(PQ_KEY)
	$(call encrypt,enc-pq,provider.pq,--encryption-key provider:pq:$(PQ_KEY))
	@OCICRYPT_KEYPROVIDER_CONFIG=$(PQ_CONF)/node.json skopeo copy -q $(TLS) --decryption-key provider:pq \
		$(call REF,enc-pq) $(call REF,dec-pq)
	@want=$$(skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -c .rootfs.diff_ids); \
	have=$$(skopeo inspect --config --tls-verify=false $(call REF,dec-pq) | jq -c .rootfs.diff_ids); \
	[ "$$have" = "$$want" ] || { echo "[FAIL] dec-pq diff_ids differ from plaintext"; exit 1; }; \
	echo "[OK] dec-pq matches plaintext layers, encrypted with the public key only"
	@if OCICRYPT_KEYPROVIDER_CONFIG=$(PQ_CONF)/wrong.json skopeo copy -q $(TLS) --decryption-key provider:pq \
		$(call REF,enc-pq) $(call REF,dec-pq-wrong) 2>$(BUILD)/pq-wrong.err; then \
		echo "[FAIL] enc-pq decrypted with the wrong X-Wing key"; exit 1; fi
	@grep -q 'message authentication failed' $(BUILD)/pq-wrong.err || \
		{ echo "[FAIL] unexpected error: $$(cat $(BUILD)/pq-wrong.err)"; exit 1; }
	@echo "[OK] enc-pq: wrong X-Wing key rejected, HPKE authentication fails"
	@if env -u OCICRYPT_KEYPROVIDER_CONFIG skopeo copy -q $(TLS) --decryption-key $(KEYS)/enc.key \
		$(call REF,enc-pq) $(call REF,dec-pq-rsa) 2>$(BUILD)/pq-rsa.err; then \
		echo "[FAIL] enc-pq decrypted with the RSA key"; exit 1; fi
	@grep -q 'missing private key' $(BUILD)/pq-rsa.err || \
		{ echo "[FAIL] unexpected error: $$(cat $(BUILD)/pq-rsa.err)"; exit 1; }
	@echo "[OK] enc-pq: the RSA key cannot decrypt it"
	@echo "FINDING: a jwe recipient next to pq voids the post-quantum protection:"
	@echo "         the RSA key alone, without any provider, decrypts the image:"
	$(call encrypt,enc-pq-jwe,jwe provider.pq,--encryption-key jwe:$(KEYS)/enc.pub --encryption-key provider:pq:$(PQ_KEY))
	@env -u OCICRYPT_KEYPROVIDER_CONFIG skopeo copy -q $(TLS) --decryption-key $(KEYS)/enc.key \
		$(call REF,enc-pq-jwe) $(call REF,dec-pq-jwe)
	@echo "[OK] enc-pq-jwe decrypted with enc.key only"

multi-recipient: setup
	$(call encrypt,enc-multi,jwe,--encryption-key jwe:$(KEYS)/enc.pub --encryption-key jwe:$(KEYS)/alt.pub)
	@for k in enc alt; do \
		skopeo copy -q $(TLS) --decryption-key $(KEYS)/$$k.key $(call REF,enc-multi) $(call REF,dec-multi-$$k); \
		echo "[OK] enc-multi decrypts with $$k.key"; \
	done

# Decrypted layers must be identical to the plaintext ones: compare the
# uncompressed layer digests (diff_ids) from the image configs.
# pkcs7 unwrap needs the certificate next to the private key.
decrypt: encrypt-jwe encrypt-pkcs7
	@skopeo copy -q $(TLS) --decryption-key $(KEYS)/enc.key $(call REF,enc-jwe) $(call REF,dec-jwe)
	@skopeo copy -q $(TLS) --decryption-key $(KEYS)/enc.key --decryption-key $(KEYS)/enc.crt \
		$(call REF,enc-pkcs7) $(call REF,dec-pkcs7)
	@want=$$(skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -c .rootfs.diff_ids); \
	for t in dec-jwe dec-pkcs7; do \
		have=$$(skopeo inspect --config --tls-verify=false $(call REF,$$t) | jq -c .rootfs.diff_ids); \
		[ "$$have" = "$$want" ] || { echo "[FAIL] $$t diff_ids differ from plaintext"; exit 1; }; \
		echo "[OK] $$t matches plaintext layers"; \
	done

# Wrong key: skopeo fails. No key: skopeo copies the image still encrypted,
# which is the documented behaviour, so assert the copy stayed encrypted.
decrypt-expect-fail: encrypt-jwe
	@if skopeo copy -q $(TLS) --decryption-key $(KEYS)/wrong.key \
		$(call REF,enc-jwe) $(call REF,dec-wrong) 2>/dev/null; then \
		echo "[FAIL] decrypted with the wrong key"; exit 1; fi
	@echo "[OK] wrong key rejected"
	@skopeo copy -q $(TLS) $(call REF,enc-jwe) $(call REF,copy-nokey)
	@$(ASSERT) $(call REF,copy-nokey) jwe >/dev/null
	@echo "[OK] copy without key stays encrypted"

# Disconnected hand-off: registry -> oci-archive -> another repository.
# The manifest digest must survive, or signatures over it are lost.
transport: encrypt-jwe
	@mkdir -p $(BUILD)
	@rm -f $(BUILD)/enc-jwe.oci.tar
	@skopeo copy -q --src-tls-verify=false $(call REF,enc-jwe) oci-archive:$(BUILD)/enc-jwe.oci.tar:enc-jwe
	@skopeo copy -q --dest-tls-verify=false oci-archive:$(BUILD)/enc-jwe.oci.tar:enc-jwe \
		docker://$(REGISTRY)/transported:enc-jwe
	@a=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,enc-jwe)); \
	b=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' docker://$(REGISTRY)/transported:enc-jwe); \
	[ "$$a" = "$$b" ] || { echo "[FAIL] digest changed in transport: $$a -> $$b"; exit 1; }; \
	echo "[OK] oci-archive transport keeps digest $$a"
	@$(ASSERT) docker://$(REGISTRY)/transported:enc-jwe jwe

# docker-archive has no place for encrypted media types or annotations.
transport-docker-archive: encrypt-jwe
	@mkdir -p $(BUILD)
	@rm -f $(BUILD)/enc-jwe.docker.tar
	@if skopeo copy -q --src-tls-verify=false $(call REF,enc-jwe) \
		docker-archive:$(BUILD)/enc-jwe.docker.tar:enc-jwe 2>$(BUILD)/docker-archive.err; then \
		echo "[FAIL] docker-archive accepted an encrypted image"; exit 1; fi
	@echo "[OK] docker-archive refused: $$(sed 's/.*msg="//; s/"$$//' $(BUILD)/docker-archive.err)"

# Two-layer product image, app/Dockerfile: the pinned public alpine base plus
# one product layer. Built and pushed with docker once; the push keeps the
# base layer as the same blob as alpine:plain.
app-plain: setup
	@skopeo inspect --tls-verify=false $(call REF,app-plain) >/dev/null 2>&1 || { \
		docker build -q --provenance=false --sbom=false -t $(REGISTRY)/$(REPO):app-plain app >/dev/null; \
		docker push -q $(REGISTRY)/$(REPO):app-plain >/dev/null; \
		echo "OK: product image at $(REGISTRY)/$(REPO):app-plain"; }

# Both ways: every layer encrypted, or only the product layer, the last one,
# with --encrypt-layer -1. A base layer that is public anyway gains nothing
# from encryption and costs registry dedup and a decryption on every pull.
encrypt-layers: app-plain
	$(call encrypt,app-enc-all,jwe,--encryption-key jwe:$(KEYS)/enc.pub,app-plain)
	@m=$$(skopeo inspect --raw --tls-verify=false $(call REF,app-enc-top) 2>/dev/null || true); \
	[ -n "$$m" ] || skopeo copy -q $(TLS) --encryption-key jwe:$(KEYS)/enc.pub --encrypt-layer -1 \
		$(call REF,app-plain) $(call REF,app-enc-top)
	@[ "$$(skopeo inspect --raw --tls-verify=false $(call REF,app-enc-all) | jq '.layers | length')" = 2 ] || \
		{ echo "[FAIL] app-enc-all: expected 2 layers"; exit 1; }
	@m=$$(skopeo inspect --raw --tls-verify=false $(call REF,app-enc-top)); \
	base=$$(skopeo inspect --raw --tls-verify=false $(call REF,plain) | jq -r '.layers[0].digest'); \
	[ "$$(jq '.layers | length' <<<"$$m")" = 2 ] || { echo "[FAIL] app-enc-top: expected 2 layers"; exit 1; }; \
	jq -e '.layers[1].mediaType | endswith("+encrypted")' <<<"$$m" >/dev/null && \
	jq -e '.layers[1].annotations["org.opencontainers.image.enc.keys.jwe"] != null' <<<"$$m" >/dev/null || \
		{ echo "[FAIL] app-enc-top: product layer not encrypted"; exit 1; }; \
	jq -e '.layers[0].mediaType | endswith("+encrypted") | not' <<<"$$m" >/dev/null || \
		{ echo "[FAIL] app-enc-top: base layer encrypted"; exit 1; }; \
	[ "$$(jq -r '.layers[0].digest' <<<"$$m")" = "$$base" ] || \
		{ echo "[FAIL] app-enc-top: base layer is not the public alpine blob"; exit 1; }; \
	echo "[OK] app-enc-top: product layer encrypted, base layer is the public alpine blob $$base"
	@want=$$(skopeo inspect --config --tls-verify=false $(call REF,app-plain) | jq -c .rootfs.diff_ids); \
	for t in app-enc-all app-enc-top; do \
		skopeo copy -q $(TLS) --decryption-key $(KEYS)/enc.key $(call REF,$$t) $(call REF,dec-$$t); \
		have=$$(skopeo inspect --config --tls-verify=false $(call REF,dec-$$t) | jq -c .rootfs.diff_ids); \
		[ "$$have" = "$$want" ] || { echo "[FAIL] dec-$$t differs from app-plain"; exit 1; }; \
		echo "[OK] $$t decrypts to the product image layers"; \
	done
