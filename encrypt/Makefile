# Image encryption with skopeo and ocicrypt: encrypt, inspect, decrypt,
# negative cases, re-encryption, transport and a release as one OCI layout,
# encryption on promotion, and what an encrypted image reveals without the
# key. All images live in the shared local registry.

include ../common.mk

.PHONY: all check-tools setup test encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 \
	encrypt-dual encrypt-next encrypt-provider encrypt-pq multi-recipient decrypt decrypt-expect-fail transport transport-docker-archive \
	app-plain encrypt-layers layers-plain many-keys many-recipients \
	chart-artifact chart-image artifacts jwe-recipient scan rewrap layout promote

all:
	@echo "targets: test setup encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 encrypt-dual"
	@echo "         encrypt-next encrypt-provider encrypt-pq multi-recipient decrypt"
	@echo "         decrypt-expect-fail transport transport-docker-archive"
	@echo "         app-plain encrypt-layers layers-plain many-keys many-recipients"
	@echo "         chart-artifact chart-image artifacts jwe-recipient scan rewrap layout promote"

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

test: setup encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 encrypt-dual encrypt-next encrypt-provider encrypt-pq \
	multi-recipient jwe-recipient decrypt \
	decrypt-expect-fail transport transport-docker-archive encrypt-layers \
	many-recipients artifacts scan rewrap layout promote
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
encrypt-pkcs11 encrypt-dual encrypt-next: export OCICRYPT_CONFIG := internal
encrypt-pkcs11 encrypt-dual encrypt-next: export OCICRYPT_OAEP_HASHALG := sha1

encrypt-pkcs11: setup
	$(call encrypt,enc-pkcs11,pkcs11,--encryption-key pkcs11:$(KEYS)/enc.pub)

# One image for both key-file and HSM sites: jwe and pkcs11 recipients of the
# same key pair.
encrypt-dual: setup
	$(call encrypt,enc-dual,jwe pkcs11,--encryption-key jwe:$(KEYS)/enc.pub --encryption-key pkcs11:$(KEYS)/enc.pub)

# The release of the next key period, encrypted to its image key.
encrypt-next: setup
	$(call encrypt,enc-next,pkcs11,--encryption-key pkcs11:$(KEYS)/next.pub)

# Keyprovider recipient: ocicrypt runs the provider command to wrap and
# unwrap the layer key, configured by OCICRYPT_KEYPROVIDER_CONFIG. The KMS
# key ID is the only recipient material in the image.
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

# The jwe annotation is a JWE in general JSON serialization, one recipient
# entry per public key.
jwe-recipient: multi-recipient
	@echo "FINDING: a jwe recipient entry does not identify its key:"
	@skopeo inspect --raw --tls-verify=false $(call REF,enc-multi) | \
		jq -r '.layers[0].annotations["org.opencontainers.image.enc.keys.jwe"] | @base64d | fromjson' > $(BUILD)/jwe.json
	@r=$$(jq -c '[.recipients[].header]' $(BUILD)/jwe.json); p=$$(jq -r '.protected | @base64d' $(BUILD)/jwe.json); \
	[ "$$r" = '[{"alg":"RSA-OAEP"},{"alg":"RSA-OAEP"}]' ] && [ "$$p" = '{"enc":"A256GCM"}' ] && \
	jq -e '.unprotected == null and (.recipients | all(has("header") and (keys - ["header", "encrypted_key"] == [])))' \
		$(BUILD)/jwe.json >/dev/null || { echo "[FAIL] jwe recipients: $$r, protected $$p"; exit 1; }; \
	n=$$(jq '.recipients[0].encrypted_key | length * 3 / 4 | floor' $(BUILD)/jwe.json); \
	echo "[OK] enc-multi: recipient headers $$r, protected $$p, no kid; a $$n-byte wrapped key, RSA $$((n * 8))"

# Vulnerability scanning without the key. trivy builds the package inventory
# that vulnerability matching runs on; the inventory alone needs no
# vulnerability database, which changes daily. The cache starts empty.
TRIVY_IMAGE := docker.io/aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
TRIVY_CACHE := $(BUILD)/trivy
TRIVY = docker run --rm --network host --user "$$(id -u):$$(id -g)" -v $(TRIVY_CACHE):/cache $(TRIVY_IMAGE) \
	image --cache-dir /cache --insecure --quiet --format cyclonedx $(REGISTRY)/$(REPO):$(1)
TRIVY_PKGS := [.components[] | select(.type == "library") | .name] | sort | join(",")
scan: encrypt-jwe encrypt-layers
	@rm -rf $(TRIVY_CACHE)
	@mkdir -p $(TRIVY_CACHE)
	@echo "FINDING: trivy cannot analyse an encrypted layer, the scan fails:"
	@for t in enc-jwe app-enc-top; do \
		if $(call TRIVY,$$t) >/dev/null 2>$(BUILD)/trivy.err; then echo "[FAIL] trivy scanned $$t"; exit 1; fi; \
		grep -q 'failed to extract the archive' $(BUILD)/trivy.err || { cat $(BUILD)/trivy.err; exit 1; }; \
		echo "[OK] trivy on $$t: fails, failed to extract the archive"; \
	done
	@plain=$$($(call TRIVY,plain) 2>/dev/null | jq -r '$(TRIVY_PKGS)'); \
	[ -n "$$plain" ] || { echo "[FAIL] no packages in the plaintext image"; exit 1; }; \
	echo "FINDING: after a scan of the plaintext image, trivy reports its packages for the encrypted"; \
	echo "         one: its layer cache is keyed by the diff IDs of the unencrypted image config:"; \
	enc=$$($(call TRIVY,enc-jwe) 2>$(BUILD)/trivy.err | jq -r '$(TRIVY_PKGS)') || { cat $(BUILD)/trivy.err; exit 1; }; \
	[ "$$enc" = "$$plain" ] || { echo "[FAIL] enc-jwe after plain: '$$enc'"; exit 1; }; \
	echo "[OK] trivy on enc-jwe after plain: exit 0, the $$(tr ',' '\n' <<<"$$plain" | wc -l) alpine packages of the plaintext image"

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
# The manifest digest must survive, or references by digest break.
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

# Recipients are fixed at encryption. skopeo cannot add a recipient to an
# encrypted image, so changing recipients means decrypt and re-encrypt: a new
# layer key, new layer blobs and a new digest. (ocicrypt itself can re-wrap in
# place, through containerd tooling; that also changes the digest, since the
# wrapped keys are manifest annotations.)
rewrap: decrypt
	@echo "FINDING: skopeo cannot add a recipient to an encrypted image:"
	@if skopeo copy -q $(TLS) --decryption-key $(KEYS)/enc.key --encryption-key jwe:$(KEYS)/alt.pub \
		$(call REF,enc-jwe) $(call REF,enc-rewrap-inplace) 2>$(BUILD)/rewrap.err; then \
		echo "[FAIL] skopeo re-wrapped in place"; exit 1; fi
	@grep -q 'cannot be specified together' $(BUILD)/rewrap.err || { cat $(BUILD)/rewrap.err; exit 1; }
	@echo "[OK] in-place re-wrap refused: $$(sed 's/.*msg="//; s/"$$//' $(BUILD)/rewrap.err)"
	$(call encrypt,enc-rewrap,jwe,--encryption-key jwe:$(KEYS)/enc.pub --encryption-key jwe:$(KEYS)/alt.pub,dec-jwe)
	@a=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,enc-jwe)); \
	b=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,enc-rewrap)); \
	la=$$(skopeo inspect --raw --tls-verify=false $(call REF,enc-jwe) | jq -c '[.layers[].digest]'); \
	lb=$$(skopeo inspect --raw --tls-verify=false $(call REF,enc-rewrap) | jq -c '[.layers[].digest]'); \
	[ -n "$$a" ] && [ -n "$$b" ] && [ "$$a" != "$$b" ] || { echo "[FAIL] new recipients kept the digest"; exit 1; }; \
	[ "$$la" != "$$lb" ] || { echo "[FAIL] re-encryption kept the layer blobs"; exit 1; }; \
	echo "[OK] new recipients: new layer blobs, digest $$a -> $$b"

# Disconnected hand-off of a release: several encrypted images in one OCI
# layout, archived with tar and loaded into another repository, as a site
# would: skopeo reads each image from the tar by name, while writing to an
# oci-archive replaces it. skopeo warns about the compression of encrypted
# blobs; the warnings go to layout.err.
LAYOUT := $(BUILD)/layout
SITE := $(REGISTRY)/site/$(REPO)
LAYOUT_IMAGES := enc-jwe enc-pkcs7 app-enc-all app-enc-top
LAYOUT_COPY := skopeo copy -q --multi-arch all --src-tls-verify=false --dest-tls-verify=false

layout: encrypt-jwe encrypt-pkcs7 encrypt-layers
	@rm -rf $(LAYOUT)
	@mkdir -p $(LAYOUT)
	@echo "FINDING: every copy to an oci-archive destination replaces the archive:"
	@for t in enc-jwe app-enc-all; do \
		$(LAYOUT_COPY) $(call REF,$$t) oci-archive:$(LAYOUT)/two.tar:$$t 2>>$(LAYOUT)/layout.err || { cat $(LAYOUT)/layout.err; exit 1; }; done
	@n=$$(tar -xOf $(LAYOUT)/two.tar index.json | jq -r '[.manifests[].annotations["org.opencontainers.image.ref.name"]] | join(",")'); \
	[ "$$n" = app-enc-all ] || { echo "[FAIL] oci-archive holds $$n"; exit 1; }; \
	echo "[OK] oci-archive after two writes holds only app-enc-all"
	@for t in $(LAYOUT_IMAGES); do \
		$(LAYOUT_COPY) $(call REF,$$t) oci:$(LAYOUT)/release:$$t 2>>$(LAYOUT)/layout.err || { cat $(LAYOUT)/layout.err; exit 1; }; done
	@tar -C $(LAYOUT)/release -cf $(LAYOUT)/release.tar .
	@for t in $(LAYOUT_IMAGES); do \
		$(LAYOUT_COPY) oci-archive:$(LAYOUT)/release.tar:$$t docker://$(SITE):$$t 2>>$(LAYOUT)/layout.err || { cat $(LAYOUT)/layout.err; exit 1; }; done
	@for t in $(LAYOUT_IMAGES); do \
		a=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,$$t)); \
		b=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' docker://$(SITE):$$t); \
		[ -n "$$a" ] && [ "$$a" = "$$b" ] || { echo "[FAIL] $$t digest changed: $$a -> $$b"; exit 1; }; \
	done
	@echo "[OK] $(words $(LAYOUT_IMAGES)) encrypted images in one layout, loaded from the tar: digests kept"
	@for t in $(LAYOUT_IMAGES); do \
		case $$t in app-*) p=app-plain ;; *) p=plain ;; esac; \
		$(LAYOUT_COPY) --decryption-key $(KEYS)/enc.key --decryption-key $(KEYS)/enc.crt docker://$(SITE):$$t \
			docker://$(REGISTRY)/site/dec:$$t 2>>$(LAYOUT)/layout.err || { cat $(LAYOUT)/layout.err; exit 1; }; \
		have=$$(skopeo inspect --raw --tls-verify=false docker://$(REGISTRY)/site/dec:$$t | jq -c '[.layers[].digest]'); \
		want=$$(skopeo inspect --raw --tls-verify=false $(call REF,$$p) | jq -c '[.layers[].digest]'); \
		[ "$$have" = "$$want" ] || { echo "[FAIL] $$t decrypts to other blobs than $$p"; exit 1; }; \
	done
	@echo "[OK] every restored image decrypts to the exact plaintext layer blobs"
	@echo "FINDING: each encrypted copy of a layer is a blob of its own, and the config names its plaintext:"
	@base=$$(skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -r '.rootfs.diff_ids[0]'); \
	n=$$(for t in $(LAYOUT_IMAGES); do \
		paste <(skopeo inspect --config oci:$(LAYOUT)/release:$$t | jq -r '.rootfs.diff_ids[]') \
			<(skopeo inspect --raw oci:$(LAYOUT)/release:$$t | jq -r '.layers[].digest'); \
		done | awk -v b="$$base" '$$1 == b {print $$2}' | sort -u); \
	pub=$$(skopeo inspect --raw --tls-verify=false $(call REF,plain) | jq -r '.layers[0].digest'); \
	[ "$$(wc -l <<<"$$n")" = $(words $(LAYOUT_IMAGES)) ] && [ "$$(grep -c "$$pub" <<<"$$n")" = 1 ] || \
		{ echo "[FAIL] alpine layer blobs: $$n"; exit 1; }; \
	echo "[OK] the alpine layer is stored $(words $(LAYOUT_IMAGES)) times, encrypted in 3 images and plaintext in" \
		"app-enc-top; every config names its diff ID $${base:0:19}..."

# Promotion: the plaintext build output is copied into the release
# repository and encrypted on the way, for the KMS key of the keyprovider;
# then exported as an oci-archive and imported at the site. target/ runs the
# site copy.
BUILD_REPO := $(REGISTRY)/build/$(REPO)
RELEASE_REPO := $(REGISTRY)/release/$(REPO)
SITE_RELEASE := $(REGISTRY)/site/release
promote: export OCICRYPT_KEYPROVIDER_CONFIG := $(KEYPROVIDER_CONF)
promote: encrypt-provider
	@skopeo inspect --tls-verify=false docker://$(BUILD_REPO):plain >/dev/null 2>&1 || \
		skopeo copy -q $(TLS) $(call REF,plain) docker://$(BUILD_REPO):plain
	@$(ASSERT) docker://$(RELEASE_REPO):flow provider.poc >/dev/null 2>&1 || \
		skopeo copy -q $(TLS) --encryption-key provider:poc:$(KMS_KEY) \
			docker://$(BUILD_REPO):plain docker://$(RELEASE_REPO):flow
	@$(ASSERT) docker://$(RELEASE_REPO):flow provider.poc
	@rm -f $(BUILD)/release.tar
	@skopeo copy -q --src-tls-verify=false docker://$(RELEASE_REPO):flow oci-archive:$(BUILD)/release.tar:flow \
		2>$(BUILD)/promote.err || { cat $(BUILD)/promote.err; exit 1; }
	@skopeo copy -q --dest-tls-verify=false oci-archive:$(BUILD)/release.tar:flow docker://$(SITE_RELEASE):flow \
		2>>$(BUILD)/promote.err || { cat $(BUILD)/promote.err; exit 1; }
	@skopeo copy -q $(TLS) --decryption-key provider:poc docker://$(SITE_RELEASE):flow docker://$(REGISTRY)/site/dec:flow \
		2>>$(BUILD)/promote.err || { cat $(BUILD)/promote.err; exit 1; }
	@a=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' docker://$(RELEASE_REPO):flow); \
	b=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' docker://$(SITE_RELEASE):flow); \
	p=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' docker://$(BUILD_REPO):plain); \
	[ -n "$$a" ] && [ "$$a" = "$$b" ] && [ "$$a" != "$$p" ] || { echo "[FAIL] release $$a, site $$b, build $$p"; exit 1; }; \
	want=$$(skopeo inspect --config --tls-verify=false docker://$(BUILD_REPO):plain | jq -c .rootfs.diff_ids); \
	have=$$(skopeo inspect --config --tls-verify=false docker://$(REGISTRY)/site/dec:flow | jq -c .rootfs.diff_ids); \
	[ "$$have" = "$$want" ] || { echo "[FAIL] site copy decrypts to other layers"; exit 1; }; \
	echo "[OK] release encrypted on promotion, $${a:0:19}...; exported and imported with the digest kept," \
		"decrypts to the build layers"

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

# Ten-layer image for the many-recipient cases, built and pushed once.
layers-plain: setup
	@skopeo inspect --tls-verify=false $(call REF,layers-plain) >/dev/null 2>&1 || { \
		docker build -q --provenance=false --sbom=false -t $(REGISTRY)/$(REPO):layers-plain layers >/dev/null; \
		docker push -q $(REGISTRY)/$(REPO):layers-plain >/dev/null; \
		echo "OK: ten-layer image at $(REGISTRY)/$(REPO):layers-plain"; }

# 99 further RSA 3072 public keys, standing in for other recipients.
MANY := $(KEYS)/many
many-keys: keys
	@[ "$$(ls $(MANY)/*.pub 2>/dev/null | wc -l)" = 99 ] || { \
		mkdir -p -m 700 $(MANY); \
		for i in $$(seq -w 1 99); do [ -f $(MANY)/r$$i.pub ] || { \
			openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out $(MANY)/r$$i.key 2>/dev/null; \
			openssl pkey -in $(MANY)/r$$i.key -pubout -out $(MANY)/r$$i.pub; }; done; \
		echo "OK: 99 recipient keys in $(MANY)"; }

# enc-many-1: one recipient. enc-many-100: 99 other recipients and enc.pub
# last, the worst case for unwrapping, which tries recipients in order.
# Past the 4 MiB manifest limit the push fails and nothing is stored.
MANY_KEYS = $(foreach k,$(sort $(wildcard $(MANY)/*.pub)),--encryption-key jwe:$(k)) --encryption-key jwe:$(KEYS)/enc.pub
many-recipients: layers-plain many-keys
	$(call encrypt,enc-many-1,jwe,--encryption-key jwe:$(KEYS)/enc.pub,layers-plain)
	$(call encrypt,enc-many-100,jwe,$(MANY_KEYS),layers-plain)
	@echo "FINDING: the recipient count of every layer is readable without any key:"
	@m=$$(skopeo inspect --raw --tls-verify=false $(call REF,enc-many-100)); \
	n=$$(jq -r '[.layers[].annotations["org.opencontainers.image.enc.keys.jwe"] | @base64d | fromjson | .recipients | length] | unique | join(",")' <<<"$$m"); \
	[ "$$n" = 100 ] || { echo "[FAIL] enc-many-100: recipient counts $$n"; exit 1; }; \
	one=$$(skopeo inspect --raw --tls-verify=false $(call REF,enc-many-1) | wc -c); \
	all=$$(wc -c <<<"$$m"); layers=$$(jq '.layers | length' <<<"$$m"); \
	echo "[OK] enc-many-100: 100 recipients on each of $$layers layers, manifest $$all bytes," \
		"$$(( (all - one) / 99 / layers )) bytes per recipient and layer"
	@want=$$(skopeo inspect --config --tls-verify=false $(call REF,layers-plain) | jq -c .rootfs.diff_ids); \
	for t in enc-many-1 enc-many-100; do \
		s=$$(date +%s%N); \
		skopeo copy -q $(TLS) --decryption-key $(KEYS)/enc.key $(call REF,$$t) $(call REF,dec-$$t); \
		ms=$$(( ($$(date +%s%N) - s) / 1000000 )); \
		have=$$(skopeo inspect --config --tls-verify=false $(call REF,dec-$$t) | jq -c .rootfs.diff_ids); \
		[ "$$have" = "$$want" ] || { echo "[FAIL] dec-$$t differs from layers-plain"; exit 1; }; \
		echo "[OK] $$t decrypts, $$ms ms (measured, not asserted)"; \
	done
	@echo "FINDING: past the 4 MiB manifest limit, registry:3 refuses the push:"
	@mkdir -p $(BUILD)
	@rm -rf $(BUILD)/many-over
	@skopeo copy -q --src-tls-verify=false $$(for i in $$(seq 450); do echo --encryption-key jwe:$(KEYS)/enc.pub; done) \
		$(call REF,layers-plain) oci:$(BUILD)/many-over:over
	@size=$$(skopeo inspect --raw oci:$(BUILD)/many-over:over | wc -c); \
	[ "$$size" -gt 4194304 ] || { echo "[FAIL] enc-many-over manifest only $$size bytes"; exit 1; }; \
	since=$$(date -u +%Y-%m-%dT%H:%M:%SZ); \
	if skopeo copy -q --dest-tls-verify=false oci:$(BUILD)/many-over:over $(call REF,enc-many-over) \
		2>$(BUILD)/many-over.err; then echo "[FAIL] a manifest over 4 MiB was accepted"; exit 1; fi; \
	grep -q 'manifest invalid' $(BUILD)/many-over.err || \
		{ echo "[FAIL] unexpected error: $$(cat $(BUILD)/many-over.err)"; exit 1; }; \
	docker logs --since "$$since" $(REGISTRY_NAME) 2>&1 | grep -q 'request body too large' || \
		{ echo "[FAIL] registry log does not show the body size limit"; exit 1; }; \
	if skopeo inspect --raw --tls-verify=false $(call REF,enc-many-over) >/dev/null 2>&1; then \
		echo "[FAIL] enc-many-over was stored"; exit 1; fi; \
	echo "[OK] 450 recipients on 10 layers, manifest $$size bytes: push refused, request body too large"
	@rm -rf $(BUILD)/many-over

# A minimal Helm chart from chart/, pushed as an OCI artifact with Helm's own
# media types, once.
CHART_DIR := $(BUILD)/chart
CHART_TGZ := $(CHART_DIR)/poc-chart-0.1.0.tgz
CHART_REF := docker://$(REGISTRY)/charts/poc-chart
CHART_LAYER := application/vnd.cncf.helm.chart.content.v1.tar+gzip

$(CHART_TGZ): chart/Chart.yaml chart/templates/configmap.yaml
	@mkdir -p $(CHART_DIR)
	@helm package chart -d $(CHART_DIR) >/dev/null

chart-artifact: setup $(CHART_TGZ)
	@skopeo inspect --raw --tls-verify=false $(CHART_REF):0.1.0 >/dev/null 2>&1 || { \
		helm push $(CHART_TGZ) oci://$(REGISTRY)/charts --plain-http >/dev/null 2>&1 || \
			{ echo "[FAIL] helm push"; exit 1; }; \
		echo "OK: Helm chart at $(REGISTRY)/charts/poc-chart:0.1.0"; }

# The work-around: the packaged chart as the only layer of a scratch image.
chart-image: setup $(CHART_TGZ)
	@skopeo inspect --tls-verify=false $(call REF,chart-plain) >/dev/null 2>&1 || { \
		printf 'FROM scratch\nCOPY poc-chart-0.1.0.tgz /chart/\n' | \
			docker build -q --provenance=false --sbom=false -t $(REGISTRY)/$(REPO):chart-plain \
			-f - $(CHART_DIR) >/dev/null; \
		docker push -q $(REGISTRY)/$(REPO):chart-plain >/dev/null; \
		echo "OK: chart in an image layer at $(REGISTRY)/$(REPO):chart-plain"; }

# skopeo copies the chart artifact but encrypts only image layer media types.
# Wrapped in an image layer the chart encrypts, but Helm consumes only its own
# media types, so the operator decrypts and extracts it before use.
artifacts: chart-artifact chart-image
	@skopeo copy -q $(TLS) $(CHART_REF):0.1.0 $(CHART_REF):copy
	@a=sha256:$$(skopeo inspect --raw --tls-verify=false $(CHART_REF):0.1.0 | sha256sum | cut -d' ' -f1); \
	b=sha256:$$(skopeo inspect --raw --tls-verify=false $(CHART_REF):copy | sha256sum | cut -d' ' -f1); \
	[ "$$a" = "$$b" ] || { echo "[FAIL] chart copy changed the digest"; exit 1; }; \
	echo "[OK] skopeo copies the Helm chart artifact unchanged, $$a"
	@echo "FINDING: skopeo cannot encrypt a Helm chart; only image layer media types encrypt:"
	@if skopeo copy -q $(TLS) --encryption-key jwe:$(KEYS)/enc.pub \
		$(CHART_REF):0.1.0 $(CHART_REF):enc 2>$(BUILD)/chart-enc.err; then \
		echo "[FAIL] the Helm chart was encrypted"; exit 1; fi
	@grep -q 'no counterpart for mediatype: "$(CHART_LAYER)' $(BUILD)/chart-enc.err || \
		{ echo "[FAIL] unexpected error: $$(cat $(BUILD)/chart-enc.err)"; exit 1; }
	@if skopeo inspect --raw --tls-verify=false $(CHART_REF):enc >/dev/null 2>&1; then \
		echo "[FAIL] an encrypted chart was stored"; exit 1; fi
	@echo "[OK] chart encryption refused: no counterpart for mediatype $(CHART_LAYER), nothing stored"
	$(call encrypt,chart-enc,jwe,--encryption-key jwe:$(KEYS)/enc.pub,chart-plain)
	@echo "FINDING: Helm cannot pull the chart wrapped in an image, so decryption is a separate step:"
	@d=$$(skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,chart-enc)); \
	if helm pull oci://$(REGISTRY)/$(REPO)@$$d --plain-http -d $(BUILD) 2>$(BUILD)/chart-pull.err; then \
		echo "[FAIL] helm pulled the encrypted chart image"; exit 1; fi; \
	grep -q 'minimum number of descriptors' $(BUILD)/chart-pull.err || \
		{ echo "[FAIL] unexpected error: $$(cat $(BUILD)/chart-pull.err)"; exit 1; }; \
	echo "[OK] helm pull of chart-enc refused: not a Helm chart manifest"
	@rm -rf $(BUILD)/chart-dec
	@mkdir -p $(BUILD)/chart-dec
	@skopeo copy -q --src-tls-verify=false --decryption-key $(KEYS)/enc.key \
		$(call REF,chart-enc) dir:$(BUILD)/chart-dec/image
	@l=$$(jq -r '.layers[0].digest | sub("sha256:"; "")' $(BUILD)/chart-dec/image/manifest.json); \
	tar -xzf $(BUILD)/chart-dec/image/$$l -C $(BUILD)/chart-dec; \
	helm template $(BUILD)/chart-dec/chart/poc-chart-0.1.0.tgz | grep -q 'content: poc-chart-content' || \
		{ echo "[FAIL] decrypted chart does not render"; exit 1; }; \
	echo "[OK] chart-enc decrypted with skopeo and extracted; helm template renders it"
	@rm -rf $(BUILD)/chart-dec
