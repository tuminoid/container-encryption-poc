# Kyverno admission of encrypted images, in the k8s/ cluster.
#
# Admission verifies the signature over the encrypted digest and never needs
# the decryption key. Only the legacy Cosign signature format passes with a
# private PKI: Kyverno cannot verify Sigstore v0.3 bundles that carry an
# X.509 chain, and with leaf-only bundles it demands signed timestamps
# (ImageValidatingPolicy) or ignores the trusted root (certificate
# attestors, kyverno#17562). The bundle-signed image is therefore asserted
# denied, as a finding.
#
# Included by k8s/Makefile; run with make kyverno-tests.

POLICY := $(BUILD)/kyverno-policy.yaml
# The policy applies only here, so the decryption tests in default stay
# independent of admission.
ADM_NS := admission
ADM := $(KUBECTL) -n $(ADM_NS)
SIGN_DIR := $(BUILD)/sign

.PHONY: kyverno-install kyverno-policy kyverno-signing kyverno-tests

# Server-side apply reconciles the pinned manifest on every run, so a partly
# failed install is repaired; it is a no-op when nothing changed.
kyverno-install: cluster $(KYVERNO_YAML)
	@$(KUBECTL) apply --server-side --force-conflicts -f $(KYVERNO_YAML) >/dev/null
	@$(KUBECTL) -n kyverno rollout status deploy --timeout=300s >/dev/null
	@echo "OK: Kyverno $(KYVERNO_VERSION) running"

kyverno-signing:
	$(MAKE) -C ../sign sign-legacy sign-bundle

# ClusterPolicy verifyImages with the BYO-PKI chain and Kyverno's digest
# defaults: the pods here reference images by digest anyway.
kyverno-policy: kyverno-install kyverno-signing
	@$(KUBECTL) get ns $(ADM_NS) >/dev/null 2>&1 || $(KUBECTL) create ns $(ADM_NS) >/dev/null
	@$(SCRIPTS)/kyverno-policy.sh encrypted-images-signed $(ADM_NS) "$(CLUSTER_REGISTRY)/*" \
		$(SIGN_DIR)/chain.pem pin > $(POLICY)
	@# A finished rollout does not mean the policy webhook answers yet: retry.
	@for i in $$(seq 1 60); do \
		out=$$($(KUBECTL) apply -f $(POLICY) 2>&1) && break; \
		[ $$i = 60 ] && { echo "[FAIL] policy not applied: $$out"; exit 1; }; sleep 2; \
	done
	@out=$$($(KUBECTL) wait --for=condition=Ready cpol/encrypted-images-signed --timeout=120s 2>&1) || \
		{ echo "[FAIL] policy not ready: $$out"; exit 1; }

# $(call admit,name,image,poc-key)  admitted, scheduled, decrypted, Running
# $(call deny,name,image,regex)     rejected at admission with matching reason
define admit
	@NAMESPACE=$(ADM_NS) $(EXPECT) $(1) $(2) $(3) running
endef
define deny
	@$(ADM) delete pod $(1) --ignore-not-found --now >/dev/null
	@if out=$$($(ADM) run $(1) --image $(2) --restart=Never --command -- sleep 3600 2>&1); then \
		echo "[FAIL] $(1) admitted"; exit 1; fi; \
	echo "$$out" | grep -Eq $(3) || { echo "[FAIL] $(1) denied, but not with /$(3)/: $$out"; exit 1; }; \
	echo "[OK] $(1) denied at admission, matched /$(3)/"
endef

kyverno-tests: setup kyverno-policy
	@$(call clear,right)
	$(call admit,adm-encrypted-signed,$(call IMG,enc-jwe),right)
	$(call deny,adm-encrypted-unsigned,$(call IMG,enc-pkcs7),'no signatures found')
	$(call deny,adm-plaintext-unsigned,$(call IMG,plain),'no signatures found')
	@echo "FINDING: a Sigstore bundle signature that cosign verify accepts is not"
	@echo "         seen by Kyverno, so bundle-only images are denied:"
	$(call deny,adm-encrypted-bundle,$(call IMG,enc-bundle),'no signatures found')
	@echo "[OK] kyverno: all tests passed"
