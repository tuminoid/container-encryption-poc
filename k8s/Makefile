# kind cluster whose nodes decrypt encrypted images at pull, with stock
# containerd stream processors and ctd-decoder from imgcrypt.
#
# Workers, selected by the poc-key node label:
#   right     holds the decryption key
#   wrong     holds an unrelated key
#   none      holds no key
#   transfer  holds the key, but pulls through the containerd Transfer Service
#   dedup     holds no key, but already has the plaintext image
#   local     holds the key, explicit use_local_image_pull in a version 3+
#             configuration: the setting a production node needs
#   hsm       holds no key file: the key is in a SoftHSM2 token, the key
#             directory holds only a pkcs11: URI. Runs the derived node image
#             built from hsm/. The next key period's key arrives wrapped
#   provider  holds no key file: a keyprovider command unwraps the layer key
#             with a KMS key, or with an X-Wing post-quantum private key in
#             the provider's own directory, configured at the containerd
#             default path
#   tpm       holds no key file: the key is in a software TPM, delivered
#             wrapped to its storage key, used through tpm2-pkcs11. Runs the
#             derived node image built from tpm/
#
# Keys reach nodes as plain files in /etc/containerd/ocicrypt/keys, the
# runtime default. Here they are bind mounts; on real platforms the node
# configuration mechanism (MachineConfig, KubeadmConfig files, Ignition) writes
# the same file.

include ../common.mk

CLUSTER := encryption-poc
# Built only when missing: bump the revision suffix when hsm/ changes.
HSM_IMAGE := encryption-poc-node-hsm:v1.37.0-r2
HSM_PIN := 1234
IMGCRYPT_VERSION := v2.0.3
NODES := $(BUILD)/nodes
EXPECT := ./expect-pod.sh
# The helper scripts read the context too: never the current one.
export KUBE_CONTEXT := kind-$(CLUSTER)
KUBECTL := kubectl --context $(KUBE_CONTEXT)
NOKEY_ERR := 'missing private key|none of the private keys could be used|wrong diff id "sha256:e3b0c442'
# containerd reports any decryption failure as this mismatch at times, see
# decrypt-tests: the alternative in every pullfail regex of a failing key
EMPTY_DIFF := wrong diff id "sha256:e3b0c442

# Images are referenced by digest, the stable reference to an encrypted image.
digest = $(shell skopeo inspect --tls-verify=false --format '{{.Digest}}' $(call REF,$(1)))
IMG = $(CLUSTER_REGISTRY)/$(REPO)@$(call digest,$(1))
# Chain ID of the plaintext base layer: its diff ID.
CHAIN = $(shell skopeo inspect --config --tls-verify=false $(call REF,plain) | jq -r '.rootfs.diff_ids[0]')
# $(call clear,poc-key): drop POC images and their plaintext snapshots from a
# node, so the next encrypted pull must decrypt.
clear = ./clear-node.sh $(1) $(CLUSTER_REGISTRY) $(CHAIN)
PROVIDER_NODE = $(shell $(KUBECTL) get node -l poc-key=provider -o jsonpath='{.items[0].metadata.name}')
HSM_NODE = $(shell $(KUBECTL) get node -l poc-key=hsm -o jsonpath='{.items[0].metadata.name}')
TPM_NODE = $(shell $(KUBECTL) get node -l poc-key=tpm -o jsonpath='{.items[0].metadata.name}')

.PHONY: all check-tools setup images ctd-decoder hsm-image tpm-image node-files cluster \
	transfer-node local-node hsm-node tpm-node test decrypt-tests cached-image \
	plaintext-at-rest hsm-tests key-period-tests provider-tests pq-tests tpm-tests clean

all:
	@echo "targets: test setup decrypt-tests cached-image plaintext-at-rest hsm-tests"
	@echo "         key-period-tests provider-tests pq-tests tpm-tests clean"

check-tools: check-base
	$(call require,go,https://go.dev/doc/install)
	$(call require,git,sudo apt install git)
	$(call require,gcc,sudo apt install gcc)
	$(call require,kind,go install sigs.k8s.io/kind@v0.33.0)
	$(call require,kubectl,https://kubernetes.io/docs/tasks/tools/)
	@[ "$$(sysctl -n fs.inotify.max_user_instances)" -ge 512 ] || { \
		echo "error: fs.inotify.max_user_instances too low for a multi-node kind cluster."; \
		echo "  Fix: sudo sysctl fs.inotify.max_user_instances=1024"; \
		echo "  See: https://kind.sigs.k8s.io/docs/user/known-issues/#pod-errors-due-to-too-many-open-files"; \
		exit 1; }

images:
	$(MAKE) -C ../encrypt encrypt-jwe encrypt-pkcs7 encrypt-pkcs11 encrypt-dual encrypt-next \
		encrypt-provider encrypt-pq encrypt-layers many-recipients

$(CTD_DECODER):
	@mkdir -p $(BUILD)
	@test -d $(BUILD)/imgcrypt || git clone -q --depth 1 -b $(IMGCRYPT_VERSION) \
		https://github.com/containerd/imgcrypt $(BUILD)/imgcrypt 2>/dev/null
	cd $(BUILD)/imgcrypt/cmd && CGO_ENABLED=1 go build -o $(CTD_DECODER) ./ctd-decoder/
	@echo "OK: built ctd-decoder $(IMGCRYPT_VERSION)"

ctd-decoder: $(CTD_DECODER)

hsm-image:
	@docker image inspect $(HSM_IMAGE) >/dev/null 2>&1 || { \
		docker build -q --build-arg NODE_IMAGE=$(NODE_IMAGE) -t $(HSM_IMAGE) hsm >/dev/null; \
		echo "OK: built $(HSM_IMAGE)"; }

tpm-image:
	@docker image inspect $(TPM_IMAGE) >/dev/null 2>&1 || { \
		docker build -q --build-arg NODE_IMAGE=$(NODE_IMAGE) -t $(TPM_IMAGE) -f tpm/Dockerfile . >/dev/null; \
		echo "OK: built $(TPM_IMAGE)"; }

# Per-node key directories and registry host config. The pkcs7 recipient
# needs the certificate next to the private key. The hsm node gets the
# PKCS#11 key file: a URI naming the token, the key and the module. The
# provider node gets an empty key directory, its own copy of the KMS key, the
# X-Wing private key in a provider directory, and the keyprovider
# configuration with node paths. The X-Wing key cannot go into the standard
# key directory: ocicrypt rejects the unknown key type there.
node-files: keys provider
	@mkdir -p $(NODES)/right $(NODES)/wrong $(NODES)/none $(NODES)/hsm $(NODES)/tpm \
		$(NODES)/provider $(NODES)/provider-kms $(NODES)/provider-pq
	@install -m 600 $(KMS)/$(KMS_KEY).key $(NODES)/provider-kms/$(KMS_KEY).key
	@install -m 600 $(PQ)/$(PQ_KEY).key $(NODES)/provider-pq/$(PQ_KEY).key
	@jq -n --arg p /usr/local/bin/poc-keyprovider --arg l /var/log/poc-keyprovider.log \
		'def kp(m; d): {"cmd": {"path": $$p, "args": [m, d, $$l]}}; {"key-providers": {"poc": kp("kms"; "/etc/poc-kms"), "pq": kp("pq"; "/etc/poc-pq")}}' \
		> $(NODES)/provider.json
	@{ echo 'pkcs11:'; \
	echo '  uri: pkcs11:token=poc;object=enc;type=private?module-name=softhsm2&pin-value=$(HSM_PIN)'; \
	} > $(NODES)/hsm/enc.yaml
	@{ echo 'pkcs11:'; \
	echo '  uri: pkcs11:token=poc;object=next;type=private?module-name=tpm2_pkcs11&pin-value=$(HSM_PIN)'; \
	} > $(NODES)/tpm/next.yaml
	@install -m 600 $(KEYS)/enc.key $(NODES)/right/enc.key
	@install -m 644 $(KEYS)/enc.crt $(NODES)/right/enc.crt
	@install -m 600 $(KEYS)/wrong.key $(NODES)/wrong/wrong.key
	@mkdir -p "$(BUILD)/certs.d/$(CLUSTER_REGISTRY)"
	@{ echo '[host."http://$(CLUSTER_REGISTRY)"]'; echo '  capabilities = ["pull", "resolve"]'; } \
		> "$(BUILD)/certs.d/$(CLUSTER_REGISTRY)/hosts.toml"

$(BUILD)/kind.yaml: Makefile
	@mkdir -p $(BUILD)
	@{ \
	echo 'kind: Cluster'; \
	echo 'apiVersion: kind.x-k8s.io/v1alpha4'; \
	echo 'containerdConfigPatches:'; \
	echo '- |-'; \
	echo '  [plugins."io.containerd.grpc.v1.cri".registry]'; \
	echo '    config_path = "/etc/containerd/certs.d"'; \
	echo 'nodes:'; \
	echo '- role: control-plane'; \
	echo '  image: $(NODE_IMAGE)'; \
	for k in right wrong none transfer dedup local hsm provider tpm; do \
		d=$$k; [ $$k = transfer ] || [ $$k = local ] && d=right; [ $$k = dedup ] && d=none; \
		echo '- role: worker'; \
		i='$(NODE_IMAGE)'; [ $$k != hsm ] || i='$(HSM_IMAGE)'; [ $$k != tpm ] || i='$(TPM_IMAGE)'; echo "  image: $$i"; \
		echo "  labels: {poc-key: $$k}"; \
		echo '  extraMounts:'; \
		echo "  - {hostPath: $(CTD_DECODER), containerPath: /usr/local/bin/ctd-decoder, readOnly: true}"; \
		echo "  - {hostPath: $(NODES)/$$d, containerPath: /etc/containerd/ocicrypt/keys, readOnly: true}"; \
		echo "  - {hostPath: $(BUILD)/certs.d, containerPath: /etc/containerd/certs.d, readOnly: true}"; \
		[ $$k != provider ] || { \
		echo "  - {hostPath: $(PROVIDER), containerPath: /usr/local/bin/poc-keyprovider, readOnly: true}"; \
		echo "  - {hostPath: $(NODES)/provider-kms, containerPath: /etc/poc-kms, readOnly: true}"; \
		echo "  - {hostPath: $(NODES)/provider-pq, containerPath: /etc/poc-pq, readOnly: true}"; \
		echo "  - {hostPath: $(NODES)/provider.json, containerPath: /etc/containerd/ocicrypt/ocicrypt_keyprovider.conf, readOnly: true}"; }; \
	done; \
	} > $@

cluster: check-tools registry ctd-decoder hsm-image tpm-image node-files $(BUILD)/kind.yaml
	@kind get clusters 2>/dev/null | grep -qx $(CLUSTER) || \
		kind create cluster --name $(CLUSTER) --config $(BUILD)/kind.yaml
	@[ "$$(docker inspect -f '{{json .NetworkSettings.Networks.kind}}' $(REGISTRY_NAME))" != null ] || \
		docker network connect kind $(REGISTRY_NAME)
	@$(KUBECTL) wait --for=condition=Ready node --all --timeout=180s >/dev/null

# kind sets discard_unpacked_layers = true, which makes containerd fall back
# from the Transfer Service to the local pull path. Undo that on one node to
# exercise the Transfer Service, the containerd default since 2.1.
transfer-node: cluster
	@n=$$($(KUBECTL) get node -l poc-key=transfer -o jsonpath='{.items[0].metadata.name}'); \
	docker exec $$n grep -q 'discard_unpacked_layers = false' /etc/containerd/config.toml || { \
		docker exec $$n sed -i 's/discard_unpacked_layers = true/discard_unpacked_layers = false/' /etc/containerd/config.toml; \
		docker exec $$n systemctl restart containerd; \
		echo "OK: $$n pulls through the Transfer Service"; }

# The configuration a production containerd node needs, independent of kind's
# implicit fallback: migrate the kind version 2 file to the current format,
# keep unpacked layers, and select the local pull path explicitly. In a
# version 2 file use_local_image_pull is silently ignored.
local-node: cluster
	@n=$$($(KUBECTL) get node -l poc-key=local -o jsonpath='{.items[0].metadata.name}'); \
	docker exec $$n grep -q 'use_local_image_pull = true' /etc/containerd/config.toml || { \
		docker exec $$n sh -c 'containerd config migrate 2>/dev/null > /tmp/config.toml && \
			sed -i -e "s/discard_unpacked_layers = true/discard_unpacked_layers = false/" \
				-e "s/use_local_image_pull = false/use_local_image_pull = true/" /tmp/config.toml && \
			cp /tmp/config.toml /etc/containerd/config.toml'; \
		docker exec $$n systemctl restart containerd; \
		echo "OK: $$n pulls locally by explicit configuration"; }; \
	docker exec $$n containerd config dump 2>/dev/null | grep -q 'use_local_image_pull = true' && \
	docker exec $$n containerd config dump 2>/dev/null | grep -q 'discard_unpacked_layers = false' || { \
		echo "[FAIL] $$n: explicit local pull configuration not effective"; exit 1; }

# The site imports the delivered private key into its HSM once; afterwards
# the key exists only in the token. The PIN sits in the node key file. This
# key is RSA 4096, which SoftHSM2 2.6.1 cannot take wrapped, see
# key-period-tests, so it is imported in plaintext.
define hsm-token
	@docker exec $(HSM_NODE) softhsm2-util --show-slots 2>/dev/null | grep -q 'Label: *poc *$$' || { \
		docker exec -i $(HSM_NODE) sh -c 'umask 077; cat > /root/enc.key && \
			softhsm2-util --init-token --free --label poc \
			--pin $(HSM_PIN) --so-pin $(HSM_PIN) >/dev/null && \
			softhsm2-util --import /root/enc.key --token poc --label enc --id 01 \
			--pin $(HSM_PIN) >/dev/null || { softhsm2-util --delete-token --token poc >/dev/null; \
			rm -f /root/enc.key; exit 1; }; rm -f /root/enc.key' < $(KEYS)/enc.key; \
		echo "OK: enc.key imported into the SoftHSM2 token on $(HSM_NODE)"; }
endef

# cluster keeps an existing cluster, so a new HSM_IMAGE needs a new cluster;
# keys and registry images stay.
hsm-node: cluster
	@[ "$$(docker inspect -f '{{.Config.Image}}' $(HSM_NODE))" = $(HSM_IMAGE) ] || { \
		echo "[FAIL] $(HSM_NODE) does not run $(HSM_IMAGE); recreate the cluster: make -C k8s clean test"; \
		exit 1; }
	$(hsm-token)

# The token holds the next period's image key, RSA 3072, delivered wrapped.
tpm-node: cluster
	@[ -n "$(TPM_NODE)" ] && [ "$$(docker inspect -f '{{.Config.Image}}' $(TPM_NODE))" = $(TPM_IMAGE) ] || { \
		echo "[FAIL] no worker runs $(TPM_IMAGE); recreate the cluster: make -C k8s clean test"; exit 1; }
	@./tpm-deliver.sh "docker exec -i $(TPM_NODE) sh" $(TPM_IMAGE) $(HSM_PIN) $(KEYS)/next.key next

setup: images cluster transfer-node local-node hsm-node tpm-node

test: setup decrypt-tests cached-image plaintext-at-rest hsm-tests key-period-tests provider-tests pq-tests \
	tpm-tests
	@echo "[OK] k8s: all tests passed"

# Every positive case runs on a cleared node: containerd skips decryption for
# layers it already has, which would make the case pass without decrypting.
decrypt-tests: setup
	@$(call clear,right)
	@$(EXPECT) jwe-on-right $(call IMG,enc-jwe) right running
	@$(call clear,right)
	@$(EXPECT) pkcs7-on-right $(call IMG,enc-pkcs7) right running
	@echo "FINDING: without a usable key the pull error is either the decoder error"
	@echo "         or a diff ID mismatch on an empty stream (sha256:e3b0c442...):"
	@$(EXPECT) jwe-on-wrong $(call IMG,enc-jwe) wrong pullfail $(NOKEY_ERR)
	@$(EXPECT) jwe-on-none $(call IMG,enc-jwe) none pullfail $(NOKEY_ERR)
	@echo "FINDING: the Transfer Service pull path does not decrypt, though the node has"
	@echo "         the key; the error varies as without a key, or is UnmarshalAny:"
	@$(EXPECT) jwe-on-transfer $(call IMG,enc-jwe) transfer pullfail 'UnmarshalAny|wrong diff id "sha256:e3b0c442'
	@echo "FINDING: explicit use_local_image_pull = true (version 3+ config) decrypts:"
	@$(call clear,local)
	@$(EXPECT) jwe-on-local $(call IMG,enc-jwe) local running
	@n=$$($(KUBECTL) get node -l poc-key=local -o jsonpath='{.items[0].metadata.name}'); \
	pid=$$(docker exec $$n systemctl show -p MainPID --value containerd); \
	if docker exec $$n journalctl --no-pager _PID=$$pid | grep -q 'Falling back to local image pull'; then \
		echo "[FAIL] $$n used the implicit fallback, not the explicit setting"; exit 1; fi; \
	echo "[OK] $$n: local pull by explicit setting, no implicit fallback"
	@echo "Product image, all layers or only the product layer encrypted:"
	@$(call clear,right)
	@$(EXPECT) app-all-on-right $(call IMG,app-enc-all) right running
	@$(call clear,right)
	@$(EXPECT) app-top-on-right $(call IMG,app-enc-top) right running
	@echo "Ten layers, 100 recipients, the node's key last:"
	@$(call clear,right)
	@$(EXPECT) many-100-on-right $(call IMG,enc-many-100) right running
	@$(call clear,none)
	@$(EXPECT) app-top-on-none $(call IMG,app-enc-top) none pullfail $(NOKEY_ERR)
	@echo "FINDING: a node without the key runs the encrypted image when it already"
	@echo "         has the plaintext layers: unpack is skipped by diff ID, no decryption:"
	@$(call clear,dedup)
	@$(EXPECT) plain-on-dedup $(call IMG,plain) dedup running
	@$(EXPECT) jwe-on-dedup $(call IMG,enc-jwe) dedup running

# Decryption happens only at pull. With the key removed from the node, a pod
# using the already pulled image still starts.
cached-image: decrypt-tests
	@$(call clear,right)
	@$(EXPECT) jwe-cache-fill $(call IMG,enc-jwe) right running
	@mv $(NODES)/right/enc.key $(NODES)/right-enc.key.off
	@$(EXPECT) jwe-cached-nokey $(call IMG,enc-jwe) right running '' Never || \
		{ mv $(NODES)/right-enc.key.off $(NODES)/right/enc.key; exit 1; }
	@mv $(NODES)/right-enc.key.off $(NODES)/right/enc.key
	@echo "FINDING: a cached decrypted image runs without the key on the node"

# Unpacked layers are plaintext in the node snapshotter. The snapshot of the
# decrypted base layer is located through a temporary read-only view.
plaintext-at-rest: cached-image
	@n=$$($(KUBECTL) get node -l poc-key=right -o jsonpath='{.items[0].metadata.name}'); \
	docker exec $$n ctr -n k8s.io snapshots rm poc-at-rest >/dev/null 2>&1 || true; \
	docker exec $$n ctr -n k8s.io snapshots view poc-at-rest $(CHAIN) >/dev/null; \
	dir=$$(docker exec $$n ctr -n k8s.io snapshots mounts /mnt poc-at-rest | grep -o '/var/lib/containerd/[^ ]*/fs'); \
	docker exec $$n ctr -n k8s.io snapshots rm poc-at-rest >/dev/null; \
	v=$$(docker exec $$n cat $$dir/etc/alpine-release); \
	[ -n "$$v" ] || { echo "[FAIL] no plaintext found in $$dir"; exit 1; }; \
	echo "FINDING: plaintext on $$n: $$dir/etc/alpine-release = $$v"

# The hsm node decrypts through the HSM only; it has no key file.
hsm-tests: setup
	@$(call clear,hsm)
	@$(EXPECT) pkcs11-on-hsm $(call IMG,enc-pkcs11) hsm running
	@echo "One image for key-file and HSM sites, jwe and pkcs11 recipients:"
	@$(call clear,hsm)
	@$(EXPECT) dual-on-hsm $(call IMG,enc-dual) hsm running
	@$(call clear,right)
	@$(EXPECT) dual-on-right $(call IMG,enc-dual) right running
	@echo "The recipient type is fixed at encryption: a jwe-only image fails on the hsm node:"
	@$(call clear,hsm)
	@$(EXPECT) jwe-on-hsm $(call IMG,enc-jwe) hsm pullfail $(NOKEY_ERR)
	@$(call clear,hsm)
	@docker exec $(HSM_NODE) softhsm2-util --delete-token --token poc >/dev/null
	@$(EXPECT) pkcs11-token-removed $(call IMG,enc-pkcs11) hsm pullfail 'Could not find a pkcs11 key|$(EMPTY_DIFF)' || \
		{ $(MAKE) -s --no-print-directory hsm-node; exit 1; }
	$(hsm-token)
	@echo "FINDING: without the OCICRYPT_CONFIG file a PKCS#11 key file breaks all"
	@echo "         decryption on the node, key files included; the documented"
	@echo "         /etc/ocicrypt-pkcs11.conf is not read:"
	@$(call clear,hsm)
	@install -m 600 $(KEYS)/enc.key $(NODES)/hsm/enc.key
	@docker exec $(HSM_NODE) mv /etc/containerd/ocicrypt/ocicrypt.conf /etc/containerd/ocicrypt/ocicrypt.conf.off
	@restore() { docker exec $(HSM_NODE) mv /etc/containerd/ocicrypt/ocicrypt.conf.off \
		/etc/containerd/ocicrypt/ocicrypt.conf; rm -f $(NODES)/hsm/enc.key; }; \
	docker exec $(HSM_NODE) test -f /etc/ocicrypt-pkcs11.conf || { restore; exit 1; }; \
	$(EXPECT) jwe-hsm-no-config $(call IMG,enc-jwe) hsm pullfail 'No ocicrypt config file was found' || \
		{ restore; exit 1; }; \
	restore

# A new key period on the hsm node: the next image key reaches the token
# wrapped, the node holds both periods' keys, and destroying the old key in
# the token retires the old period's images. Ends with the token as hsm-node
# leaves it.
P11 = docker exec $(HSM_NODE) pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
	--token-label poc --login --pin $(HSM_PIN)
PERIOD_RESET = docker exec $(HSM_NODE) softhsm2-util --delete-token --token poc >/dev/null; \
	rm -f $(NODES)/hsm/next.yaml; $(MAKE) -s --no-print-directory hsm-node
key-period-tests: setup
	@echo "FINDING: SoftHSM2 2.6.1 cannot unwrap a wrapped RSA 4096 key; the next"
	@echo "         period's image key is RSA 3072:"
	@if out=$$(./hsm-deliver.sh $(HSM_NODE) $(HSM_PIN) $(KEYS)/wrong.key wrong 03 2>&1); then \
		echo "[FAIL] wrapped RSA 4096 key accepted"; $(PERIOD_RESET); exit 1; fi; \
	grep -q CKR_GENERAL_ERROR <<<"$$out" || { echo "[FAIL] wrapped RSA 4096 key: $$out"; exit 1; }; \
	echo "[OK] wrapped RSA 4096 key refused, matched /CKR_GENERAL_ERROR/"
	@./hsm-deliver.sh $(HSM_NODE) $(HSM_PIN) $(KEYS)/next.key next 02
	@sed 's/object=enc;/object=next;/' $(NODES)/hsm/enc.yaml > $(NODES)/hsm/next.yaml
	@echo "Both periods' keys on the node, both releases run:"
	@$(call clear,hsm)
	@$(EXPECT) period1-on-hsm $(call IMG,enc-pkcs11) hsm running || { $(PERIOD_RESET); exit 1; }
	@$(call clear,hsm)
	@$(EXPECT) period2-on-hsm $(call IMG,enc-next) hsm running || { $(PERIOD_RESET); exit 1; }
	@echo "The old key destroyed in the token, its URI file left: the old release"
	@echo "no longer pulls, the new one does:"
	@$(P11) --delete-object --type privkey --label enc >/dev/null 2>&1
	@$(call clear,hsm)
	@$(EXPECT) period1-retired $(call IMG,enc-pkcs11) hsm pullfail "Could not find any object with label 'enc'|$(subst ",\",$(EMPTY_DIFF))" || \
		{ $(PERIOD_RESET); exit 1; }
	@$(call clear,hsm)
	@$(EXPECT) period2-after-retire $(call IMG,enc-next) hsm running || { $(PERIOD_RESET); exit 1; }
	@$(PERIOD_RESET)

# The provider node has no key file: ctd-decoder runs the provider command,
# which unwraps the layer key with the KMS key. Removing the node's KMS key
# copy stands for an unreachable KMS.
provider-tests: setup
	@$(call clear,provider)
	@$(EXPECT) provider-on-provider $(call IMG,enc-provider) provider running
	@$(call clear,right)
	@$(EXPECT) provider-on-right $(call IMG,enc-provider) right pullfail $(NOKEY_ERR)
	@echo "With the KMS unreachable the pull fails, with the provider's error or the"
	@echo "empty-stream diff ID mismatch in the pod event:"
	@$(call clear,provider)
	@mv $(NODES)/provider-kms/$(KMS_KEY).key $(NODES)/provider-kms.off
	@$(EXPECT) provider-kms-down $(call IMG,enc-provider) provider pullfail 'KMS unavailable|wrong diff id "sha256:e3b0c442' || \
		{ mv $(NODES)/provider-kms.off $(NODES)/provider-kms/$(KMS_KEY).key; exit 1; }
	@mv $(NODES)/provider-kms.off $(NODES)/provider-kms/$(KMS_KEY).key
	@echo "FINDING: ocicrypt hands the provider every private key file on the node:"
	@$(call clear,provider)
	@install -m 600 $(KEYS)/enc.key $(NODES)/provider/enc.key
	@install -m 600 $(KEYS)/alt.key $(NODES)/provider/alt.key
	@docker exec $(PROVIDER_NODE) sh -c ': > /var/log/poc-keyprovider.log'
	@$(EXPECT) provider-with-key-files $(call IMG,enc-provider) provider running || \
		{ rm -f $(NODES)/provider/enc.key $(NODES)/provider/alt.key; exit 1; }
	@rm -f $(NODES)/provider/enc.key $(NODES)/provider/alt.key
	@log=$$(docker exec $(PROVIDER_NODE) cat /var/log/poc-keyprovider.log); \
	grep -q 'privkeys=2:' <<<"$$log" || { echo "[FAIL] provider did not receive 2 private keys: $$log"; exit 1; }; \
	for k in enc alt; do \
		want=$$(sha256sum $(KEYS)/$$k.key | cut -c1-16); \
		grep -q "sha256:$$want" <<<"$$log" || { echo "[FAIL] provider did not receive $$k.key"; exit 1; }; \
	done; \
	echo "[OK] provider received both key files from the key directory, enc.key and alt.key"

# Post-quantum: the provider node unwraps with its X-Wing private key.
pq-tests: setup
	@$(call clear,provider)
	@$(EXPECT) pq-on-provider $(call IMG,enc-pq) provider running
	@$(call clear,right)
	@$(EXPECT) pq-on-right $(call IMG,enc-pq) right pullfail $(NOKEY_ERR)
	@$(call clear,provider)
	@mv $(NODES)/provider-pq/$(PQ_KEY).key $(NODES)/provider-pq.off
	@$(EXPECT) pq-key-removed $(call IMG,enc-pq) provider pullfail '$(PQ_KEY).key: no such file|wrong diff id "sha256:e3b0c442' || \
		{ mv $(NODES)/provider-pq.off $(NODES)/provider-pq/$(PQ_KEY).key; exit 1; }
	@mv $(NODES)/provider-pq.off $(NODES)/provider-pq/$(PQ_KEY).key
	@echo "FINDING: an X-Wing private key in the standard key directory breaks all"
	@echo "         decryption on the node, jwe key files included:"
	@$(call clear,provider)
	@install -m 600 $(KEYS)/enc.key $(NODES)/provider/enc.key
	@install -m 600 $(PQ)/$(PQ_KEY).key $(NODES)/provider/$(PQ_KEY).key
	@$(EXPECT) jwe-with-pq-key-file $(call IMG,enc-jwe) provider pullfail 'Unknown decryption key type|wrong diff id "sha256:e3b0c442' || \
		{ rm -f $(NODES)/provider/enc.key $(NODES)/provider/$(PQ_KEY).key; exit 1; }
	@rm -f $(NODES)/provider/enc.key $(NODES)/provider/$(PQ_KEY).key

# The tpm node decrypts through the TPM only; it has no key file. Which RSA
# sizes the software TPM takes is asserted: the TPM reports the parameters
# it supports, and a wrapped RSA 4096 key fails at import.
tpm-tests: setup
	@echo "FINDING: the software TPM takes RSA 2048 and 3072, not 4096: enc.key cannot"
	@echo "         be imported; the TPM node holds the next period's RSA 3072 key:"
	@s=$$(for b in 2048 3072 4096; do if docker exec $(TPM_NODE) tpm2_testparms -T tabrmd:bus_type=system rsa$$b \
		>/dev/null 2>&1; then echo "$$b"; fi; done | paste -sd,); \
	[ "$$s" = 2048,3072 ] || { echo "[FAIL] TPM RSA sizes: $$s"; exit 1; }; \
	echo "[OK] TPM RSA sizes by tpm2_testparms: $$s"
	@if out=$$(./tpm-deliver.sh "docker exec -i $(TPM_NODE) sh" $(TPM_IMAGE) $(HSM_PIN) $(KEYS)/wrong.key wrong 2>&1); then \
		echo "[FAIL] wrapped RSA 4096 key imported into the TPM"; exit 1; fi; \
	grep -q 'value is out of range' <<<"$$out" || { echo "[FAIL] wrapped RSA 4096 key: $$out"; exit 1; }; \
	echo "[OK] wrapped RSA 4096 key refused by tpm2_import: value is out of range"
	@$(call clear,tpm)
	@$(EXPECT) pkcs11-on-tpm $(call IMG,enc-next) tpm running
	@$(call clear,tpm)
	@$(EXPECT) jwe-on-tpm $(call IMG,enc-jwe) tpm pullfail $(NOKEY_ERR)

clean:
	-kind delete cluster --name $(CLUSTER)
	-docker rmi $(HSM_IMAGE) $(TPM_IMAGE) >/dev/null 2>&1

