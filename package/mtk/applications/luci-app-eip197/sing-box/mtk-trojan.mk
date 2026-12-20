# SPDX-License-Identifier: GPL-2.0-only
# Only enable audited cores. The patch uses internal Go TLS layouts, so a
# clean patch alone is not proof of compatibility. Builders may opt in an
# additional tested release by exact version, never by range or wildcard.
MTK_TROJAN_RELEASE := $(or $(filter 1.14.9 1.14.10,$(PKG_VERSION)),$(strip $(MTK_TROJAN_VERIFIED_VERSION)))
PKG_PREPARED_DEPENDS += MTK_TROJAN_ENABLED MTK_TROJAN_WS_RX MTK_TROJAN_GRPC_RX
MTK_TROJAN_ENABLED :=
# Defer the error to the actual build, so metadata, clean and feed
# enumeration still work. Check at compile as well for reused source trees.
ifneq ($(PKG_VERSION),$(or $(MTK_TROJAN_RELEASE),unsupported))
define MTK/TrojanUnsupported
	@echo "MTK Trojan: unaudited sing-box $(PKG_VERSION). Review the TLS ABI before updating the verified version." >&2; exit 1
endef
Hooks/Prepare/Pre += MTK/TrojanUnsupported
Hooks/Compile/Pre += MTK/TrojanUnsupported
else
MTK_TROJAN_ENABLED := y

# Capture both paths now, before the feed includes other makefiles.
MTK_TROJAN_MK := $(lastword $(MAKEFILE_LIST))
MTK_TROJAN_DIFF := $(MTK_TROJAN_MK:.mk=.patch)
PKG_FILE_DEPENDS += $(MTK_TROJAN_MK) $(MTK_TROJAN_DIFF)

# Preflight the complete patch after the feed has applied its own changes.
MTK_TROJAN_PATCH = LC_ALL=C patch -d "$(PKG_BUILD_DIR)" -p1 -F0 -f
define MTK/TrojanPrepare
	if ! $(MTK_TROJAN_PATCH) --dry-run < "$(MTK_TROJAN_DIFF)" > "$(PKG_BUILD_DIR)/.mtk-trojan-check" || \
	   grep -Fq '(offset ' "$(PKG_BUILD_DIR)/.mtk-trojan-check"; then \
		cat "$(PKG_BUILD_DIR)/.mtk-trojan-check" >&2; exit 1; \
	fi
	$(MTK_TROJAN_PATCH) < "$(MTK_TROJAN_DIFF)"
endef
Hooks/Prepare/Post += MTK/TrojanPrepare

# Explicit build experiments only. The default binary has neither reader.
MTK_TROJAN_RX_TAGS = $(if $(filter y,$(MTK_TROJAN_WS_RX)),mtk_trojan_ws_rx) $(if $(filter y,$(MTK_TROJAN_GRPC_RX)),mtk_trojan_grpc_rx)
MTK_TROJAN_TAG_LIST = $(subst $(comma), ,$(GO_PKG_TAGS))

# The feed sets its feature list after package.mk. Preserve those features.
define MTK/TrojanFlags
	$(eval GO_PKG_TAGS:=$(subst $(space),$(comma),$(sort $(MTK_TROJAN_TAG_LIST) $(MTK_TROJAN_RX_TAGS) with_utls badlinkname tfogo_checklinkname0)))
	$(if $(or $(filter-out y n,$(MTK_TROJAN_WS_RX) $(MTK_TROJAN_GRPC_RX)),$(word 2,$(MTK_TROJAN_WS_RX)),$(word 2,$(MTK_TROJAN_GRPC_RX))),$(error MTK Trojan: transport options require y or n))
	$(if $(filter-out $(MTK_TROJAN_TAG_LIST),$(MTK_TROJAN_RX_TAGS)),$(error MTK Trojan: forced GO_PKG_TAGS hid a transport opt-in))
	$(if $(filter-out $(MTK_TROJAN_RX_TAGS),$(filter mtk_trojan_ws_rx mtk_trojan_grpc_rx,$(MTK_TROJAN_TAG_LIST))),$(error MTK Trojan: transport tags need explicit package opt-in))
	$(if $(filter mtk_trojan_ws_rx mtk_trojan_grpc_rx,$(MTK_TROJAN_TAG_LIST)),$(if $(filter-out 1.14.10,$(PKG_VERSION)),$(error MTK Trojan: transport RX requires sing-box 1.14.10)))
	$(if $(and $(filter mtk_trojan_grpc_rx,$(MTK_TROJAN_TAG_LIST)),$(filter with_grpc,$(MTK_TROJAN_TAG_LIST))),$(error MTK Trojan: transport RX requires gRPC Lite))
	$(eval GO_PKG_LDFLAGS+=-checklinkname=0)
endef
Hooks/Compile/Pre += MTK/TrojanFlags

# A stale binary with an unrequested reader must also fail the build.
define MTK/TrojanCheckRX
	@if LC_ALL=C grep -aFq '$(2)' "$(GO_PKG_BUILD_BIN_DIR)/sing-box"; then \
		test "$(filter $(1),$(MTK_TROJAN_TAG_LIST))" = "$(1)"; \
	else \
		test -z "$(filter $(1),$(MTK_TROJAN_TAG_LIST))"; \
	fi || { echo "MTK Trojan: sing-box $(PKG_VERSION) tag mismatch: $(1)" >&2; exit 1; }
endef

# An apparently successful build with stub tags must not ship.
define MTK/TrojanVerify
	LC_ALL=C grep -aFq '/var/run/mtk-trojan-tx' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" && \
	LC_ALL=C grep -aFq 'Trojan kTLS TX active' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" && \
	LC_ALL=C grep -aFq 'Trojan kTLS RX active' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" || \
	{ echo "MTK Trojan: sing-box $(PKG_VERSION) missing acceleration markers" >&2; exit 1; }
	$(call MTK/TrojanCheckRX,mtk_trojan_ws_rx,MTK-WS-RX/1)
	$(call MTK/TrojanCheckRX,mtk_trojan_grpc_rx,MTK-GRPCLite-RX/1)
	@echo "MTK Trojan: verified sing-box $(PKG_VERSION) ($(BUILD_VARIANT))"
endef
Hooks/Compile/Post += MTK/TrojanVerify

endif
