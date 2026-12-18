# SPDX-License-Identifier: GPL-2.0-only
# Only enable audited cores. The patch uses internal Go TLS layouts, so a
# clean patch alone is not proof of compatibility. Builders may opt in an
# additional tested release by exact version, never by range or wildcard.
MTK_TROJAN_RELEASE := $(or $(filter 1.14.9 1.14.10,$(PKG_VERSION)),$(strip $(MTK_TROJAN_VERIFIED_VERSION)))
PKG_PREPARED_DEPENDS += MTK_TROJAN_ENABLED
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

PKG_FILE_DEPENDS += $(INCLUDE_DIR)/mtk-trojan.mk $(INCLUDE_DIR)/mtk-trojan.patch

# Preflight the complete patch after the feed has applied its own changes.
MTK_TROJAN_PATCH = LC_ALL=C patch -d "$(PKG_BUILD_DIR)" -p1 -F0 -f
define MTK/TrojanPrepare
	if ! $(MTK_TROJAN_PATCH) --dry-run < "$(INCLUDE_DIR)/mtk-trojan.patch" > "$(PKG_BUILD_DIR)/.mtk-trojan-check" || \
	   grep -Fq '(offset ' "$(PKG_BUILD_DIR)/.mtk-trojan-check"; then \
		cat "$(PKG_BUILD_DIR)/.mtk-trojan-check" >&2; exit 1; \
	fi
	$(MTK_TROJAN_PATCH) < "$(INCLUDE_DIR)/mtk-trojan.patch"
endef
Hooks/Prepare/Post += MTK/TrojanPrepare

# The feed sets its feature list after package.mk. Preserve those features.
define MTK/TrojanFlags
	$(eval GO_PKG_TAGS:=$(subst $(space),$(comma),$(sort $(subst $(comma), ,$(GO_PKG_TAGS)) with_utls badlinkname tfogo_checklinkname0)))
	$(eval GO_PKG_LDFLAGS+=-checklinkname=0)
endef
Hooks/Compile/Pre += MTK/TrojanFlags

# An apparently successful build with stub tags must not ship.
define MTK/TrojanVerify
	LC_ALL=C grep -aFq '/var/run/mtk-trojan-tx' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" && \
	LC_ALL=C grep -aFq 'Trojan kTLS TX active' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" && \
	LC_ALL=C grep -aFq 'Trojan kTLS RX active' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" || \
	{ echo "MTK Trojan: sing-box $(PKG_VERSION) missing acceleration markers" >&2; exit 1; }
	@echo "MTK Trojan: verified sing-box $(PKG_VERSION) ($(BUILD_VARIANT))"
endef
Hooks/Compile/Post += MTK/TrojanVerify

endif
