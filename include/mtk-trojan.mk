# SPDX-License-Identifier: GPL-2.0-only
# Apply after the external feed patches. Refuse conflicting changes.
PKG_FILE_DEPENDS += $(INCLUDE_DIR)/mtk-trojan.mk $(INCLUDE_DIR)/mtk-trojan.patch

define MTK/TrojanPrepare
	patch -d "$(PKG_BUILD_DIR)" -p1 -F0 -f < "$(INCLUDE_DIR)/mtk-trojan.patch"
endef
Hooks/Prepare/Post += MTK/TrojanPrepare

# The feed sets its feature list after package.mk. Preserve those features.
define MTK/TrojanFlags
	$(eval GO_PKG_TAGS:=$(subst $(space),$(comma),$(sort $(subst $(comma), ,$(GO_PKG_TAGS)) with_utls badlinkname tfogo_checklinkname0)))
	$(eval GO_PKG_LDFLAGS+=-checklinkname=0)
endef
Hooks/Compile/Pre += MTK/TrojanFlags
