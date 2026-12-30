# SPDX-License-Identifier: GPL-3.0-or-later
MTK_MI_DIR := $(dir $(lastword $(MAKEFILE_LIST)))
MTK_MI_PROFILE := $(filter y,$(CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4) $(CONFIG_TARGET_mediatek_filogic_a73_DEVICE_bananapi_bpi-r4))
PKG_CONFIG_DEPENDS += CONFIG_PACKAGE_luci-app-eip197 CONFIG_PACKAGE_luci-app-openclash
PKG_PREPARED_DEPENDS += CONFIG_PACKAGE_luci-app-eip197 CONFIG_PACKAGE_luci-app-openclash
ifeq ($(firstword $(MTK_MI_PROFILE)):$(CONFIG_PACKAGE_luci-app-openclash):$(CONFIG_PACKAGE_luci-app-eip197),y:y:y)
# Keep following the feed. Only patch an audited source tree.
ifeq ($(PKG_SOURCE_VERSION):$(PKG_MIRROR_HASH),v1.19.35:bf9a766e66e21297be413bae8a5118e93ecc15dd3ee97b5939c5b33a7fbbbae7)
PKG_FILE_DEPENDS += $(MTK_MI_DIR)
# Preserve searchable markers for the LuCI capability probe.
UPX_HOST_MK :=
define MTK/MihomoPrepare
	patch -d "$(PKG_BUILD_DIR)" -p1 -F0 -f < "$(MTK_MI_DIR)patches/100-mtk-eip197.patch"
endef
define MTK/MihomoModules
	cd "$(PKG_BUILD_DIR)" && $(GO_BIN_PATH) $(GO_PKG_BUILD_VARS) sh "$(MTK_MI_DIR)files/prepare.sh" "$(MTK_MI_DIR)files/mtk_linux.go"
endef
define MTK/MihomoVerify
	LC_ALL=C grep -aFq '/var/run/mtk-mihomo-mode' "$(PKG_BUILD_DIR)/.upx/mihomo"
	LC_ALL=C grep -aFq '/var/run/mtk-mihomo-stats' "$(PKG_BUILD_DIR)/.upx/mihomo"
endef
Hooks/Prepare/Post += MTK/MihomoPrepare
Hooks/Configure/Pre += MTK/MihomoModules
Hooks/Install/Post += MTK/MihomoVerify
else
  $(warning Unverified Mihomo $(PKG_VERSION), using upstream core without EIP-197)
endif
endif
