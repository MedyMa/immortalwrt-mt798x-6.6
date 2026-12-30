# SPDX-License-Identifier: GPL-2.0-only
# Keep the prepare stamp distinct when switching to or from an accelerated build.
PKG_PREPARED_DEPENDS += MTK_XRAY
MTK_XRAY :=
MTK_XRAY_R4 := $(filter y,$(CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4) $(CONFIG_TARGET_mediatek_filogic_a73_DEVICE_bananapi_bpi-r4))
ifeq ($(firstword $(MTK_XRAY_R4)):$(CONFIG_PACKAGE_luci-app-passwall):$(CONFIG_PACKAGE_luci-app-eip197),y:y:y)
include $(TOPDIR)/include/mtk-eip-go.mk
# Match the source archive as well as the feed release before altering flags.
ifeq ($(PKG_HASH),afc60fed6a42fe60e9206ebf29a3137a84367ab7df68c9e99dee5acbd8e9152f)
MTK_XRAY := $(filter 26.12.22-1,$(PKG_VERSION)-$(PKG_RELEASE))
else ifeq ($(PKG_HASH),d5a47bed1b85e1cdfe3cb2f88a02e2db7144f0f8bee541d20b84fafa8fdf6c8d)
MTK_XRAY := $(filter 26.11.9-2 26.11.9-6 26.11.9-7,$(PKG_VERSION)-$(PKG_RELEASE))
endif
# Cronet requires cgo and an external linker. Preserve the feed's selected features.
ifneq ($(MTK_GO_VERIFIED):$(filter y,$(CONFIG_XRAY_CORE_NAIVE)),y:)
MTK_XRAY :=
endif
ifeq ($(MTK_XRAY),)
$(warning Xray EIP-197 disabled for $(PKG_VERSION)-$(PKG_RELEASE) (Naive=$(CONFIG_XRAY_CORE_NAIVE)); using the original package)
else
MTK_XRAY_DIR := $(TOPDIR)/scripts/mtk-xray
MTK_SHARED := $(TOPDIR)/package/mtk/applications/luci-app-eip197/mihomo/files
PKG_FILE_DEPENDS += $(MTK_XRAY_DIR) $(MTK_SHARED)
PKG_BUILD_DEPENDS := $(patsubst golang/host,$(MTK_GO_HOST),$(PKG_BUILD_DEPENDS))
MTK_XRAY_HELLO := $(filter 26.11.9-6 26.11.9-7,$(MTK_XRAY))
ifeq ($(MTK_XRAY),26.12.22-1)
PKG_RELEASE:=2
MTK_XRAY_MANIFEST:=26.12.22.sha256
MTK_XRAY_PATCH:=26.12.22.patch
else
MTK_XRAY_MANIFEST:=sources.sha256 $(if $(MTK_XRAY_HELLO),26.11.9-6,$(MTK_XRAY)).sha256
MTK_XRAY_PATCH:=mtk-xray.patch
ifneq ($(MTK_XRAY_HELLO),)
PKG_RELEASE:=$(if $(filter 26.11.9-7,$(MTK_XRAY)),8,7)
# LuCI checks the executable for both policy and statistics markers.
UPX_HOST_MK:=
else
PKG_RELEASE:=3
endif

endif

define MTK/XrayPrepare
	cd "$(PKG_BUILD_DIR)" && sha256sum -c $(addprefix $(MTK_XRAY_DIR)/,$(MTK_XRAY_MANIFEST))
	LC_ALL=C patch -d "$(PKG_BUILD_DIR)" -p1 -f -F0 < "$(MTK_XRAY_DIR)/$(MTK_XRAY_PATCH)"
	$(if $(MTK_XRAY_HELLO),LC_ALL=C patch -d "$(PKG_BUILD_DIR)" -p1 -f -F0 < "$(MTK_XRAY_DIR)/helloworld-overlay.patch")
endef
Hooks/Prepare/Post += MTK/XrayPrepare

define MTK/Xray
	$(eval GO_PKG_TARGET_VARS+= CGO_ENABLED=0)
	$(eval GO_PKG_DEFAULT_LDFLAGS:=-s -w -linkmode internal)
	$(eval GO_PKG_ENABLE_PIE:=)
	$(if $(MTK_XRAY_HELLO),\
		$(if $(filter eip93,$(GO_GCM_OVERLAY)),,$(error Unexpected helloworld Xray overlay)),\
		$(eval GO_PKG_INSTALL_ARGS+= -overlay=$(PKG_BUILD_DIR)/mtk-overlay.json))
	cd "$(PKG_BUILD_DIR)" && $(GO_BIN_PATH) $(GO_PKG_BUILD_VARS) sh "$(MTK_XRAY_DIR)/prepare.sh" "$(MTK_SHARED)"
endef
Hooks/Compile/Pre += MTK/Xray

define MTK/XrayVerify
	LC_ALL=C grep -aFq '/var/run/mtk-xray-mode' "$(GO_PKG_BUILD_BIN_DIR)/main"
	LC_ALL=C grep -aFq '/var/run/mtk-xray-stats' "$(GO_PKG_BUILD_BIN_DIR)/main"
endef
Hooks/Compile/Post += MTK/XrayVerify
endif
endif
