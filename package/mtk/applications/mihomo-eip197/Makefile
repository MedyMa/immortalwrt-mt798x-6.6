# SPDX-License-Identifier: GPL-3.0-or-later
include $(TOPDIR)/rules.mk

PKG_NAME:=mihomo-eip197
PKG_VERSION:=1.19.35
PKG_RELEASE:=1
PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/MetaCubeX/mihomo/tar.gz/refs/tags/v$(PKG_VERSION)?
PKG_HASH:=e12ba99db5c0d551c32d1701e86e06827942c2e87e675570cdcffacc08fa5647
# The stock feed also builds mihomo at this version, from a different archive.
PKG_UNPACK = $(TAR) -xzf $(DL_DIR)/$(PKG_SOURCE) --strip-components=1 -C $(PKG_BUILD_DIR)
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_FILE_DEPENDS:=$(CURDIR)/files
GO_PKG:=github.com/metacubex/mihomo
GO_PKG_BUILD_PKG:=$(GO_PKG)
GO_PKG_TAGS:=with_gvisor
GO_PKG_LDFLAGS_X:=$(GO_PKG)/constant.Version=v$(PKG_VERSION)-mtk$(PKG_RELEASE)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

# This core uses the pure Go network stack and the Linux arm64 ABI.
GO_PKG_TARGET_VARS+= CGO_ENABLED=0
GO_PKG_DEFAULT_LDFLAGS:=-s -w -linkmode internal
GO_PKG_ENABLE_PIE:=

define Package/mihomo-eip197
  SECTION:=net
  CATEGORY:=Network
  TITLE:=OpenClash Meta core with MT7988 EIP-197 support
  URL:=https://github.com/MetaCubeX/mihomo
  DEPENDS:=@TARGET_mediatek_filogic_a73_DEVICE_bananapi_bpi-r4 @aarch64 +luci-app-openclash +luci-app-eip197 +ca-bundle +kmod-tls
endef

define Build/Compile
	cd "$(PKG_BUILD_DIR)" && $(GO_BIN_PATH) $(GO_PKG_BUILD_VARS) sh "$(CURDIR)/files/prepare.sh" "$(CURDIR)/files/mtk_linux.go"
	$(call GoPackage/Build/Compile)
	LC_ALL=C grep -aFq '/var/run/mtk-mihomo-mode' "$(GO_PKG_BUILD_BIN_DIR)/mihomo"
	LC_ALL=C grep -aFq '/var/run/mtk-mihomo-stats' "$(GO_PKG_BUILD_BIN_DIR)/mihomo"
endef

define Package/mihomo-eip197/install
	$(INSTALL_DIR) $(1)/etc/openclash/core
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/mihomo $(1)/etc/openclash/core/clash_meta
endef

$(eval $(call BuildPackage,mihomo-eip197))
