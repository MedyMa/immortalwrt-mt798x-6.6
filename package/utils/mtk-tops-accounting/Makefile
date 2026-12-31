# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=mtk-tops-accounting
PKG_VERSION:=0.2
PKG_RELEASE:=9
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/mtk-tops-accounting
  SECTION:=net
  CATEGORY:=Network
  TITLE:=MediaTek TOPS accounting coverage status
  DEPENDS:=+libjson-c
endef

define Package/mtk-tops-accounting/description
  Read bounded software status for the MT7988 TOPS/PPE conntrack accounting
  path. Supplies coverage metadata to traffic applications without adding
  TOPS event counters to WAN or connection byte totals.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/status.c $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra \
		-o $(PKG_BUILD_DIR)/mtk-tops-status $(PKG_BUILD_DIR)/status.c $(TARGET_LDFLAGS) -ljson-c
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra -DMTK_USAGE_ONLY \
		-o $(PKG_BUILD_DIR)/mtk-npu-usage $(PKG_BUILD_DIR)/status.c $(TARGET_LDFLAGS)
endef

define Package/mtk-tops-accounting/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mtk-tops-status $(1)/usr/bin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mtk-npu-usage $(1)/usr/bin/
endef

$(eval $(call BuildPackage,mtk-tops-accounting))
