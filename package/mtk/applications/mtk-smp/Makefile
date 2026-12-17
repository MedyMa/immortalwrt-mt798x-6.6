#
# This is free software, licensed under the GNU General Public License v2.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=mtk-smp
PKG_RELEASE:=4
PKG_FILE_DEPENDS:=$(CURDIR)/files/
PKG_LICENSE:=GPL-2.0

include $(INCLUDE_DIR)/package.mk

define Package/mtk-smp
  SECTION:=MTK Properties
  CATEGORY:=MTK Properties
  TITLE:=Setup mtk smp settings
  DEPENDS:=+ethtool
  SUBMENU:=Applications
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -Wall -Wextra \
		-o $(PKG_BUILD_DIR)/eth2-lldp ./files/lldp-rx.c $(TARGET_LDFLAGS)
endef

define Package/mtk-smp/install
	$(INSTALL_DIR) $(1)/sbin
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/smp.sh $(1)/sbin/
	$(INSTALL_BIN) ./files/mtk_smp.init $(1)/etc/init.d/mtk_smp
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/eth2-lldp $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/lldp.init $(1)/etc/init.d/eth2-lldp
endef

$(eval $(call BuildPackage,mtk-smp))
