#
# This is free software, licensed under the GNU General Public License v2.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=mtwifi-cfg
PKG_LICENSE:=GPL-2.0+
PKG_VERSION:=1
PKG_RELEASE:=50
PKG_FILE_DEPENDS:=$(CURDIR)/src $(CURDIR)/files
PKG_CONFIG_DEPENDS:=CONFIG_MTK_WIFI7_CFG80211_SUPPORT CONFIG_WIFI_SCRIPTS_UCODE

include $(INCLUDE_DIR)/package.mk

define Package/mtwifi-cfg
  SECTION:=MTK Properties
  CATEGORY:=MTK Properties
  SUBMENU:=Applications
  TITLE:=mtwifi configure scripts for mt798x
  DEPENDS:=+flock +ip +mtwifi-dot1x +wireless-tools +iwinfo +wifi-dats +wifi-scripts +lua-cjson +libuci-lua +luci-lib-nixio +datconf-lua @!PACKAGE_wifi-profile @!MTK_WIFI7_CFG80211_SUPPORT
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=gnu11 -Wall -Wextra \
		-o $(PKG_BUILD_DIR)/mtwifi-links $(PKG_BUILD_DIR)/mtwifi-links.c $(TARGET_LDFLAGS)
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=gnu11 -Wall -Wextra \
		-o $(PKG_BUILD_DIR)/mtwifi-fdb $(PKG_BUILD_DIR)/mtwifi-fdb.c $(TARGET_LDFLAGS)
	$(if $(CONFIG_MTK_WIFI7_CFG80211_SUPPORT),$(error mtwifi-cfg requires the WEXT driver interface))
	$(if $(CONFIG_WIFI_SCRIPTS_UCODE),$(error mtwifi-cfg requires the legacy wifi-scripts layout))
endef

define Package/mtwifi-cfg/install
	$(INSTALL_DIR) $(1)/sbin $(1)/usr/sbin $(1)/usr/lib/lua
	$(INSTALL_DIR) $(1)/lib/netifd/wireless/ $(1)/lib/wifi/

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/94-mtwifi-6ghz-security $(1)/etc/uci-defaults/
	$(INSTALL_BIN) ./files/95-mtwifi-local-network $(1)/etc/uci-defaults/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mtwifi-links $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mtwifi-fdb $(1)/usr/sbin/
	$(INSTALL_DIR) $(1)/etc/hotplug.d/net/ $(1)/etc/init.d $(1)/lib/upgrade/keep.d

	$(INSTALL_BIN) ./files/netifd/mtwifi.sh $(1)/lib/netifd/wireless/
	$(INSTALL_BIN) ./files/mtwifi.sh $(1)/lib/wifi/
	$(INSTALL_BIN) ./files/mtwifi-cfg/mtwifi_cfg $(1)/sbin/
	$(INSTALL_BIN) ./files/mtwifi-cfg/mtwifi_mlo $(1)/usr/sbin/mtwifi-mlo-status
	$(INSTALL_BIN) ./files/mtwifi-cfg/mtwifi_mlo $(1)/usr/sbin/mtwifi-mlo-control
	$(INSTALL_BIN) ./files/mtwifi-cfg/mtwifi-mlo-recover $(1)/etc/init.d/mtwifi-mlo-recover
	$(INSTALL_BIN) ./files/mtwifi-cfg/mtwifi-whnat $(1)/etc/init.d/mtwifi-whnat
	$(INSTALL_DATA) ./files/mtwifi-cfg/keep.d $(1)/lib/upgrade/keep.d/mtwifi-cfg
	$(INSTALL_BIN) ./files/mtwifi-cfg/inspect.lua $(1)/usr/lib/lua/
	$(INSTALL_BIN) ./files/mtwifi-cfg/mtwifi_defs.lua $(1)/usr/lib/lua/
	$(INSTALL_DATA) ./files/mtwifi-cfg/mtwifi_bandwidth.lua $(1)/usr/lib/lua/
	$(INSTALL_DATA) ./files/mtwifi-cfg/mtwifi_preview.lua $(1)/usr/lib/lua/
	$(INSTALL_BIN) ./files/mtwifi-cfg/mtwifi_utils.lua $(1)/usr/lib/lua/
	$(INSTALL_BIN) ./files/l1util/l1util $(1)/sbin/
	$(LN) l1util $(1)/sbin/l1dat
	$(INSTALL_BIN) ./files/l1util/l1dat_parser.lua $(1)/usr/lib/lua/
	$(INSTALL_DATA) ./files/hotplug/10-mtwifi-detect $(1)/etc/hotplug.d/net/
endef

$(eval $(call BuildPackage,mtwifi-cfg))
