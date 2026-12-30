include $(TOPDIR)/rules.mk

PKG_NAME:=be14-ucg
PKG_VERSION:=1.0
PKG_RELEASE:=112
PKG_LICENSE:=GPL-2.0-or-later
PKG_FILE_DEPENDS:=$(CURDIR)/src $(CURDIR)/files

include $(INCLUDE_DIR)/package.mk

define Package/be14-ucg
  SECTION:=net
  CATEGORY:=Network
  TITLE:=UniFi inform client for the BPI-R4 BE14
  DEPENDS:=+ip-full +ip-bridge +kmod-macvlan +unshare +mtwifi-cfg +libubus-lua +rpcd +rpcd-mod-iwinfo +rpcd-mod-luci +umdns +python3-cryptography +jsonfilter +python3-urllib +python3-openssl +python3-codecs +python3-ctypes +ca-bundle
  EXTRA_DEPENDS:=mtwifi-cfg (>=1-r31), be14-wext-link-stats-v1, rpcd-mod-iwinfo (>=2026.09.25~a6c6b63b-r6)
endef

define Package/be14-ucg/conffiles
/etc/config/be14_ucg
/etc/config/be14_afc
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/be14_collect.c $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=gnu11 -Wall -Wextra -fPIC -shared \
		-o $(PKG_BUILD_DIR)/be14_collect.so $(PKG_BUILD_DIR)/be14_collect.c $(TARGET_LDFLAGS)
endef

define Package/be14-ucg/install
	$(INSTALL_DIR) $(1)/usr/lib/be14-ucg $(1)/etc/config $(1)/etc/init.d $(1)/usr/bin $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/*.py $(1)/usr/lib/be14-ucg/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/be14_collect.so $(1)/usr/lib/be14-ucg/
	chmod 0755 $(1)/usr/lib/be14-ucg/wired_host.py
	$(INSTALL_DATA) ./files/client_models.lua ./files/multi_user.lua $(1)/usr/lib/be14-ucg/
	$(INSTALL_BIN) ./files/wireless.lua $(1)/usr/lib/be14-ucg/
	$(INSTALL_BIN) ./files/syswrapper.sh $(1)/usr/bin/
	$(INSTALL_BIN) ./files/be14-ucg-status $(1)/usr/bin/
	$(INSTALL_CONF) ./files/config $(1)/etc/config/be14_ucg
	$(INSTALL_CONF) ./files/afc-config $(1)/etc/config/be14_afc
	$(INSTALL_DIR) $(1)/etc/hotplug.d/ntp
	$(INSTALL_DATA) ./files/98-be14-ucg-clock $(1)/etc/hotplug.d/ntp/98-be14-ucg-clock
	$(INSTALL_BIN) ./files/schedule-boot $(1)/etc/init.d/be14-ucg-schedule
	$(INSTALL_BIN) ./files/init $(1)/etc/init.d/be14-ucg
	$(INSTALL_BIN) ./files/afc-init $(1)/etc/init.d/be14-afc
	$(INSTALL_DATA) ./files/keep $(1)/lib/upgrade/keep.d/be14-ucg
endef

$(eval $(call BuildPackage,be14-ucg))
