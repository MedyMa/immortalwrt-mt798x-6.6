include $(TOPDIR)/rules.mk

PKG_NAME:=vlan-bridge
PKG_VERSION:=1
PKG_RELEASE:=10
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/vlan-bridge
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Tagged Wi-Fi bridge with optional PassWall integration
  DEPENDS:=+firewall4 +ip-full +flock +odhcp6c +kmod-br-netfilter +kmod-nft-bridge +kmod-nft-socket +kmod-nft-tproxy
  PKGARCH:=all
endef

define Package/vlan-bridge/conffiles
/etc/config/vlan_bridge
endef

define Build/Compile
endef

define Package/vlan-bridge/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/iface $(1)/etc/uci-defaults $(1)/usr/libexec
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	printf '%s\n' /etc/config/vlan_bridge /etc/config/network /etc/config/wireless \
		/etc/config/firewall /etc/config/dhcp /etc/config/passwall /etc/unifi-vlan.pending >$(1)/lib/upgrade/keep.d/vlan-bridge
	$(INSTALL_CONF) ./files/vlan-bridge.config $(1)/etc/config/vlan_bridge
	$(INSTALL_BIN) ./files/vlan-bridge.init $(1)/etc/init.d/vlan-bridge
	$(INSTALL_DATA) ./files/vlan-bridge.hotplug $(1)/etc/hotplug.d/iface/91-vlan-bridge
	$(INSTALL_BIN) ./files/vlan-bridge.defaults $(1)/etc/uci-defaults/00-vlan-bridge
	$(INSTALL_BIN) ./files/vlan-bridge.fw4 $(1)/usr/libexec/vlan-bridge-fw4
	$(INSTALL_BIN) ./files/vlan-bridge ./files/vlan-bridge-prepare $(1)/usr/libexec/
	$(INSTALL_DATA) ./files/vlan-bridge-common.sh $(1)/usr/libexec/
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/table-pre
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/input $(1)/usr/share/nftables.d/chain-pre/forward
	$(INSTALL_DATA) ./files/vlan-bridge-sets.nft $(1)/usr/share/nftables.d/table-pre/91-vlan-bridge.nft
	$(INSTALL_DATA) ./files/vlan-bridge-input.nft $(1)/usr/share/nftables.d/chain-pre/input/91-vlan-bridge.nft
	$(INSTALL_DATA) ./files/vlan-bridge-forward.nft $(1)/usr/share/nftables.d/chain-pre/forward/91-vlan-bridge.nft
endef

$(eval $(call BuildPackage,vlan-bridge))
