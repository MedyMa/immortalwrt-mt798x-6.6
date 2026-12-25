include $(TOPDIR)/rules.mk

PKG_NAME:=be14-ucg-gateway
PKG_VERSION:=1.0
PKG_RELEASE:=24
PKG_LICENSE:=GPL-2.0-or-later

include $(INCLUDE_DIR)/package.mk

define Package/be14-ucg-gateway
  SECTION:=net
  CATEGORY:=Network
  TITLE:=BPI-R4 UniFi policy return via PassWall
  DEPENDS:=+ip-full +wireguard-tools +kmod-wireguard +firewall4 +kmod-nft-tproxy +kmod-nft-fib +kmod-nft-nat +IPV6:kmod-nf-nat6 +IPV6:kmod-nft-bridge +python3-light +python3-urllib
  PKGARCH:=all
endef

define Package/be14-ucg-gateway/description
  UniFi IPv4 or dual-stack WireGuard return via PassWall, per-client PPE sampling and optional VXLAN backhaul.
  Services disabled by default. The Default bridge requires no tunnel.
endef

define Package/be14-ucg-gateway/conffiles
/etc/config/be14_gateway
endef

define Build/Compile
endef

define Package/be14-ucg-gateway/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/config $(1)/etc/init.d $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/keep $(1)/lib/upgrade/keep.d/be14-ucg-gateway
	$(INSTALL_BIN) ./files/gateway.py $(1)/usr/sbin/be14-gateway
	$(SED) 's|^VERSION = .*|VERSION = "$(PKG_VERSION)-r$(PKG_RELEASE)"|' $(1)/usr/sbin/be14-gateway
	$(INSTALL_DATA) ./files/be14_guard.py $(1)/usr/sbin/be14_guard.py
	$(INSTALL_BIN) ./files/forward.py $(1)/usr/sbin/be14-forward
	$(INSTALL_BIN) ./files/init $(1)/etc/init.d/be14-gateway
	$(INSTALL_CONF) ./files/config $(1)/etc/config/be14_gateway
endef

$(eval $(call BuildPackage,be14-ucg-gateway))
