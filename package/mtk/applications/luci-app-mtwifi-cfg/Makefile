#
# Copyright (C) hanwckf <hanwckf@vip.qq.com>
#
# This is free software, licensed under the GNU General Public License v2.
#

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for mtwifi-cfg
LUCI_DEPENDS:=+mtwifi-cfg +luci-mod-network +rpcd-mod-iwinfo +luci-lib-uqr
LUCI_PKGARCH:=all

PKG_VERSION:=1
PKG_RELEASE:=11

# LuCI preserves checkout modes when copying these public resources.
define Build/Prepare/luci-app-mtwifi-cfg
	umask | grep -qxE '0?0[012][012]' || { echo 'Use umask 022 to build readable LuCI packages' >&2; exit 1; }
	chmod -R u=rwX,go=rX $(PKG_BUILD_DIR)/root
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
