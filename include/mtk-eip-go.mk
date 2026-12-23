# SPDX-License-Identifier: GPL-2.0-only
# Both integrations depend on the audited Go TLS layout. Check the feed
# before adding any hooks so a toolchain update can build the stock core.
# 24.10 uses golang/host, 25.12 provides versioned host packages.
MTK_GO_FEED := $(TOPDIR)/feeds/packages/lang/golang
MTK_GO_RECIPE := $(firstword $(wildcard $(MTK_GO_FEED)/golang1.27/Makefile $(MTK_GO_FEED)/golang/Makefile))
MTK_GO_VERIFIED :=
ifneq ($(MTK_GO_RECIPE),)
  MTK_GO_VERIFIED := $(shell grep -qxF 'PKG_HASH:=72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779' "$(MTK_GO_RECIPE)" && echo y)
endif
ifeq ($(MTK_GO_VERIFIED),y)
  MTK_GO_HOST := $(notdir $(patsubst %/,%,$(dir $(MTK_GO_RECIPE))))/host
endif
