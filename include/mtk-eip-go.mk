# SPDX-License-Identifier: GPL-2.0-only
# Both integrations depend on the audited Go TLS layout. Check the feed
# before adding any hooks so a toolchain update can build the stock core.
# 24.10 uses golang/host, 25.12 provides versioned host packages.
MTK_GO_FEED := $(TOPDIR)/feeds/packages/lang/golang
# A versioned feed can keep several toolchains. Only check the one requested
# by this package, or the feed default when the host dependency is generic.
MTK_GO_RECIPE :=
MTK_GO_DEPS := $(sort $(filter golang%/host,$(PKG_BUILD_DEPENDS)))
ifneq ($(word 2,$(MTK_GO_DEPS)),)
  # Ambiguous selection: leave the upstream build untouched.
else ifneq ($(filter-out golang/host,$(MTK_GO_DEPS)),)
  MTK_GO_RECIPE := $(wildcard $(MTK_GO_FEED)/$(patsubst %/host,%,$(MTK_GO_DEPS))/Makefile)
else ifneq ($(strip $(MTK_GO_PREFERRED)),)
  MTK_GO_RECIPE := $(MTK_GO_PREFERRED)
else ifneq ($(wildcard $(MTK_GO_FEED)/golang[0-9]*/Makefile),)
  MTK_GO_DEFAULT := $(strip $(GO_DEFAULT_VERSION))
  ifeq ($(MTK_GO_DEFAULT),)
    MTK_GO_DEFAULT := $(shell sed -nE 's/^GO_DEFAULT_VERSION[[:space:]]*:?=[[:space:]]*([0-9]+[.][0-9]+)[[:space:]]*$$/\1/p' "$(MTK_GO_FEED)/golang-values.mk" 2>/dev/null)
  endif
  ifeq ($(words $(MTK_GO_DEFAULT)),1)
    MTK_GO_RECIPE := $(wildcard $(MTK_GO_FEED)/golang$(MTK_GO_DEFAULT)/Makefile)
  endif
else
  MTK_GO_RECIPE := $(wildcard $(MTK_GO_FEED)/golang/Makefile)
endif
MTK_GO_VERIFIED :=
ifneq ($(MTK_GO_RECIPE),)
  MTK_GO_VERIFIED := $(shell grep -qxF 'PKG_HASH:=72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779' "$(MTK_GO_RECIPE)" && echo y)
endif
ifeq ($(MTK_GO_VERIFIED),y)
  MTK_GO_HOST := $(notdir $(patsubst %/,%,$(dir $(MTK_GO_RECIPE))))/host
endif
