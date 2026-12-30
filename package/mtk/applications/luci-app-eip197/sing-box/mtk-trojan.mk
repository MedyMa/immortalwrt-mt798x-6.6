# SPDX-License-Identifier: GPL-2.0-only
MTK_TROJAN_MK := $(lastword $(MAKEFILE_LIST))
MTK_R4_PROFILE := $(filter y,$(CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4) $(CONFIG_TARGET_mediatek_filogic_a73_DEVICE_bananapi_bpi-r4))
# PassWall requests golang/host. On versioned feeds the default may
# differ from the audited compiler. Only prefer it for the R4 EIP core.
ifeq ($(firstword $(MTK_R4_PROFILE)):$(CONFIG_PACKAGE_luci-app-passwall):$(CONFIG_PACKAGE_luci-app-eip197),y:y:y)
  ifeq ($(sort $(filter golang%/host,$(PKG_BUILD_DEPENDS))),golang/host)
    MTK_GO_PREFERRED := $(wildcard $(TOPDIR)/feeds/packages/lang/golang/golang1.27/Makefile)
  endif
endif
include $(TOPDIR)/include/mtk-eip-go.mk

MTK_TROJAN_ENABLED :=
MTK_SB_HASH_1.14.10 := c7c296e8fd4dea034a05faf1e6b745bf7fb3575558fdf8c76924e9113a8b7056
MTK_SB_HASH_1.14.11 := 908c737fe93e1c30c68ab3603cb0967db2b29f87027c072ca5fc26ca607336be
MTK_SB_HASH_1.14.12 := ea288734cd179247ddf340053c51f67b3cab3fec9ef0cd5cc7a4ab16d81f2c12
MTK_SB_TRANSPORT_VERSIONS := 1.14.10 1.14.11 1.14.12
MTK_SB_HASH_1.14.9 := 0ab5b568826632ee4e38354b269bf30d6737ac20639c48da03d4bc8c191beef3
MTK_SB_VERIFIED :=
ifneq ($(strip $(MTK_SB_HASH_$(PKG_VERSION))),)
  ifeq ($(MTK_GO_VERIFIED):$(PKG_HASH),y:$(MTK_SB_HASH_$(PKG_VERSION)))
    MTK_SB_VERIFIED := $(PKG_VERSION)
  endif
endif
PKG_PREPARED_DEPENDS += MTK_VISION MTK_TROJAN_ENABLED MTK_TROJAN_WS_RX MTK_TROJAN_GRPC_RX
ifeq ($(MTK_SB_VERIFIED),)
  $(warning sing-box $(PKG_VERSION)-$(PKG_RELEASE) has no verified EIP-197 patch; building upstream)
else
ifeq ($(firstword $(MTK_R4_PROFILE)):$(CONFIG_PACKAGE_luci-app-passwall):$(CONFIG_PACKAGE_luci-app-eip197),y:y:y)
  ifneq ($(filter $(MTK_SB_TRANSPORT_VERSIONS),$(PKG_VERSION)),)
    MTK_VISION ?= y
    MTK_TROJAN_WS_RX ?= y
    # Standard gRPC uses a different transport from gRPC Lite.
    MTK_TROJAN_GRPC_RX ?= $(if $(filter y,$(CONFIG_SING_BOX_BUILD_GRPC)),n,y)
    ifeq ($(PKG_RELEASE),1)
      PKG_RELEASE:=2
    endif
  endif
endif
MTK_VISION ?= n

MTK_TROJAN_ENABLED := y
PKG_BUILD_DEPENDS := $(patsubst golang/host,$(MTK_GO_HOST),$(PKG_BUILD_DEPENDS))

# Capture both paths now, before the feed includes other makefiles.
MTK_TROJAN_DIFF := $(MTK_TROJAN_MK:.mk=.patch)
PKG_FILE_DEPENDS += $(MTK_TROJAN_MK) $(MTK_TROJAN_DIFF)

# Preflight the complete patch after the feed has applied its own changes.
MTK_TROJAN_PATCH = LC_ALL=C patch -d "$(PKG_BUILD_DIR)" -p1 -F0 -f
define MTK/TrojanPrepare
	if ! $(MTK_TROJAN_PATCH) --dry-run < "$(MTK_TROJAN_DIFF)" > "$(PKG_BUILD_DIR)/.mtk-trojan-check" || \
	   grep -Fq '(offset ' "$(PKG_BUILD_DIR)/.mtk-trojan-check"; then \
		cat "$(PKG_BUILD_DIR)/.mtk-trojan-check" >&2; exit 1; \
	fi
	$(MTK_TROJAN_PATCH) < "$(MTK_TROJAN_DIFF)"
	$(call MTK/VisionPrepare)
endef
Hooks/Prepare/Post += MTK/TrojanPrepare

ifeq ($(MTK_VISION),y)
MTK_VISION_DIR := $(dir $(MTK_TROJAN_MK))
PKG_FILE_DEPENDS += $(addprefix $(MTK_VISION_DIR),mtk-vision.patch mtk-vision-vmess.patch prepare-vision.sh)
define MTK/VisionPrepare
	test -n "$(filter $(MTK_SB_TRANSPORT_VERSIONS),$(PKG_VERSION))"
	echo "b7f1ceca66e48365b1ef201def8fe5fd0fcf7eada69294f0ccc41d3713b68306  $(PKG_BUILD_DIR)/protocol/vless/outbound.go" | sha256sum -c -
	$(MTK_TROJAN_PATCH) < "$(MTK_VISION_DIR)mtk-vision.patch"
endef

define MTK/VisionModule
	cd "$(PKG_BUILD_DIR)" && $(GO_BIN_PATH) $(GO_PKG_BUILD_VARS) sh "$(MTK_VISION_DIR)prepare-vision.sh" "$(MTK_VISION_DIR)mtk-vision-vmess.patch"
endef
endif

# Both readers are opt-in outside the BPI-R4 PassWall profile.
MTK_TROJAN_RX_TAGS = $(if $(filter y,$(MTK_TROJAN_WS_RX)),mtk_trojan_ws_rx) $(if $(filter y,$(MTK_TROJAN_GRPC_RX)),mtk_trojan_grpc_rx)
MTK_TROJAN_TAG_LIST = $(subst $(comma), ,$(GO_PKG_TAGS))

# The feed sets its feature list after package.mk. Preserve those features.
define MTK/TrojanFlags
	$(if $(or $(filter-out y n,$(MTK_VISION)),$(word 2,$(MTK_VISION))),$(error MTK Vision: expected y or n))
	$(eval GO_PKG_TAGS:=$(subst $(space),$(comma),$(sort $(MTK_TROJAN_TAG_LIST) $(MTK_TROJAN_RX_TAGS) $(if $(filter y,$(MTK_VISION)),mtk_vision) with_utls badlinkname tfogo_checklinkname0)))
	$(if $(or $(filter-out y n,$(MTK_TROJAN_WS_RX) $(MTK_TROJAN_GRPC_RX)),$(word 2,$(MTK_TROJAN_WS_RX)),$(word 2,$(MTK_TROJAN_GRPC_RX))),$(error MTK Trojan: transport options require y or n))
	$(if $(filter-out $(MTK_TROJAN_TAG_LIST),$(MTK_TROJAN_RX_TAGS)),$(error MTK Trojan: forced GO_PKG_TAGS hid a transport opt-in))
	$(if $(filter-out $(MTK_TROJAN_RX_TAGS),$(filter mtk_trojan_ws_rx mtk_trojan_grpc_rx,$(MTK_TROJAN_TAG_LIST))),$(error MTK Trojan: transport tags need explicit package opt-in))
	$(if $(filter mtk_trojan_ws_rx mtk_trojan_grpc_rx,$(MTK_TROJAN_TAG_LIST)),$(if $(filter-out $(MTK_SB_TRANSPORT_VERSIONS),$(PKG_VERSION)),$(error MTK Trojan: transport RX requires sing-box $(MTK_SB_TRANSPORT_VERSIONS))))
	$(if $(and $(filter mtk_trojan_grpc_rx,$(MTK_TROJAN_TAG_LIST)),$(filter with_grpc,$(MTK_TROJAN_TAG_LIST))),$(error MTK Trojan: transport RX requires gRPC Lite))
	$(if $(filter y,$(MTK_VISION)),$(if $(filter mtk_vision,$(MTK_TROJAN_TAG_LIST)),,$(error MTK Vision: missing tag)),$(if $(filter mtk_vision,$(MTK_TROJAN_TAG_LIST)),$(error MTK Vision: unexpected tag)))
	$(eval GO_PKG_LDFLAGS+=-checklinkname=0)
endef
define MTK/PrepareCore
	$(call MTK/TrojanFlags)
	$(call MTK/VisionModule)
endef
Hooks/Compile/Pre += MTK/PrepareCore

# A stale binary with an unrequested reader must also fail the build.
define MTK/TrojanCheckRX
	@if LC_ALL=C grep -aFq '$(2)' "$(GO_PKG_BUILD_BIN_DIR)/sing-box"; then \
		test "$(filter $(1),$(MTK_TROJAN_TAG_LIST))" = "$(1)"; \
	else \
		test -z "$(filter $(1),$(MTK_TROJAN_TAG_LIST))"; \
	fi || { echo "MTK Trojan: sing-box $(PKG_VERSION) tag mismatch: $(1)" >&2; exit 1; }
endef

# An apparently successful build with stub tags must not ship.
define MTK/TrojanVerify
	LC_ALL=C grep -aFq '/var/run/mtk-trojan-tx' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" && \
	LC_ALL=C grep -aFq 'Trojan kTLS TX active' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" && \
	LC_ALL=C grep -aFq 'Trojan kTLS RX active' "$(GO_PKG_BUILD_BIN_DIR)/sing-box" || \
	{ echo "MTK Trojan: sing-box $(PKG_VERSION) missing acceleration markers" >&2; exit 1; }
	$(call MTK/TrojanCheckRX,mtk_trojan_ws_rx,MTK-WS-RX/2)
	$(call MTK/TrojanCheckRX,mtk_trojan_grpc_rx,MTK-GRPCLite-RX/1)
	$(call MTK/TrojanCheckRX,mtk_vision,MTK-Vision/1)
	@echo "MTK Trojan: verified sing-box $(PKG_VERSION) ($(BUILD_VARIANT))"
endef
Hooks/Compile/Post += MTK/TrojanVerify

endif
