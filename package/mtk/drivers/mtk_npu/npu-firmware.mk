# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2025 MediaTek Inc. All Rights Reserved.
# Author: Ren-Ting Wang <ren-ting.wang@mediatek.com>
#

NPU_PKGS+= \
	npu-rebb-fw

define Package/npu-rebb-fw
  TITLE:=MediaTek Network Processor Unit ReBB Firmware
  SECTION:=firmware
  CATEGORY:=Firmware
  DEPENDS:=@MTK_NPU_REBB_SUPPORT
endef

define Package/npu-rebb-fw/description
  Support for MediaTek Network Process Unit ReBB firmware.
  The firmware offload and accerlerate APMCU's tunnel protocols traffic.
  Available offload tunnel include L2oGRE, L2TP, PPTP. In addition, the
  firmware also has the capabilities to offload network operations such
  as multicast, L4S etc.
endef

ifeq ($(CONFIG_MTK_NPU_MIRROR_BUNDLE),y)
define Build/MirrorFirmware
	$(if $(filter y m,$(CONFIG_MTK_NPU_SECURE_FW) $(CONFIG_MTK_NPU_DPDK) $(CONFIG_MTK_NPU_24_10_DPDK_BACKEND)),\
		$(error TOPS mirror firmware requires non-secure ReBB without NPU DPDK))
	$(RM) $(PKG_BUILD_DIR)/tops-offload-mirror.img $(PKG_BUILD_DIR)/tops-offload-rx.img
	python3 ./firmware/mirror/build.py --prebuilt $(PKG_BUILD_DIR)/tops-offload-mirror.img
	python3 -B ./firmware/mirror/build_tdma.py --prebuilt $(PKG_BUILD_DIR)/tops-offload-mirror.img $(PKG_BUILD_DIR)/tops-offload-rx.img
endef
endif

define Package/npu-rebb-fw/install
	$(INSTALL_DIR) $(1)/lib/firmware/mediatek
	$(CP) ./firmware/rebb/mt7988_mgmt/tops-mgmt.img $(1)/lib/firmware/mediatek/
	$(CP) ./firmware/rebb/mt7988_offload/tops-offload.img $(1)/lib/firmware/mediatek/
	$(if $(filter y,$(CONFIG_MTK_NPU_MIRROR_BUNDLE)),\
		$(INSTALL_DATA) $(PKG_BUILD_DIR)/tops-offload-mirror.img $(PKG_BUILD_DIR)/tops-offload-rx.img $(1)/lib/firmware/mediatek/)
endef
