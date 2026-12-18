# SPDX-License-Identifier: GPL-2.0-only
NPU_KERNEL_PKGS+=npu-unicast

define KernelPackage/npu-unicast
  CATEGORY:=MTK Properties
  SUBMENU:=Drivers
  TITLE:=MT7988 exclusive TOPS Wi-Fi unicast copy (BPI-R4)
  DEFAULT:=n
  DEPENDS:=@TARGET_mediatek_filogic_a73 @!PACKAGE_kmod-npu +kmod-mediatek_hnat
  CONFLICTS:=kmod-npu
  KCONFIG:=CONFIG_MTK_HNAT_WDMA_COPY=y
  FILES:=$(PKG_BUILD_DIR)/mtk-wdma-copy.ko
endef

define KernelPackage/npu-unicast/description
  Exclusive inline TOPS forwarding and HPDMA copies of eligible new HNAT
  connections. Opt in with existing_flows=1 for one incremental pass
  over eligible existing bindings. Requires a dedicated non-secure BPI-R4 build without the
  stock NPU driver. Manual load only. On an isolated board, arm=0x57444c01
  selects a single internal TDMA frame and stops without enabling HNAT
  steering. It cannot run alongside forwarding. Hardware validation pending.
endef

ifneq ($(filter y m,$(CONFIG_PACKAGE_kmod-npu-unicast)),)
EXTRA_KCONFIG+=CONFIG_MTK_UNICAST_BUILD=y
define Build/UnicastFirmware
	$(if $(filter y m,$(CONFIG_PACKAGE_kmod-npu) $(CONFIG_MTK_NPU_SECURE_FW) $(CONFIG_MTK_NPU_MIRROR_BUNDLE)),\
		$(error Exclusive unicast copy requires the stock NPU and mirror bundle disabled))
	grep -qx 'CONFIG_MTK_HNAT_WDMA_COPY=y' "$(LINUX_DIR)/.config"
	python3 -B ./firmware/unicast/build.py --prebuilt "$(PKG_BUILD_DIR)/unicast_code.h"
endef
endif
