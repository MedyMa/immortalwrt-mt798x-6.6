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
  steering. Optional shadow mode additionally requires the separate lab
  kernel switch below. Never auto-loaded. Hardware validation pending.
endef

define KernelPackage/npu-unicast/config
  config KERNEL_MTK_WDMA_SHADOW
	bool "Experimental read-only WED observer with separate HPDMA and TDMA"
	depends on PACKAGE_kmod-npu-unicast && PACKAGE_kmod-warp && PACKAGE_kmod-mt_hwifi
	depends on MTK_HWIFI_WED_SUPPORT && MTK_HWIFI_MT7990
	depends on WARP_VERSION = "3" && WARP_CHIPSET = "mt7988"
	depends on !EN_HWIFI_NPU_SUPPORT
	default n
	help
	  Rebuild the kernel, WARP and HWIFI together. Lab BPI-R4 only.
	  Enables arm=0x57445301 without moving originals through TOPS.
	  TOPS schedules HPDMA copies and verifies TDMA completions.
	  This is a separate diagnostic image. No guaranteed line rate.
endef

ifneq ($(filter y m,$(CONFIG_PACKAGE_kmod-npu-unicast)),)
EXTRA_KCONFIG+=CONFIG_MTK_UNICAST_BUILD=y
define Build/UnicastFirmware
	$(if $(filter y m,$(CONFIG_PACKAGE_kmod-npu) $(CONFIG_MTK_NPU_SECURE_FW) $(CONFIG_MTK_NPU_MIRROR_BUNDLE)),\
		$(error Exclusive unicast copy requires the stock NPU and mirror bundle disabled))
	grep -qx 'CONFIG_MTK_HNAT_WDMA_COPY=y' "$(LINUX_DIR)/.config"
	$(if $(CONFIG_KERNEL_MTK_WDMA_SHADOW),grep -qx 'CONFIG_MTK_WDMA_SHADOW=y' "$(LINUX_DIR)/.config",! grep -qx 'CONFIG_MTK_WDMA_SHADOW=y' "$(LINUX_DIR)/.config")
	python3 -B ./firmware/unicast/build.py --prebuilt "$(PKG_BUILD_DIR)/unicast_code.h"
endef
endif
