# Copyright (c) 2015 OpenWrt.org
#
include $(TOPDIR)/rules.mk

ARCH:=arm
BOARD:=mediatek
BOARDNAME:=MediaTek ARM
SUBTARGETS:=filogic filogic_a73 mt7622 mt7623 mt7629
FEATURES:=dt-overlay emmc fpu gpio nand pci pcie rootfs-part separate_ramdisk squashfs usb

KERNEL_PATCHVER:=6.6

include $(INCLUDE_DIR)/target.mk
DEFAULT_PACKAGES += \
	kmod-leds-gpio kmod-gpio-button-hotplug ethtool \
	kmod-nft-socket kmod-nft-tproxy kmod-nft-nat kmod-inet-diag \
	kmod-ipt-nat6 kmod-ipt-nat \
	kmod-ipt-physdev kmod-nf-ipvs kmod-veth kmod-wireguard 

ifeq ($(TARGET_BUILD):$(CONFIG_TARGET_BPI_R4_SD_RECOVERY),1:y)
  include $(PLATFORM_DIR)/image/bpi-r4-sd-recovery.mk
endif

$(eval $(call BuildTarget))
