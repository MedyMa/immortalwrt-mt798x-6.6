include $(TOPDIR)/target/linux/mediatek/filogic_a73/target.mk

SUBTARGET:=filogic_hwifi_a73
BOARDNAME:=Filogic 880 (BPI-R4 BE14, vendor Wi-Fi 7)
DEFAULT_PACKAGES += blkid kmod-mediatek_hnat kmod-mt_wifi7 kmod-mt_hwifi kmod-warp mtwifi-cfg wifi-dats

define Target/Description
	Build BPI-R4 images for the BE14 tri-band module with the MediaTek hwifi driver.
endef
