# SPDX-License-Identifier: GPL-2.0-only

include $(INCLUDE_DIR)/rootfs.mk

r4_recovery_dir := $(KERNEL_BUILD_DIR)/bpi-r4-sd-recovery
r4_recovery_root := $(r4_recovery_dir)/root
r4_recovery_packages := base-files blkid fitblk uci logd uclient-fetch dropbear \
	firewall4 $(if $(CONFIG_PACKAGE_dnsmasq-full),dnsmasq-full,dnsmasq) \
	kmod-mt798x-2p5g-phy kmod-i2c-mux-pca954x kmod-sfp kmod-phy-aquantia

CONFIG_EXTERNAL_CPIO := $(r4_recovery_dir)/root.cpio

$(LINUX_DIR)/.image: $(CONFIG_EXTERNAL_CPIO)

$(CONFIG_EXTERNAL_CPIO): $(STAMP_CONFIGURED) FORCE
	rm -rf "$(r4_recovery_root)"
	mkdir -p "$(r4_recovery_root)/tmp"
ifneq ($(CONFIG_USE_APK),)
	$(call apk,$(r4_recovery_root)) add --no-cache --initdb --no-scripts --arch $(ARCH_PACKAGES) \
		--repositories-file /dev/null --repository file://$(PACKAGE_DIR_ALL)/packages.adb \
		$(if $(CONFIG_SIGNED_PACKAGES),,--allow-untrusted) $(r4_recovery_packages)
	rm -rf "$(r4_recovery_root)/run"
else
	printf '%s\n' 'src recovery file://$(PACKAGE_DIR_ALL)' > "$(r4_recovery_dir)/opkg.conf"
	$(call opkg,$(r4_recovery_root)) --lists-dir /tmp/opkg-lists -f "$(r4_recovery_dir)/opkg.conf" update
	$(call opkg,$(r4_recovery_root)) --lists-dir /tmp/opkg-lists -f "$(r4_recovery_dir)/opkg.conf" install \
		$(PACKAGE_DIR_ALL)/libc_*_$(ARCH_PACKAGES).ipk $(PACKAGE_DIR_ALL)/kernel_*_$(ARCH_PACKAGES).ipk \
		$(r4_recovery_packages)
endif
	touch "$(r4_recovery_root)/lib/upgrade/bpi-r4-sd-recovery"
	$(call prepare_rootfs,$(r4_recovery_root))
	$(INSTALL_BIN) $(GENERIC_PLATFORM_DIR)/other-files/init "$(r4_recovery_root)/init"
	$(if $(SOURCE_DATE_EPOCH),touch -hcd "@$(SOURCE_DATE_EPOCH)" "$(r4_recovery_root)/init")
	mkdir -p "$(r4_recovery_root)/dev" "$(r4_recovery_dir)/usr"
	$(HOSTCC) $(HOST_CFLAGS) -o "$(r4_recovery_dir)/usr/gen_init_cpio" "$(LINUX_DIR)/usr/gen_init_cpio.c"
	cd "$(r4_recovery_dir)" && "$(LINUX_DIR)/usr/gen_initramfs.sh" -u squash -g squash \
		$(if $(SOURCE_DATE_EPOCH),-d "@$(SOURCE_DATE_EPOCH)") -o "$@.tmp" \
		"$(r4_recovery_root)" "$(GENERIC_PLATFORM_DIR)/image/initramfs-base-files.txt"
	mv "$@.tmp" "$@"
