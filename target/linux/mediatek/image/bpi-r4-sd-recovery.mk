# SPDX-License-Identifier: GPL-2.0-only

include $(INCLUDE_DIR)/rootfs.mk

r4_recovery_dir := $(KERNEL_BUILD_DIR)/bpi-r4-sd-recovery
r4_recovery_root := $(r4_recovery_dir)/root
r4_recovery_packages := base-files blkid fitblk uci logd uclient-fetch dropbear \
	firewall4 $(if $(CONFIG_PACKAGE_dnsmasq-full),dnsmasq-full,dnsmasq) kmod-mt798x-2p5g-phy kmod-sfp kmod-phy-aquantia

CONFIG_EXTERNAL_CPIO := $(r4_recovery_dir)/root.cpio

$(LINUX_DIR)/.image: $(CONFIG_EXTERNAL_CPIO)

$(CONFIG_EXTERNAL_CPIO): FORCE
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
	$(call opkg,$(r4_recovery_root)) --lists-dir /tmp/opkg-lists -f "$(r4_recovery_dir)/opkg.conf" install $(r4_recovery_packages)
endif
	$(call prepare_rootfs,$(r4_recovery_root))
	$(INSTALL_BIN) $(GENERIC_PLATFORM_DIR)/other-files/init "$(r4_recovery_root)/init"
	$(if $(SOURCE_DATE_EPOCH),touch -hcd "@$(SOURCE_DATE_EPOCH)" "$(r4_recovery_root)" "$(r4_recovery_root)/init")
	mkdir -p "$(r4_recovery_root)/dev"
	cd "$(r4_recovery_root)" && $(FAKEROOT) sh -ec '\
		rm -f dev/console dev/null; \
		mknod -m 600 dev/console c 5 1; mknod -m 666 dev/null c 1 3; \
		$(if $(SOURCE_DATE_EPOCH),touch -hcd "@$(SOURCE_DATE_EPOCH)" dev/console dev/null dev .;) \
		find . -print0 > "$@.list"; LC_ALL=C sort -z "$@.list" -o "$@.list"; \
		$(STAGING_DIR_HOST)/bin/cpio --null --reproducible -o -H newc -R 0:0 < "$@.list" > "$@.tmp"'
	mv "$@.tmp" "$@"
