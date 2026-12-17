# SPDX-License-Identifier: GPL-2.0-only
define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) \
		-o $(PKG_BUILD_DIR)/mtk-archive $(PLATFORM_SUBDIR)/backup/archive.c -lz
endef

define Package/base-files/install-target
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mtk-archive $(1)/usr/libexec/
endef
