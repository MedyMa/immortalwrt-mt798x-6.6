# SPDX-License-Identifier: GPL-2.0-only
"""Check package selection and hook expansion without downloading feeds or a toolchain."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[5]
recipe = r"""
TOPDIR := $(rootdir)
PKG_VERSION := 26.11.9
PKG_HASH := d5a47bed1b85e1cdfe3cb2f88a02e2db7144f0f8bee541d20b84fafa8fdf6c8d
PKG_RELEASE := $(release)
PKG_BUILD_DEPENDS := golang/host other/host
PKG_BUILD_DIR := /build
UPX_HOST_MK := upx/Makefile
CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4 := y
CONFIG_PACKAGE_luci-app-passwall := y
CONFIG_PACKAGE_luci-app-eip197 := y
include scripts/mtk-xray/xray.mk
ifneq ($(filter 6 7,$(release)),)
GO_GCM_OVERLAY := eip93
GO_GCM_ARGS := -overlay=/build/.eip93-overlay/overlay.json
endif
all:
	@echo release=$(PKG_RELEASE) upx=$(UPX_HOST_MK) deps=$(PKG_BUILD_DEPENDS)
	$(call $(Hooks/Prepare/Post))
	$(call $(Hooks/Compile/Pre))
	@echo build $(GO_PKG_TARGET_VARS) $(GO_PKG_INSTALL_ARGS) $(GO_GCM_ARGS)
	$(call $(Hooks/Compile/Post))
"""


work = tempfile.TemporaryDirectory()
top = Path(work.name)
(top / 'include').symlink_to(root / 'include')
feed = top / 'feeds/packages/lang/golang'
recipe_go = feed / 'golang1.27/Makefile'
recipe_go.parent.mkdir(parents=True)
recipe_go.write_text('PKG_HASH:=72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779\n')


def make(release, *args, check=True):
    return subprocess.run(['make', '--no-print-directory', '-f', '-', f'release={release}', f'rootdir={top}', *args],
                          cwd=root, input=recipe, text=True, capture_output=True, check=check)


for release in (2, 6, 7):
    result = make(release, '-n').stdout
    assert f'release={release+1} ' in result
    assert f'/26.11.9-{min(6, release)}.sha256' in result
    assert result.count('-overlay=') == 1 and 'CGO_ENABLED=0' in result
    assert '/var/run/mtk-xray-mode' in result and '/var/run/mtk-xray-stats' in result
    assert 'mtk-xray.patch' in result
    assert 'mtk-xray' not in make(release, '-n', 'PKG_HASH=wrong').stdout
    if release in (6, 7):
        assert 'helloworld-overlay.patch' in result and '.eip93-overlay/overlay.json' in result
        assert 'upx= deps=golang1.27/host other/host' in result
        assert make(6, '-n', 'GO_GCM_OVERLAY=unverified', check=False).returncode
    else:
        assert 'helloworld-overlay.patch' not in result and '/build/mtk-overlay.json' in result

for release, option in [(2, 'CONFIG_PACKAGE_luci-app-passwall='),
                        (2, 'CONFIG_PACKAGE_luci-app-eip197='),
                        (6, 'CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4='),
                        (6, 'CONFIG_XRAY_CORE_NAIVE=y'),
                        (6, 'PKG_VERSION=26.12.22'), (8, 'PKG_VERSION=26.11.9')]:
    result = make(release, '-n', option).stdout
    assert f'release={release} upx=upx/Makefile deps=golang/host other/host' in result
    assert 'mtk-xray' not in result and 'CGO_ENABLED=0' not in result

print('PASS Xray feed versions, overlay selection, source guards and unchanged fallback builds')

for package in ('Xray-core', 'xray-core'):
    assert 'filter xray-core Xray-core,$(PKG_NAME)' in (root / 'include/package.mk').read_text()
    result = make(1, '-n', 'PKG_NAME='+package, 'PKG_VERSION=26.12.22',
                  'CONFIG_TARGET_mediatek_filogic_DEVICE_bananapi_bpi-r4=',
                  'CONFIG_TARGET_mediatek_filogic_a73_DEVICE_bananapi_bpi-r4=y',
                  'PKG_HASH=afc60fed6a42fe60e9206ebf29a3137a84367ab7df68c9e99dee5acbd8e9152f').stdout
    assert 'release=2 ' in result and '/26.12.22.sha256' in result and '/26.12.22.patch' in result
    assert result.count('-overlay=') == 1 and 'mtk-xray-stats' in result
    for v in ('26.12.22', '27.1.1'):
        assert 'mtk-xray' not in make(1, '-n', 'PKG_VERSION='+v, 'PKG_HASH=other').stdout
print('PASS Xray 26.12.22, a73 and unknown source fallback')

recipe_go.parent.rename(feed / 'golang')
assert 'upx= deps=golang/host other/host' in make(7, '-n').stdout
(feed / 'golang/Makefile').write_text('PKG_HASH:=new-toolchain\n')
assert 'mtk-xray' not in make(7, '-n').stdout
work.cleanup()
print('PASS Xray unversioned host dependency and toolchain update fallback')
