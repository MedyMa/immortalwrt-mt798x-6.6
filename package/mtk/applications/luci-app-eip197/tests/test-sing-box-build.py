# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual sing-box hooks without downloading feeds."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[5]
hashes = {
    '1.14.9': '0ab5b568826632ee4e38354b269bf30d6737ac20639c48da03d4bc8c191beef3',
    '1.14.10': 'c7c296e8fd4dea034a05faf1e6b745bf7fb3575558fdf8c76924e9113a8b7056',
    '1.14.11': '908c737fe93e1c30c68ab3603cb0967db2b29f87027c072ca5fc26ca607336be',
}
recipe = r"""
PKG_VERSION := $(version)
PKG_HASH := $(digest)
PKG_RELEASE := 1
PKG_BUILD_DEPENDS := golang/host
PKG_BUILD_DIR := /build
CONFIG_PACKAGE_luci-app-passwall := y
CONFIG_PACKAGE_luci-app-eip197 := y
comma := ,
empty :=
space := $(empty) $(empty)
include package/mtk/applications/luci-app-eip197/sing-box/mtk-trojan.mk
GO_PKG_TAGS := with_quic$(if $(CONFIG_SING_BOX_BUILD_GRPC),$(comma)with_grpc)
all:
	$(call $(Hooks/Prepare/Post))
	$(call $(Hooks/Compile/Pre))
	@echo release=$(PKG_RELEASE) deps=$(PKG_BUILD_DEPENDS) tags=$(GO_PKG_TAGS)
	$(call $(Hooks/Compile/Post))
"""


def build(version, *args, profile='filogic_a73', digest=None):
    cmd = ['make', '--no-print-directory', '-nf', '-', f'TOPDIR={top}', f'version={version}',
           f'digest={digest or hashes.get(version, "unknown")}',
           f'CONFIG_TARGET_mediatek_{profile}_DEVICE_bananapi_bpi-r4=y', *args]
    return subprocess.run(cmd, input=recipe, capture_output=True, check=True, cwd=root, text=True).stdout


def stock(output):
    assert output.strip() == 'echo release=1 deps=golang/host tags=with_quic', output


with tempfile.TemporaryDirectory() as work:
    top = Path(work)
    (top / 'include').symlink_to(root / 'include')
    host = top / 'feeds/packages/lang/golang/golang1.27'
    host.mkdir(parents=True)
    (host / 'Makefile').write_text('PKG_HASH:=72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779\n')
    for profile in ('filogic', 'filogic_a73'):
        for version in ('1.14.10', '1.14.11'):
            output = build(version, profile=profile)
            assert 'release=2 deps=golang1.27/host' in output
            for flag in ('mtk_vision', 'mtk_trojan_grpc_rx', 'mtk_trojan_ws_rx', 'with_quic',
                         'sing-box/mtk-trojan.patch', 'sing-box/prepare-vision.sh'):
                assert flag in output, flag
            stock(build(version, profile=profile, digest='repacked'))
    output = build('1.14.11', 'CONFIG_SING_BOX_BUILD_GRPC=y')
    tags = next(line for line in output.splitlines() if ' tags=' in line)
    assert 'with_grpc' in tags and 'mtk_trojan_grpc_rx' not in tags and 'mtk_trojan_ws_rx' in tags
    assert 'sing-box/mtk-trojan.patch' in build('1.14.9')
    stock(build('1.14.9', digest='repacked'))
    stock(build('1.15.0', digest=hashes['1.14.11']))
    stock(build('1.12.25', digest='repacked'))
    host.rename(host.parent / 'golang')
    assert 'release=2 deps=golang/host' in build('1.14.11')
    (host.parent / 'golang/Makefile').write_text('PKG_HASH:=new-toolchain\n')
    stock(build('1.14.11'))
print('PASS sing-box hooks, both R4 profiles, transport selection and stock fallback')
