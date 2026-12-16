REQUIRE_IMAGE_METADATA=1
RAMFS_COPY_BIN='fitblk blkid dmsetup cmp jsonfilter'

# Only these filogic_a73 profiles use the verified FIT upgrade path.
# A runtime DT alias must also appear in the image's supported device list.
platform_fit_profile() {
	case "$1" in
	bananapi,bpi-r4) echo bananapi_bpi-r4 ;;
	bananapi,bpi-r4-poe|bananapi,bpi-r4-2g5) echo bananapi_bpi-r4-poe ;;
	bananapi,bpi-r4-pro|bananapi,bpi-r4-pro-8x) echo bananapi_bpi-r4-pro ;;
	*) return 1 ;;
	esac
}

# do_stage2 ignores errors and upgraded reboots when its child exits.
# Stay in RAM on failure instead of booting a partially written image.
mtk_fit_stop() {
	echo "<2>MediaTek FIT: sysupgrade failed. Automatic reboot stopped. Use recovery." > /dev/kmsg
	# Distinguish a stopped upgrade from the normal 200 ms blink.
	(
		. /lib/functions/leds.sh
		local led="$(get_dt_led upgrade)"
		[ -n "$led" ] && led_timer "$led" 100 1900
	)
	while :; do sleep 60; done
}

platform_do_upgrade() {
	local board="$(board_name)" profile

	if profile=$(platform_fit_profile "$board"); then
		# The verified writer handles the configuration backup itself.
		mtk_fit_upgrade "$board" "$profile" "$1" install "$UPGRADE_BACKUP" ||
			mtk_fit_stop
		return 0
	fi

	case "$board" in
	mediatek,mt7988a-rfb)
		[ -e /dev/dm-0 ] && dmsetup remove_all
		[ -e /dev/fit0 ] && fitblk /dev/fit0
		[ -e /dev/fitrw ] && fitblk /dev/fitrw
		export_fitblk_bootdev
		case "$CI_METHOD" in
		emmc)
			mmc_do_upgrade "$1"
			;;
		default)
			default_do_upgrade "$1"
			;;
		ubi)
			CI_KERNPART="firmware"
			ubi_do_upgrade "$1"
			;;
		*)
			if grep \"rootfs_data\" /proc/mtd; then
				default_do_upgrade "$1"
			fi
			;;
		esac
		;;
	mediatek,mt7988a-rfb|\
	tplink,tl-7dr7230-rev1.0-sp2|\
	tplink,tl-7dr7299-v1)
		fit_do_upgrade "$1"
		;;
	arcadyan,mozart|\
	smartrg,sdg-8733|\
	smartrg,sdg-8733a|\
	smartrg,sdg-8734)
		CI_KERNPART="kernel"
		CI_ROOTPART="rootfs"
		emmc_do_upgrade "$1"
		;;
	*)
		nand_do_upgrade "$1"
		;;
	esac
}

PART_NAME=firmware

platform_check_image() {
	local board="$(board_name)" profile magic

	[ "$#" -gt 1 ] && return 1

	if profile=$(platform_fit_profile "$board"); then
		mtk_fit_upgrade "$board" "$profile" "$1" check || {
			notify_firmware_broken
			return 74
		}
		return 0
	fi

	magic="$(get_magic_long "$1")"

	case "$board" in
	mediatek,mt7988a-rfb|\
	tplink,tl-7dr7230-rev1.0-sp2|\
	tplink,tl-7dr7299-v1)
		[ "$(identify_magic_long "$magic")" != "fit" ] && {
			echo "Invalid image type."
			return 1
		}

		return 0
		;;

	*)
		nand_do_platform_check "$board" "$1"
		return $?
		;;
	esac

	return 0
}

platform_check_backup() {
	local board="$(board_name)" profile

	profile=$(platform_fit_profile "$board") || return 0
	mtk_fit_upgrade "$board" "$profile" "$1" check "$2"
}

platform_copy_config() {
	case "$(board_name)" in
	mediatek,mt7988a-rfb)
		if [ "$CI_METHOD" = "emmc" ]; then
			emmc_copy_config
		fi
		;;
	arcadyan,mozart|\
	smartrg,sdg-8733|\
	smartrg,sdg-8733a|\
	smartrg,sdg-8734)
		emmc_copy_config
		;;
	esac
}

platform_pre_upgrade() {
	local board=$(board_name)

	case "$board" in
	*)
		;;
	esac
}
