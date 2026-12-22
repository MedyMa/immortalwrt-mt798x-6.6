# SPDX-License-Identifier: GPL-2.0-only
# Standard BPI-R4. The SD and eMMC boot overlays both select the GPT
# production partition through /chosen/rootdisk.

r4_fit_sectors() {
	local sys="/sys/class/block/${1##*/}" sectors

	case "$1" in
	/dev/mmcblk[0-9]*p[0-9]*) ;;
	*) return 1 ;;
	esac
	[ -b "$1" ] && [ -f "$sys/partition" ] &&
		[ "$(cat "$sys/ro")" = 0 ] &&
		grep -qx 'PARTNAME=production' "$sys/uevent" &&
		cmp -s "$sys/of_node/phandle" /sys/firmware/devicetree/base/chosen/rootdisk ||
		return 1
	read -r sectors < "$sys/size" || return 1
	case "$sectors" in ''|*[!0-9]*) return 1 ;; esac
	echo "$sectors"
}

# Use an exact byte count for both operations. A successful dd alone does
# not rule out early EOF. Flush before reading back the same range.
r4_fit_write() {
	local file="$1" dev="$2" start="$3" bytes="$4"

	dd if="$file" of="$dev" bs=64k iflag=count_bytes count="$bytes" \
		oflag=seek_bytes seek="$start" conv=fsync,notrunc || return 1
	echo 1 > /proc/sys/vm/drop_caches || return 1
	dd if="$dev" bs=64k iflag=skip_bytes,count_bytes skip="$start" count="$bytes" |
		cmp -s -n "$bytes" "$file"
}

# The local sysupgrade tar may contain absolute service links. Verify
# stream integrity here, leaving import policy to mtk-backup.
r4_check_archive() (
	# GNU tar can return success for a short input with no entries.
	set -o pipefail
	[ -s "$1" ] && [ -f "$1" ] &&
		gzip -t "$1" && tar -tzf "$1" | awk '
			$0 == "etc/config/network" { n++ }
			$0 == "etc/config/system" { s++ }
			END { exit !(n == 1 && s == 1) }' || {
		echo "BPI-R4: unreadable configuration archive" >&2
		return 1
	}
)

r4_fit_compatible() {
	local image="$1" meta
	# -F may override a compatibility version, never the target board.
	# Match fwtool_check_image's choice of legacy or current device list.
	[ -f "$image" ] && meta=$(fwtool -i - "$image") || {
		echo "BPI-R4: unreadable image or invalid metadata" >&2
		return 1
	}
	local list=supported_devices
	case "$(jsonfilter -s "$meta" -e '@.compat_version')" in
	''|1.0) ;;
	*) list=new_supported_devices ;;
	esac
	jsonfilter -s "$meta" -e "@.$list[*]" | grep -Fx 'bananapi,bpi-r4' >/dev/null || {
		echo "BPI-R4: image does not support this board" >&2
		return 1
	}
}

r4_mmc_fit() (
	# Keep pipefail local. In particular fwtool may emit bytes before
	# discovering a bad CRC, and wc would otherwise hide its failure.
	set -o pipefail
	local image="$1" action="$2" dev="$3" sectors bytes start node
	local backup="$4" size=4096 normalized

	sectors=$(r4_fit_sectors "$dev") || {
		echo "BPI-R4: invalid or read-only production partition ($dev)" >&2
		return 1
	}

	r4_fit_compatible "$image" || return 1

	# The uncompressed sysupgrade.itb is a FIT followed by pad-rootfs
	# and fwtool metadata. Only the prefix through the EOF marker is flashed.
	[ "$(hexdump -v -n 4 -e '1/1 "%02x"' "$image")" = d00dfeed ] &&
		bytes=$(fwtool -i /dev/null -T - < "$image" | wc -c) &&
		[ "$bytes" -gt 512 ] && [ $((bytes % 512)) -eq 4 ] &&
		[ "$(hexdump -v -s $((bytes - 4)) -n 4 -e '1/1 "%02x"' "$image")" = deadc0de ] || {
		echo "BPI-R4: invalid FIT payload, padding or metadata" >&2
		return 1
	}
	start=$(((bytes + 511) / 512 * 512))

	if [ -n "$4" ]; then
		r4_check_archive "$backup" || return 1
		# fstools identifies FS_TARGZ by all four bytes, including FLG.
		# Recompress optional-header archives from stdin, never in place.
		# Both the space check and the verified write use the new stream.
		if [ "$(hexdump -v -n 4 -e '1/1 "%02x"' "$backup")" != 1f8b0800 ]; then
			normalized=$(mktemp /tmp/mtk-config.XXXXXX) || return 1
			trap 'rm -f "$normalized"' EXIT
			gzip -dc < "$backup" | gzip -c > "$normalized" &&
				r4_check_archive "$normalized" &&
				[ "$(hexdump -v -n 4 -e '1/1 "%02x"' "$normalized")" = 1f8b0800 ] || {
				echo "BPI-R4: cannot prepare fstools-compatible backup" >&2
				return 1
			}
			backup="$normalized"
		fi
		size=$(wc -c < "$backup") && [ "$size" -gt 0 ] || return 1
		# Reserve the uncompressed worst case. Compression is optional and
		# cannot be a prerequisite for finishing a flash safely.
		local expanded
		expanded=$(gzip -dc < "$backup" | wc -c) &&
			[ "$expanded" -gt 0 ] && [ "$expanded" -le 134217728 ] &&
			[ $((start + size + expanded + 73728 + 134217728)) -le $((sectors * 512)) ] &&
			[ $((start + 3 * expanded + 73728)) -le $((sectors * 512)) ] || {
			echo "BPI-R4: insufficient restore space or invalid expanded size" >&2
			return 1
		}
	fi
	# A reset marker fitting on disk does not make a usable rootfs_data.
	# Leave at least 2 MiB for a journaled ext4 even on the -n path.
	[ $((start + 2097152)) -le $((sectors * 512)) ] &&
		[ $((start + size)) -le $((sectors * 512)) ] || {
		echo "BPI-R4: insufficient space for FIT and overlay on $dev" >&2
		return 1
	}
	[ "$action" = install ] || return 0

	# Only an explicit discard intent may replace a nonempty old volume.
	if [ -z "$backup" ]; then
		backup=$(mktemp /tmp/mtk-reset.XXXXXX) || return 1
		trap 'rm -f "$backup"' EXIT
		printf 'R4RESET1\n' | dd bs=4096 conv=sync > "$backup" 2>/dev/null &&
		printf 'R4END1\n' | dd of="$backup" bs=1 seek=4089 conv=notrunc 2>/dev/null &&
			[ "$(wc -c < "$backup")" = 4096 ] || return 1
	fi
	for node in /dev/fit0 /dev/fitrw; do
		[ -e "$node" ] || continue
		fitblk "$node" || return 1
	done
	v "Writing and verifying $bytes FIT bytes on $dev"
	r4_fit_write "$image" "$dev" 0 "$bytes" || {
		echo "BPI-R4: FIT write or read-back failed" >&2
		return 1
	}
	v "Writing and verifying $size overlay bytes at offset $start"
	r4_fit_write "$backup" "$dev" "$start" "$size" || {
		echo "BPI-R4: overlay write or read-back failed" >&2
		return 1
	}
)

# The standard R4 uses one attached UBI device. nand_upgrade_prepare_ubi
# removes the existing volumes *before* ubimkvol can report ENOSPC. Count
# only the space it will reclaim, never the recovery or environment volumes.
r4_ubi_space() (
	set -o pipefail
	local ubi sys leb free dir name count bytes cap fit data archive=0 expanded=0

	case "$CI_KERNPART" in fit|firmware) ;; *) return 1 ;; esac
	[ "${CI_KERN_UBIPART:-$CI_UBIPART}" = "$CI_UBIPART" ] &&
		[ "${CI_ROOT_UBIPART:-$CI_UBIPART}" = "$CI_UBIPART" ] &&
		[ "${CI_DATA_UBIPART:-$CI_UBIPART}" = "$CI_UBIPART" ] || return 1
	ubi=$(nand_find_ubi "$CI_UBIPART") && [ -n "$ubi" ] || return 1
	sys=/sys/class/ubi/$ubi
	read -r leb < "$sys/eraseblock_size" && read -r free < "$sys/avail_eraseblocks" || return 1
	[ "$leb" -gt 0 ] && [ "$free" -ge 0 ] || return 1
	for dir in "$sys"_*; do
		[ -d "$dir" ] || continue
		read -r name < "$dir/name" || return 1
		case "$name" in
		"$CI_KERNPART"|"$CI_ROOTPART"|rootfs_data)
			read -r count < "$dir/reserved_ebs" && [ "$count" -gt 0 ] || return 1
			free=$((free + count))
			;;
		esac
	done
	if [ "${UPGRADE_OPT_ADD_PROVISIONING:-0}" -gt 0 ] &&
		[ -z "$(nand_find_volume "$ubi" provisioning)" ]; then
		free=$((free - (131072 + leb - 1) / leb))
	fi

	# nand_upgrade_fit writes the complete input, including fwtool metadata.
	bytes=$(wc -c < "$1") && [ "$bytes" -gt 0 ] || return 1
	fit=$(((bytes + leb - 1) / leb))
	data=$((free - fit))
	cap=$(fw_printenv -n rootfs_data_max 2>/dev/null) || cap=
	if [ -n "$cap" ]; then
		case "$cap" in *[!0-9a-fA-FxX]*) return 1 ;; esac
		cap=$(((cap + leb - 1) / leb))
		[ "$cap" -le 0 ] || [ "$cap" -ge "$data" ] || data=$cap
	fi
	if [ -n "$2" ]; then
		archive=$(wc -c < "$2") && expanded=$(gzip -dc < "$2" | wc -c) &&
			[ "$expanded" -gt 0 ] || return 1
	fi
	# UBIFS_MIN_LEB_CNT is 17. During preinit both the archive and
	# restored files must fit. Do not rely on a compression ratio.
	[ "$data" -ge 17 ] && [ $(((data - 17) * leb)) -ge $((archive + expanded)) ]
)

# nand_do_upgrade reboots even after errors and default_do_upgrade may
# exit the stage2 shell. Only the caller should decide when to reboot.
r4_flash_fit() (
	set -o pipefail
	local image="$1" action="$2" backup="$3" node

	[ -f "$image" ] && [ "$(hexdump -v -n 4 -e '1/1 "%02x"' "$image")" = d00dfeed ] ||
		return 1
	[ -z "$backup" ] || r4_check_archive "$backup" || return 1
	if [ "$CI_METHOD" = ubi ]; then
		r4_fit_compatible "$image" || return 1
		r4_ubi_space "$image" "$backup" || {
			echo "BPI-R4: cannot confirm UBI layout or space for FIT and configuration" >&2
			return 1
		}
	fi
	[ "$action" = install ] || return 0
	sync || return 1
	for node in /dev/fit0 /dev/fitrw; do
		[ -e "$node" ] || continue
		fitblk "$node" || return 1
	done
	case "$CI_METHOD" in
	ubi)
		nand_do_flash_file "$image" cat || return 1
		[ -z "$backup" ] || nand_restore_config "$backup" || return 1
		;;
	default)
		echo 3 > /proc/sys/vm/drop_caches || return 1
		if [ -n "$backup" ]; then
			cat "$image" | mtd $MTD_ARGS $MTD_CONFIG_ARGS -j "$backup" write - "$PART_NAME" || return 1
		else
			cat "$image" | mtd $MTD_ARGS write - "$PART_NAME" || return 1
		fi
		;;
	*) return 1 ;;
	esac
	sync
)

r4_fit_upgrade() {
	local CI_METHOD= EMMC_KERN_DEV=

	if [ "$2" = install ]; then
		local intent=discard
		if [ -n "$3" ]; then
			intent=$(r4_digest "$3") || return 1
		fi
		[ -s /tmp/mtk-upgrade-intent ] &&
			[ "$intent" = "$(cat /tmp/mtk-upgrade-intent)" ] || {
			echo "BPI-R4: configuration changed or was lost during ramfs pivot" >&2
			return 1
		}
	fi
	export_fitblk_bootdev
	case "$CI_METHOD" in
	emmc)
		r4_mmc_fit "$1" "$2" "$EMMC_KERN_DEV" "$3"
		;;
	ubi|default)
		r4_flash_fit "$1" "$2" "$3"
		;;
	*)
		echo "BPI-R4: cannot identify the boot device" >&2
		return 1
		;;
	esac
}
