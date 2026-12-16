# SPDX-License-Identifier: GPL-2.0-only
# MediaTek FIT sysupgrade. The platform opts in by supplying the running
# board name and its image profile. Never infer compatibility from a prefix.

mtk_fit_check_image() {
	local board="$1" profile="$2" image="$3" meta list=supported_devices

	[ -f "$image" ] &&
		[ "$(hexdump -v -n 4 -e '1/1 "%02x"' "$image")" = d00dfeed ] &&
		meta=$(fwtool -i - "$image") || {
		echo "MediaTek FIT: invalid FIT or unreadable metadata" >&2
		return 1
	}

	# -F may override a compatibility version, never the target or board.
	case "$(jsonfilter -s "$meta" -e '@.compat_version')" in
	''|1.0) ;;
	*) list=new_supported_devices ;;
	esac
	[ "$(jsonfilter -s "$meta" -e '@.version.target')" = mediatek/filogic_a73 ] &&
		[ "$(jsonfilter -s "$meta" -e '@.version.board')" = "$profile" ] &&
		jsonfilter -s "$meta" -e "@.$list[*]" | grep -Fx "$board" >/dev/null || {
		echo "MediaTek FIT: image does not match filogic_a73 profile $profile ($board)" >&2
		return 1
	}
}

mtk_fit_sectors() {
	local sys="/sys/class/block/${1##*/}" sectors
	local rootdisk=/sys/firmware/devicetree/base/chosen/rootdisk handle

	# SD and eMMC use different partition numbers. Require both the boot
	# device tree and the GPT to identify the same production partition.
	echo "$1" | grep -Eq '^/dev/mmcblk[0-9]+p[1-9][0-9]*$' &&
		[ -b "$1" ] && [ "$(cat "$sys/partition")" = "${1##*p}" ] &&
		[ "$(cat "$sys/ro")" = 0 ] &&
		grep -qx 'PARTNAME=production' "$sys/uevent" &&
		[ "$(wc -c < "$rootdisk")" -eq 4 ] &&
		cmp -s "$sys/of_node/phandle" "$rootdisk" || return 1
	handle=$(hexdump -v -e '1/1 "%02x"' "$rootdisk") || return 1
	case "$handle" in ''|00000000|ffffffff) return 1 ;; esac
	if [ -e "$sys/of_node/partname" ]; then
		[ "$(cat "$sys/of_node/partname")" = production ] || return 1
	fi
	read -r sectors < "$sys/size" || return 1
	case "$sectors" in ''|*[!0-9]*) return 1 ;; esac
	echo "$sectors"
}

# Use an exact byte count for both operations. A successful dd alone does
# not rule out early EOF. Flush before reading back the same range.
mtk_fit_write() {
	local file="$1" dev="$2" start="$3" bytes="$4"

	dd if="$file" of="$dev" bs=64k iflag=count_bytes count="$bytes" \
		oflag=seek_bytes seek="$start" conv=fsync,notrunc || return 1
	echo 1 > /proc/sys/vm/drop_caches || return 1
	dd if="$dev" bs=64k iflag=skip_bytes,count_bytes skip="$start" count="$bytes" |
		cmp -s -n "$bytes" "$file"
}

mtk_fit_mmc() (
	# Keep pipefail local. In particular fwtool may emit bytes before
	# discovering a bad CRC, and wc would otherwise hide its failure.
	set -o pipefail
	local image="$1" action="$2" dev="$3" sectors bytes start node
	local backup="${4:-/dev/zero}" size=4096

	sectors=$(mtk_fit_sectors "$dev") || {
		echo "MediaTek FIT: invalid or read-only production partition ($dev)" >&2
		return 1
	}

	# The uncompressed sysupgrade.itb is a FIT followed by pad-rootfs
	# and fwtool metadata. Only the prefix through the EOF marker is flashed.
	bytes=$(fwtool -i /dev/null -T - < "$image" | wc -c) &&
		[ "$bytes" -gt 512 ] && [ $((bytes % 512)) -eq 4 ] &&
		[ "$(hexdump -v -s $((bytes - 4)) -n 4 -e '1/1 "%02x"' "$image")" = deadc0de ] || {
		echo "MediaTek FIT: invalid FIT payload, padding or metadata" >&2
		return 1
	}
	start=$(((bytes + 511) / 512 * 512))

	if [ -n "$4" ]; then
		[ -f "$backup" ] && size=$(wc -c < "$backup") &&
			[ "$size" -gt 0 ] && gzip -t "$backup" &&
			tar -tzf "$backup" > /dev/null || {
			echo "MediaTek FIT: invalid configuration backup" >&2
			return 1
		}
	fi
	# fitblk needs more than 16 free sectors after the FIT to map fitrw.
	[ $((start / 512 + 16)) -le "$sectors" ] &&
		[ $((start + size)) -le $((sectors * 512)) ] || {
		echo "MediaTek FIT: insufficient space for FIT and overlay on $dev" >&2
		return 1
	}
	[ "$action" = install ] || return 0

	for node in /dev/fit0 /dev/fitrw; do
		[ -e "$node" ] || continue
		fitblk "$node" || return 1
	done
	v "Writing and verifying $bytes FIT bytes on $dev"
	mtk_fit_write "$image" "$dev" 0 "$bytes" || {
		echo "MediaTek FIT: FIT write or read-back failed" >&2
		return 1
	}
	v "Writing and verifying $size overlay bytes at offset $start"
	mtk_fit_write "$backup" "$dev" "$start" "$size" || {
		echo "MediaTek FIT: overlay write or read-back failed" >&2
		return 1
	}
)

mtk_fit_upgrade() {
	local CI_METHOD= EMMC_KERN_DEV= image="$3" action="$4" backup="${5:-}"

	mtk_fit_check_image "$1" "$2" "$image" || return 1
	export_fitblk_bootdev
	case "$CI_METHOD" in
	emmc)
		mtk_fit_mmc "$image" "$action" "$EMMC_KERN_DEV" "$backup"
		;;
	ubi|default)
		[ "$action" = install ] || return 0
		fit_do_upgrade "$image"
		;;
	*)
		echo "MediaTek FIT: cannot identify the boot device" >&2
		return 1
		;;
	esac
}
