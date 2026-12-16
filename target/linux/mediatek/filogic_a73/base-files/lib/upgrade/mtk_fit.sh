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

r4_mmc_fit() (
	# Keep pipefail local. In particular fwtool may emit bytes before
	# discovering a bad CRC, and wc would otherwise hide its failure.
	set -o pipefail
	local image="$1" action="$2" dev="$3" sectors bytes start node
	local backup="${4:-/dev/zero}" size=4096 meta

	sectors=$(r4_fit_sectors "$dev") || {
		echo "BPI-R4: invalid or read-only production partition ($dev)" >&2
		return 1
	}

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
		[ -f "$backup" ] && size=$(wc -c < "$backup") &&
			[ "$size" -gt 0 ] && gzip -t "$backup" &&
			tar -tzf "$backup" > /dev/null || {
			echo "BPI-R4: invalid configuration backup" >&2
			return 1
		}
	fi
	# fitblk needs more than 16 free sectors after the FIT to map fitrw.
	[ $((start / 512 + 16)) -le "$sectors" ] &&
		[ $((start + size)) -le $((sectors * 512)) ] || {
		echo "BPI-R4: insufficient space for FIT and overlay on $dev" >&2
		return 1
	}
	[ "$action" = install ] || return 0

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

r4_fit_upgrade() {
	local CI_METHOD= EMMC_KERN_DEV=

	export_fitblk_bootdev
	case "$CI_METHOD" in
	emmc)
		r4_mmc_fit "$1" "$2" "$EMMC_KERN_DEV" "$3"
		;;
	ubi|default)
		[ "$2" = install ] || return 0
		fit_do_upgrade "$1"
		;;
	*)
		echo "BPI-R4: cannot identify the boot device" >&2
		return 1
		;;
	esac
}
