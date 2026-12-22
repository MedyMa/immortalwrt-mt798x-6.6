#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# R4 FIT restore journal. The last 4 KiB of fitrw contain the pending
# record. A second record sits 64 KiB earlier.
# The tar (v1) or a smaller gzip stream (v2) precedes both, outside ext4.
# Never use a path or a command supplied by the on-disk record.

r4_digest() {
	local sum
	sum=$(sha256sum "$1") || return 1
	echo "${sum%% *}"
}

r4_check_config() (
	local dir config item type
	dir=$(mktemp -d /tmp/mtk-check.XXXXXX) || exit 1
	trap 'rm -rf "$dir"' EXIT
	mkdir "$dir/uci" || exit 1
	if [ -n "$1" ]; then
		tar -C "$dir" -xf "$1" etc/config/network etc/config/system || exit 1
		config="$dir/etc/config"
	else
		config=/etc/config
	fi
	for item in network system; do
		[ -s "$config/$item" ] && [ ! -L "$config/$item" ] || exit 1
		type=$item
		[ "$item" != network ] || type=interface
		uci -q -c "$config" -P "$dir/uci" show "$item" > "$dir/parsed" &&
			grep -q "^$item\.[^.=]*=$type$" "$dir/parsed" || exit 1
	done
)

r4_record() {
	# Keep two copies so damage to one magic cannot hide a pending restore.
	local i version=1
	[ -z "$packed" ] || version=2
	for i in 1 2; do
		printf 'R4FIT%s %s %s %s %s%s\n' "$version" "$sectors" "$length" "$image" "$digest" "${packed:+ $packed}" |
			dd bs=2048 conv=sync 2>/dev/null || return 1
	done
}

r4_read() {
	dd if="$dev" bs=64k iflag=skip_bytes,count_bytes skip="$1" count="$2" 2>/dev/null
}

# Always check the same uncompressed tar. Limit even a corrupt stream
# before it reaches tmpfs, and leave pipefail enabled for gzip CRC errors.
r4_payload() {
	if [ -n "$packed" ]; then
		r4_read "$start" "$packed" | gzip -dc | head -c "$((length + 1))"
	else
		r4_read "$start" "$length"
	fi
}

r4_write() {
	dd if="$1" of="$dev" bs=64k oflag=seek_bytes seek="$2" conv=fsync,notrunc || return 1
	r4_read "$2" "$3" | cmp -s - "$1"
}

# Check the device number as a mounted source may have another name.
r4_unmounted() {
	local id
	read -r id < /sys/class/block/fitrw/dev && [ -n "$id" ] &&
		awk -v id="$id" '$3 == id { found=1 } END { exit (!NR || found) }' /proc/self/mountinfo
}

# An independent sector in the reserved gap commits a completed restore.
# It remains authoritative until both pending records and the tar are gone.
r4_seal() {
	local uuid line sum
	uuid=$(hexdump -s 1128 -n 16 -ve '1/1 "%02x"' "$dev") &&
		[ "${#uuid}" = 32 ] && [ "$uuid" != 00000000000000000000000000000000 ] || return 1
	line="R4DONE1 $sectors $length $image $digest $uuid"
	sum=$(printf '%s' "$line" | sha256sum) || return 1
	printf '%s %s\n' "$line" "${sum%% *}" | dd bs=512 conv=sync 2>/dev/null
}

r4_retire() {
	# Keep the seal even when a write reports success but reads back short.
	dd if=/dev/zero of="$dir/clear" bs=4096 count=1 2>/dev/null &&
		r4_write "$dir/clear" "$end" 4096 &&
		r4_write "$dir/clear" "$guard" 4096 &&
		dd if=/dev/zero of="$dev" bs=64k iflag=count_bytes count="$length" \
			oflag=seek_bytes seek="$start" conv=fsync,notrunc &&
		r4_read "$start" "$length" | cmp -s -n "$length" - /dev/zero &&
		dd if=/dev/zero of="$dir/clear" bs=512 count=1 2>/dev/null &&
		r4_write "$dir/clear" "$seal" 512
}

r4_journal() (
	set -o pipefail
	umask 077
	local action="$1" dev=/dev/fitrw tar=/tmp/sysupgrade.tar
	local sectors end guard start length image digest dir tag saved hash magic
	local packed= stored payload="$tar"
	read -r sectors < /sys/class/block/fitrw/size || exit 1
	case "$sectors" in ''|*[!0-9]*) exit 1;; esac
	end=$((sectors * 512 - 4096))
	guard=$((end - 65536))
	[ "$guard" -gt 0 ] || exit 1
	dir=$(mktemp -d /tmp/mtk-journal.XXXXXX) || exit 1
	trap 'rm -rf "$dir"' EXIT
	r4_read "$end" 4096 > "$dir/header" &&
		[ "$(wc -c < "$dir/header")" = 4096 ] || exit 1

	# Separate the records across logical blocks. If either is identifiable,
	# never interpret the other block's damage as a fresh installation.
	r4_read "$guard" 4096 > "$dir/guard" &&
		[ "$(wc -c < "$dir/guard")" = 4096 ] || exit 1
	local seal=$((end - 32768)) rest
	r4_read "$seal" 512 > "$dir/seal" &&
		[ "$(wc -c < "$dir/seal")" = 512 ] || exit 1
	# A torn magic must not hide a committed cleanup after both pending
	# blocks have gone. Render nonprintable bytes without losing offsets.
	# A surviving pair of long hex fields is a reason to check, never
	# permission to erase. Total loss of all records is undetectable.
	local view
	view=$(hexdump -ve '1/1 "%_p"' "$dir/seal") &&
		[ "${#view}" = 512 ] || exit 1
	local match=0
	printf '%s\n' "$view" | grep -Eq '^R4DONE1|[0-9a-f]{32,64} [0-9a-f]{32,64}| [0-9a-f]{64}[.]{240,}$' || match=$?
	[ "$match" -le 1 ] || exit 1
	if [ "$match" = 0 ]; then
		# Reconstruct only the fixed magic in RAM. Require the exact
		# canonical sector including checksum, UUID and zero padding.
		# Keep the original sector for the resume/cleanup comparison.
		printf 'R4DONE1' > "$dir/candidate" &&
			dd if="$dir/seal" bs=1 skip=7 2>/dev/null >> "$dir/candidate" &&
			read -r tag saved length image digest rest < "$dir/candidate" || exit 1
		case "$length" in ''|0*|*[!0-9]*) exit 1;; esac
		[ "${#length}" -le 9 ] && [ "$length" -le 134217728 ] &&
			[ $((length % 512)) = 0 ] && [ "$saved" = "$sectors" ] &&
			[ "${#digest}" = 64 ] && [ "$image" = "$(r4_digest /dev/fit0)" ] &&
			r4_seal | cmp -s - "$dir/candidate" || exit 1
		start=$(((guard - length) / 4096 * 4096))
		[ "$start" -ge 134217728 ] && [ "$start" -ge $((2 * length)) ] &&
			r4_bounds || exit 1
		case "$action" in
		resume)
			cp "$dir/seal" /tmp/mtk-cleanup || exit 1
			exit 0;;
		cleanup)
			cmp -s "$dir/seal" /tmp/mtk-cleanup &&
				r4_persistent ext4 && [ "$(readlink /overlay/.fs_state)" = 2 ] &&
				r4_retire || exit 1
			exit 0;;
		*) exit 1;;
		esac
	fi
	# Recognize either generation in either header or its duplicate.
	local offset
	for tag in "$dir/header" "$dir/guard"; do
		for offset in 0 2048; do
			magic=$(hexdump -s "$offset" -n 6 -ve '1/1 "%02x"' "$tag") || exit 1
			case "$magic" in 52344649543[12]) break 2 ;; esac
		done
	done
	if [ "$magic" = 523446495431 ] || [ "$magic" = 523446495432 ]; then
		cmp -s "$dir/header" "$dir/guard" || exit 1
		[ "$action" != prepare ] && [ "$action" != idle ] || {
			echo "BPI-R4: unfinished restore, refusing another upgrade" >&2
			exit 1
		}
		read -r tag saved length image digest packed < "$dir/header" || exit 1
		case "$length" in ''|0*|*[!0-9]*) exit 1;; esac
		[ "${#length}" -le 9 ] && [ "$saved" = "$sectors" ] &&
			r4_record | cmp -s - "$dir/header" || exit 1
		hash=$(r4_digest /dev/fit0) && [ "$image" = "$hash" ] || exit 1
	else
		# Even if every magic was damaged, a remaining record body is
		# evidence of a restore. Never treat those bytes as a blank disk.
		for tag in "$dir/header" "$dir/guard"; do
			for saved in 6 2054; do
				if dd if="$tag" bs=1 skip="$saved" count=160 2>/dev/null |
					grep -Eq '^ [0-9]+ [0-9]+ [0-9a-f]{64} [0-9a-f]{64}'; then
					exit 1
				fi
			done
		done
		case "$action" in
			resume|idle) exit 0;;
			prepare) ;;
			*) exit 1;;
		esac
		length=$(wc -c < "$tar") &&
			image=$(r4_digest /dev/fit0) && digest=$(r4_digest "$tar") || exit 1
	fi

	# Keep at least 128 MiB and twice the expanded archive size for
	# the filesystem. Round down, leaving the final partial block unused.
	[ "$length" -gt 0 ] && [ "$length" -le 134217728 ] &&
		[ $((length % 512)) = 0 ] || exit 1
	if [ "$action" = prepare ]; then
		r4_unmounted && r4_check_config "$tar" || exit 1
		# Use v1 if compression is unavailable or saves less than a block.
		# Validate the compressed copy before publishing either header.
		if gzip -c < "$tar" > "$dir/gz" && stored=$(wc -c < "$dir/gz") &&
			[ "$stored" -gt 0 ] && [ $((stored + 4096)) -le "$length" ] &&
			gzip -dc < "$dir/gz" | cmp -s - "$tar"; then
			packed=$stored
			payload=$dir/gz
		else
			rm -f "$dir/gz"
		fi
	fi
	stored=$length
	if [ -n "$packed" ]; then
		case "$packed" in 0*|*[!0-9]*) exit 1 ;; esac
		[ "${#packed}" -le 9 ] && [ "$packed" -lt "$length" ] || exit 1
		stored=$packed
	fi
	start=$(((guard - stored) / 4096 * 4096))
	[ "$start" -ge 134217728 ] && [ "$start" -ge $((2 * length)) ] || exit 1

	case "$action" in
	prepare)
		r4_record > "$dir/commit" &&
			r4_write "$payload" "$start" "$stored" &&
			r4_write "$dir/commit" "$guard" 4096 &&
			r4_write "$dir/commit" "$end" 4096 || exit 1
		;;
	resume)
		r4_payload > "$dir/archive" && [ "$(wc -c < "$dir/archive")" = "$length" ] &&
			hash=$(r4_digest "$dir/archive") && [ "$hash" = "$digest" ] &&
			r4_check_config "$dir/archive" && mv "$dir/archive" "$tar" || exit 1
		;;
	verify|finish)
		r4_bounds && [ "$(wc -c < "$tar")" = "$length" ] && r4_payload | cmp -s - "$tar" || exit 1
		[ "$(cat /tmp/mtk-restored)" = "$digest" ] &&
			[ "$(r4_digest "$tar")" = "$digest" ] &&
			r4_persistent ext4 || exit 1
		[ "$action" = finish ] || exit 0
		[ "$(readlink /overlay/.fs_state)" = 2 ] || exit 1
		# mount_root done, sync and root verification precede this commit.
		# The existing recovery seal needs only the sector-rounded extent
		# to clear. It never decompresses or reapplies committed content.
		length=$(((stored + 511) / 512 * 512))
		r4_seal > "$dir/seal" && r4_write "$dir/seal" "$seal" 512 &&
			r4_retire
		exit $?
		;;
	*) exit 1;;
	esac

	# Never fall through to an unbounded mkfs, including after a reset.
	echo "$digest" > /tmp/mtk-pending || exit 1
	magic=$(hexdump -s 1080 -n 2 -ve '1/1 "%02x"' "$dev") &&
		[ "${#magic}" = 4 ] || exit 1
	if [ "$action" = prepare ] || [ "$magic" != 53ef ]; then
		# Never replace a mounted or foreign F2FS volume on a retry.
		if [ "$action" = resume ]; then
			magic=$(hexdump -s 1024 -n 4 -ve '1/1 "%02x"' "$dev") &&
				[ "${#magic}" = 8 ] && [ "$magic" != 1020f5f2 ] || exit 1
		fi
		r4_unmounted || exit 1
		mkfs.ext4 -q -F -E nodiscard -b 4096 -L rootfs_data "$dev" "$((start / 4096))" &&
			sync || exit 1
	fi
	r4_bounds && [ "$(wc -c < "$tar")" = "$length" ] && r4_payload | cmp -s - "$tar"
)

# Reject a foreign or expanded filesystem before mounting or clearing.
r4_bounds() {
	local blocks
	blocks=$(hexdump -s 1028 -n 4 -ve '1/4 "%u"' "$dev") || return 1
	[ "$(hexdump -s 1080 -n 2 -ve '1/1 "%02x"' "$dev")" = 53ef ] &&
		[ "$(hexdump -s 1048 -n 4 -ve '1/4 "%u"' "$dev")" = 2 ] &&
		[ "$blocks" -gt 0 ] && [ "$blocks" -le "$((start / 4096))" ] &&
		[ "$(hexdump -s 1360 -n 4 -ve '1/4 "%u"' "$dev")" = 0 ]
}

# Mount presence alone says nothing about the backing of the active root.
# Match the mount ID's device number, the actual upper and its work directory.
r4_persistent() {
	local id
	if [ "$1" = ubifs ]; then
		[ ! -b /dev/fitrw ] || return 1
	else
		[ -b /dev/fitrw ] && read -r id < /sys/class/block/fitrw/dev && [ -n "$id" ] || return 1
	fi
	awk -v id="$id" -v fs="$1" '
	$5 == "/overlay" {
		vol++
		ok = $4 == "/" && $6 ~ /^rw(,|$)/ && $NF ~ /^rw(,|$)/
		if (fs == "ubifs")
			ok = ok && $(NF-2) == "ubifs" && $(NF-1) ~ /^(\/dev\/)?ubi[0-9]+_[0-9]+$|^ubi[0-9]*:rootfs_data$/
		else
			ok = ok && $3 == id && $(NF-1) == "/dev/fitrw" &&
				$(NF-2) ~ /^(ext4|f2fs)$/ && (!fs || $(NF-2) == fs)
	}
	$5 == "/" {
		root++
		live = $4 == "/" && $6 ~ /^rw(,|$)/ && $(NF-2) == "overlay" &&
			$(NF-1) == "overlayfs:/overlay" &&
			$NF ~ /(^|,)upperdir=\/overlay\/upper(,|$)/ &&
			$NF ~ /(^|,)workdir=\/overlay\/work(,|$)/
	}
	$5 == "/overlay/upper" || $5 == "/overlay/work" { shadow=1 }
	END { exit !(root == 1 && vol == 1 && live && ok && !shadow) }
	' /proc/self/mountinfo
}

r4_root() {
	local active slot id
	if r4_persistent || r4_persistent ubifs; then
		# A failed external pivot must not acknowledge the disk trial.
		rm -f /tmp/nvme-candidate /tmp/nvme-trial /tmp/nvme-device /tmp/nvme-backing /tmp/nvme-restore
		return $?
	fi
	[ ! -e /tmp/mtk-pending ] && [ -s /tmp/nvme-device ] &&
		[ -s /tmp/nvme-backing ] &&
		( . /lib/upgrade/nvme.sh && nvme_backing ) | cmp -s - /tmp/nvme-backing &&
		read -r id < /tmp/nvme-device && [ -n "$id" ] &&
		read -r active slot < /.nvme-trial || return 1
	echo "$slot" | grep -Eq '^\.(nvme|r4)-root\.[A-Za-z0-9]{6}$' || return 1
	awk -v id="$id" -v slot="/$slot" '
	$5 == "/" {
		root++
		ok = $3 == id && $4 == slot && $6 ~ /^rw(,|$)/ &&
			$(NF-2) == "ext4" && $(NF-1) ~ /^\/dev\/nvme[0-9]+n[0-9]+p[0-9]+$/
	}
	END { exit !(root == 1 && ok) }
	' /proc/self/mountinfo || return 1
	if [ -f /tmp/nvme-candidate ]; then
		cmp -s /tmp/nvme-candidate /.nvme-trial &&
			mv /tmp/nvme-candidate /tmp/nvme-trial || return 1
	fi
	cmp -s /tmp/nvme-trial /.nvme-trial
}

r4_upgrade_idle() {
	[ ! -e /tmp/mtk-cleanup ] || return 1
	[ ! -e /tmp/mtk-pending ] && [ ! -e /tmp/mtk-restore-failed ] &&
		[ ! -e /sysupgrade.tgz ] && [ ! -e /tmp/sysupgrade.tar ] || return 1
	[ ! -b /dev/fitrw ] || r4_journal idle
}

# Export/keep may read an acknowledged external root. An in-place import
# must update the internal upper from which a replacement slot is copied.
r4_config_ready() {
	local dev
	[ ! -e /tmp/mtk-nvme-reboot ] || return 1
	[ -f /tmp/mtk-boot-ready ] && [ -f /tmp/mtk-preinit-ok ] &&
		r4_upgrade_idle || return 1
	if ! r4_persistent && ! r4_persistent ubifs; then
		[ "$1" = export ] && [ ! -e /tmp/nvme-trial ] && [ ! -e /.nvme-trial ] &&
			read -r dev < /tmp/nvme-device && [ -n "$dev" ] || return 1
		awk -v dev="$dev" '$5 == "/" {
			roots++
			ok = $3 == dev && $4 ~ /^\/[.](nvme|r4)-root\.[a-zA-Z0-9]+$/ &&
				$6 ~ /^rw(,|$)/ && $(NF-2) == "ext4" &&
				$(NF-1) ~ /^\/dev\/nvme[0-9]+n[0-9]+p[0-9]+$/
		} END { exit !(roots == 1 && ok) }' /proc/self/mountinfo &&
			nvme_check_running
		return $?
	fi
	[ "$(readlink /overlay/.fs_state)" = 2 ]
}

r4_restore() (
	local tar=/tmp/sysupgrade.tar name digest
	umask 077
	if [ -e /tmp/mtk-pending ]; then
		[ ! -e /sysupgrade.tgz ] && r4_persistent ext4 &&
			digest=$(r4_digest "$tar") && [ "$digest" = "$(cat /tmp/mtk-pending)" ] || exit 1
	elif [ -f /sysupgrade.tgz ]; then
		# UBIFS stores the compressed original on the persistent upper.
		[ ! -e "$tar" ] && [ ! -b /dev/fitrw ] &&
			r4_persistent ubifs &&
			gzip -dc /sysupgrade.tgz > "$tar" &&
			digest=$(r4_digest "$tar") && r4_check_config "$tar" || exit 1
	else
		[ ! -e "$tar" ]
		exit $?
	fi
	echo "- BPI-R4 config restore -"
	cp /etc/passwd /etc/group /etc/shadow /tmp/ &&
		tar -C / -xpf "$tar" && tar -C / -df "$tar" || exit 1
	# Hand off a reference only from the tar just verified, never from
	# the live upper. Preinit runs before uci-defaults removes this member.
	# No restored code runs here. An older image has no such reference.
	local old ref=/overlay/.nvme-keep
	rm -f "$ref" || echo "BPI-R4: could not clear stale handoff" >&2
	old=$(tar -xOf "$tar" etc/uci-defaults/10_disable_services 2>/dev/null |
		sed -nE 's/^# r4-keep-v1 ([.](nvme|r4)-root[.][A-Za-z0-9]{6}) [a-f0-9-]{36}$/\1/p')
	if [ -n "$old" ]; then
		(set -C; printf '%s %s\n' "$old" "$digest" > "$ref") ||
			echo "BPI-R4: retaining old NVMe root; cannot save handoff" >&2
	fi
	for name in passwd group shadow; do
		missing_lines "/tmp/$name" "/etc/$name" >> "/etc/$name" || exit 1
		rm -f "/tmp/$name"
	done
	sync && echo "$digest" > /tmp/mtk-restored
)

r4_mount_done() {
	# On NAND, generic mount_root done writes .fs_state into the external
	# tree. Only skip it for a verified pivot from an already ready UBI.
	if [ ! -b /dev/fitrw ] && [ -f /tmp/nvme-trial ]; then
		r4_root
	else
		mount_root done
	fi
}

r4_done() {
	# Only for the S95done error message. Never use a stage as a receipt.
	R4_DONE_STAGE=preinit-failure
	[ ! -e /tmp/mtk-restore-failed ] || return 1
	R4_DONE_STAGE=preinit-receipt
	[ -f /tmp/mtk-preinit-ok ] || return 1
	R4_DONE_STAGE=persistent-root
	if [ -b /dev/fitrw ] || [ -e /tmp/nvme-trial ] || [ -e /tmp/nvme-device ] ||
	   [ -e /tmp/nvme-candidate ] || [ -e /tmp/mtk-pending ]; then
		# Retry only the initial internal mount observation. Never replay
		# a trial, the filesystem commit or journal retirement.
		r4_root || {
			[ ! -e /tmp/nvme-device ] && [ ! -e /tmp/nvme-candidate ] &&
				[ ! -e /tmp/nvme-trial ] && sleep 1 && r4_root || return 1
		}
	else
		r4_persistent ubifs || return 1
	fi
	if [ -e /tmp/mtk-pending ] || [ -e /tmp/sysupgrade.tar ] || [ -e /sysupgrade.tgz ]; then
		R4_DONE_STAGE=restore-verification
		r4_check_config "" && [ -s /tmp/mtk-restored ] &&
			[ "$(r4_digest /tmp/sysupgrade.tar)" = "$(cat /tmp/mtk-restored)" ] || return 1
		if [ -e /tmp/mtk-pending ]; then
			[ "$(cat /tmp/mtk-pending)" = "$(cat /tmp/mtk-restored)" ] &&
				r4_journal verify || return 1
		else
			[ -f /sysupgrade.tgz ] && r4_persistent ubifs || return 1
		fi
	elif [ -e /tmp/mtk-cleanup ]; then
		R4_DONE_STAGE=cleanup-verification
		r4_persistent ext4 && [ "$(readlink /overlay/.fs_state)" = 2 ] &&
			r4_check_config "" || return 1
	elif [ -b /dev/fitrw ]; then
		R4_DONE_STAGE=idle-journal
		r4_journal idle || return 1
	fi
	if [ -f /tmp/nvme-trial ] && [ -f /tmp/nvme-restore ]; then
		R4_DONE_STAGE=nvme-restore-verification
		r4_check_config "" || return 1
	fi
	R4_DONE_STAGE=mount-root-done
	sync && r4_mount_done && sync || {
		# An old .fs_state=2 cannot override a failed commit this boot.
		touch /tmp/mtk-restore-failed || rm -f /tmp/mtk-preinit-ok
		return 1
	}
	R4_DONE_STAGE=committed-root
	if [ -b /dev/fitrw ] || [ -e /tmp/nvme-trial ]; then
		r4_root && { [ -f /tmp/nvme-trial ] || [ "$(readlink /overlay/.fs_state)" = 2 ]; } || return 1
	else
		r4_persistent ubifs && [ "$(readlink /overlay/.fs_state)" = 2 ] || return 1
	fi
	if [ -e /tmp/mtk-pending ]; then
		R4_DONE_STAGE=journal-finish
		r4_journal finish || return 1
	elif [ -e /tmp/mtk-cleanup ]; then
		R4_DONE_STAGE=journal-cleanup
		r4_journal cleanup && rm -f /tmp/mtk-cleanup || return 1
	elif [ ! -f /tmp/mtk-restored ] && [ ! -e /tmp/nvme-trial ]; then
		# Do not carry a skipped migration into a later unrelated boot.
		rm -f /overlay/.nvme-keep || echo "BPI-R4: stale NVMe handoff" >&2
	fi
	R4_DONE_STAGE=boot-receipt
	rm -f /sysupgrade.tgz /tmp/sysupgrade.tar /tmp/mtk-restored /tmp/mtk-pending &&
		sync && touch /tmp/mtk-boot-ready
}

if [ "$0" = /lib/upgrade/mtk_restore.sh ]; then
	[ "$(cat /tmp/sysinfo/board_name)" = bananapi,bpi-r4 ] || exit 1
	if [ "$1" = root ]; then
		r4_root
		exit $?
	fi
	r4_journal "$1" || {
		echo "BPI-R4: FIT restore journal $1 failed" >&2
		exit 1
	}
	exit 0
fi
