# SPDX-License-Identifier: GPL-2.0-only
# Standard BPI-R4, filogic_a73. Sourced by sysupgrade, also run by block
# extroot before pivot_root. Never use binaries from the candidate root.

nvme_log() {
	echo "BPI-R4 NVMe: $*" >&2
}

# Serialize export, upgrade and restore on both internal and external
# roots. A running NVMe slot is obsolete after a committed import.
nvme_lock() {
	exec 8>/tmp/.mtk-nvme-lock
	flock -n 8 && [ ! -e /tmp/mtk-nvme-reboot ] && [ ! -e /tmp/.mtk-restore ]
}

# Bind the first activation to the configuration read back at import.
# Never use this as a permanent constraint on later user edits.
nvme_config_digest() (
	local file sum
	set -o pipefail
	cd "$1" && [ -d etc/config ] && [ ! -L etc ] && [ ! -L etc/config ] || exit 1
	set -- etc/config/network etc/config/system
	if [ -e etc/config/fstab ] || [ -L etc/config/fstab ]; then
		set -- "$@" etc/config/fstab
	fi
	for file in "$@"; do
		[ -f "$file" ] && [ ! -L "$file" ] || exit 1
	done
	sum=$(sha256sum "$@" | sha256sum) || exit 1
	echo "${sum%% *}"
)

nvme_id() {
	# Sort the module tree, including names, links and permissions. Compare
	# against the immutable image even for two builds with the same uname.
	(
		set -o pipefail
		cd "$1" || exit 1
		[ -d "lib/modules/$(uname -r)" ] && [ ! -L lib/modules ] &&
			[ -f "lib/modules/$(uname -r)/nvme.ko" ] &&
			grep -qx "DISTRIB_TARGET='mediatek/filogic_a73'" etc/openwrt_release || exit 1
		# Include the actual musl interpreter and libc, not just the
		# executables that depend on them. Hash symlinks and their backing
		# libraries separately, without executing the candidate system.
		for dir in bin sbin etc etc/init.d etc/rc.d lib lib/upgrade dev proc sys tmp rom; do
			[ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
		done
		set -- bin/busybox bin/sh sbin/init sbin/procd sbin/block sbin/mount_root \
			sbin/ubusd sbin/kmodloader \
			etc/preinit etc/rc.common etc/init.d/boot etc/init.d/done etc/init.d/nvme \
			etc/rc.d/S10boot etc/rc.d/S95done etc/rc.d/S96nvme
		for file in "$@" lib/ld-musl-aarch64.so.1 lib/libc.so; do
			[ -f "$file" ] && [ -x "$file" ] || exit 1
		done
		LC_ALL=C
		export LC_ALL
		# Some early userspace dependencies are installed in /usr/lib.
		# Include the symlink and its versioned target when present.
		for dir in usr usr/lib usr/libexec; do
			[ ! -L "$dir" ] || exit 1
		done
		for file in bin/ash bin/mount bin/tar sbin/uci sbin/sysupgrade sbin/mtk-backup \
			usr/libexec/mtk-archive usr/libexec/mtk-nvme-commit usr/libexec/tar-gnu lib/upgrade/platform.sh \
			lib/upgrade/tar.sh usr/lib/libjson-c.so* usr/lib/libblkid*.so* \
			usr/lib/libz.so* usr/lib/libacl.so* usr/lib/libattr.so*; do
			[ -e "$file" ] || [ -L "$file" ] || continue
			set -- "$@" "$file"
		done
		tar --sort=name --format=gnu --numeric-owner --mtime=@0 -cf - \
			"$@" etc/openwrt_release etc/openwrt_version etc/inittab lib/modules \
			lib/*.so* lib/functions.sh lib/functions lib/preinit \
			lib/upgrade/mtk_fit.sh lib/upgrade/mtk_restore.sh lib/upgrade/nvme.sh | sha256sum
	)
}

nvme_check_running() {
	local dev expected actual name
	dev=$(awk '$5=="/" {print $3}' /proc/self/mountinfo)
	[ -n "$dev" ] || return 1
	name=$(readlink -f "/sys/dev/block/$dev")
	case "${name##*/}" in
		nvme*n*p*) ;;
		*) return 0 ;;
	esac
	nvme_log "external root detected ($dev), checking against /rom"
	expected=$(nvme_id /rom) && actual=$(nvme_id /) &&
		[ "$expected" = "$actual" ] || {
		nvme_log "kernel, firmware or modules differ. Boot the internal image before upgrading."
		return 1
	}
}

nvme_copy() (
	# The internal upper is mounted by mount_root but has not yet been
	# pivoted. Merge it with the new squashfs without copying live mounts.
	set -o pipefail
	local source="$1" dest="$2"
	mkdir "$source" || return 1
	mount -t overlay -o ro,lowerdir=/tmp/overlay/upper:/ overlay "$source" || return 1
	trap 'umount "$source"; rmdir "$source"' EXIT
	[ "$(nvme_id "$source")" = "$identity" ] || return 1
	nvme_clone "$source" "$dest"
)

nvme_clone() (
	set -o pipefail
	local source="$1" dest="$2" before after
	# Extract into a fresh directory. A failed or interrupted copy never
	# modifies an earlier root or any files at the top of the partition.
	# Raw overlay uppers also need trusted.overlay.* attributes.
	local attrs=
	[ "$3" != upper ] || attrs='--xattrs-include=*'
	# Files from the checked archive go straight into the new tree, not
	# through an intermediate write of their previous contents. Use the
	# exact same literal, anchored names for copying and verification.
	if [ -n "$4" ]; then
		set -- --anchored --no-wildcards -X "$4"
	else
		set --
	fi
	tar --numeric-owner --one-file-system --xattrs --acls "$@" -C "$source" -cf - . |
		tar --numeric-owner --xattrs ${attrs:+"$attrs"} --acls -C "$dest" -xpf - || return 1
	sync || return 1
	before=$(tar --numeric-owner --one-file-system --format=gnu --sort=name "$@" -C "$source" -cf - . | sha256sum) &&
		after=$(tar --numeric-owner --one-file-system --format=gnu --sort=name -C "$dest" -cf - . | sha256sum) &&
		[ "$before" = "$after" ] || return 1
)

# Honor older activation records without renaming anything on the disk.
# A pending copy or conflicting records must not trigger a fresh install.
nvme_state_path() {
	local state="$1/.nvme-root" old="$1/.r4-nvme-root" path
	for path in "$state" "$old"; do
		[ ! -L "$path" ] && [ ! -L "$path.pending" ] &&
			[ ! -e "$path.pending" ] &&
			{ [ ! -e "$path" ] || [ -f "$path" ]; } || return 1
	done
	if [ -f "$old" ]; then
		[ ! -e "$state" ] || return 1
		state="$old"
	fi
	echo "$state"
}

# The two-field format remains the normal case. Only an interruption of
# a manual restore can leave a pair. The old and new directories existed
# simultaneously on the same filesystem when the pair was made.
nvme_read_state() {
	local before other after extra inode
	[ -f "$1" ] && [ ! -L "$1" ] &&
		read -r active slot before other after extra < "$1" || return 1
	echo "$slot" | grep -Eq '^\.(nvme|r4)-root\.[A-Za-z0-9]{6}$' || return 1
	[ -n "$before" ] || return 0
	case "$before:$after" in *[!0-9:]*|*:*:*|*:) return 1 ;; esac
	[ -z "$extra" ] && [ "$before" != "$after" ] && [ "$other" != "$slot" ] &&
		echo "$other" | grep -Eq '^\.nvme-root\.[A-Za-z0-9]{6}$' &&
		[ -d "$2/upper" ] && [ ! -L "$2/upper" ] || return 1
	inode=$(ls -di "$2/upper" | awk 'NR == 1 {print $1}') || return 1
	[ -n "$inode" ] || return 1
	case "$inode" in
		"$before") ;;
		"$after") slot="$other" ;;
		*) return 1 ;;
	esac
}

# Pin the internal volume seen by mount_root before the external pivot.
# A UBIFS mount has an anonymous major:minor, not the UBI character dev.
# Never guess between volumes or fall through from an invalid FIT disk.
nvme_backing() {
	local path name node= id=
	if [ -b /dev/fitrw ]; then
		node=/dev/fitrw
		read -r id < /sys/class/block/fitrw/dev || return 1
	else
		for path in /sys/class/ubi/ubi*_*/name; do
			read -r name < "$path" || return 1
			[ "$name" = rootfs_data ] || continue
			[ -z "$node" ] || return 1
			path=${path%/name}
			node=/dev/${path##*/}
			[ -c "$node" ] && read -r id < "$path/dev" || return 1
		done
	fi
	[ -n "$node" ] && [ -n "$id" ] && echo "$node $id"
}

nvme_volume() {
	local dev="$1" id="$2" point="$3"
	awk -v dev="$dev" -v id="$id" -v point="$point" '
	$(NF-2) == "ubifs" {seen[$3]++}
	$5 == point {
		n++
		fs = $3
		ok = $4 == "/" && $6 ~ /^rw(,|$)/ && $NF ~ /^rw(,|$)/
		if (dev == "/dev/fitrw")
			ok = ok && fs == id && $(NF-2) ~ /^(ext4|f2fs)$/
		else
			ok = ok && $(NF-1) == dev && $(NF-2) == "ubifs" && dev ~ /^\/dev\/ubi[0-9]+_[0-9]+$/
	}
	END {exit !(n == 1 && ok && seen[fs] <= 1)}' /proc/self/mountinfo
}

# Ordinary keep only. Bind this boot's managed source to one specific
# verified tar, even for two successive upgrades of an unchanged system.
nvme_keep_ref() (
	local slot nonce
	slot=$(awk '$5 == "/" {print substr($4, 2)}' /proc/self/mountinfo)
	echo "$slot" | grep -Eq '^\.(nvme|r4)-root\.[A-Za-z0-9]{6}$' &&
		read -r nonce < /proc/sys/kernel/random/uuid && [ "${#nonce}" = 36 ] &&
		echo "$slot $nonce"
)

nvme_keep_offer() (
	set -o pipefail
	local digest
	[ "${2% *}" = "$(awk '$5 == "/" {print substr($4, 2)}' /proc/self/mountinfo)" ] &&
		digest=$(gzip -dc < "$1" | sha256sum) &&
		/usr/libexec/mtk-nvme-commit offer "${2% *}" "${digest%% *}"
)

# Only a verified first migration may pair the source with its replacement.
# The read-back digest is outside the backed-up namespace. A name, a local
# configuration file or an uploaded archive alone cannot authorize removal.
nvme_keep_pair() (
	local disk="$1" next="$2" key="$3" ref=/tmp/overlay/.nvme-keep
	local old digest extra config
	[ -f "$ref" ] && [ ! -L "$ref" ] || exit 0
	read -r old digest extra < "$ref" && [ -z "$extra" ] &&
		rm -f "$ref" && sync &&
		config=$(nvme_config_digest "$disk/$next") &&
		(cd "$disk" && /usr/libexec/mtk-nvme-commit pair "$old" "$next" "$key" "$digest" "$config")
)

nvme_select() (
	set -o pipefail
	local dev="$1" uuid="$2" target="$3" state backing expected
	local disk=/tmp/extroot/disk identity active slot digest actual trial
	[ "$(cat /tmp/sysinfo/board_name)" = bananapi,bpi-r4 ] &&
		[ "$target" = /tmp/extroot/mnt ] && [ -b "$dev" ] &&
		echo "$dev" | grep -Eq '^/dev/nvme[0-9]+n[0-9]+p[0-9]+$' &&
		echo "$uuid" | grep -Eq '^[0-9a-fA-F-]{36}$' || return 1

	# Never consume an old tree on the discovery pass or first boot.
	# S95done marks rootfs_data ready after the internal boot succeeds.
	backing=$(nvme_backing) && nvme_volume "${backing% *}" "${backing##* }" /tmp/overlay &&
		[ "$(readlink /tmp/overlay/.fs_state)" = 2 ] &&
		[ ! -e /tmp/mtk-pending ] && [ ! -e /tmp/mtk-cleanup ] && [ ! -e /tmp/mtk-restore-failed ] &&
		[ ! -e /tmp/sysupgrade.tar ] && [ ! -e /tmp/overlay/sysupgrade.tgz ] &&
		[ ! -e /tmp/overlay/upper/sysupgrade.tgz ] || return 1

	identity=$(nvme_id /) || return 1
	digest=${identity%% *}
	[ "${#digest}" = 64 ] || return 1
	state=$(nvme_state_path /tmp/overlay) || return 1
	if [ -f "$state" ]; then
		nvme_read_state "$state" /tmp/overlay && [ "$active" = "$uuid-$digest" ] || return 1
	fi

	mkdir -p "$disk" || return 1
	mount -t ext4 -o rw,noatime "$dev" "$disk" || return 1
	local fresh=
	# Remove only the still-private directory allocated by *this* call.
	# Keep the small .pending record as a retry guard after a failed copy.
	trap '[ -z "$fresh" ] || rm -rf "$fresh"; umount "$disk"' EXIT
	if [ -z "$slot" ]; then
		# Only migrate a configured R4 full-root clone. Refuse unrelated disks.
		[ ! -L "$disk/sbin" ] && [ ! -L "$disk/etc" ] &&
			[ ! -L "$disk/etc/openwrt_release" ] &&
			[ -f "$disk/sbin/init" ] && [ -f "$disk/etc/openwrt_release" ] &&
			grep -qx "DISTRIB_TARGET='mediatek/filogic_a73'" "$disk/etc/openwrt_release" ||
			return 1
		slot=$(mktemp -d "$disk/.nvme-root.XXXXXX") || return 1
		fresh=$slot
		slot=${slot##*/}
		echo "$uuid-$digest $slot" > "$state.pending" && sync || return 1
		nvme_log "copying the verified internal system into $slot"
		nvme_copy /tmp/extroot/source "$disk/$slot" || {
			nvme_log "copy failed, keeping internal root"
			return 1
		}
	fi
	[ -d "$disk/$slot" ] && [ ! -L "$disk/$slot" ] &&
		actual=$(nvme_id "$disk/$slot") && [ "$actual" = "$identity" ] || {
		nvme_log "root verification failed"
		return 1
	}
	trial="$disk/$slot/.nvme-trial"
	[ ! -e "$trial" ] && [ ! -L "$trial" ] &&
		[ ! -e "$disk/$slot/.r4-nvme-trial" ] && [ ! -L "$disk/$slot/.r4-nvme-trial" ] || {
		nvme_log "previous boot not acknowledged, staying internal"
		return 1
	}
	# Do this before pivot, while the verified internal copy is still
	# available and before any service can legitimately rewrite UCI.
	if [ -n "$fresh" ]; then
		nvme_keep_pair "$disk" "$slot" "$uuid-$digest" ||
			nvme_log "cannot pair upgraded root, retaining previous NVMe slot"
	fi
	expected=$(/usr/libexec/mtk-nvme-commit pending "$disk/$slot") || return 1
	if [ -n "$expected" ]; then
		actual=$(nvme_config_digest "$disk/$slot") && [ "$actual" = "$expected" ] || {
			nvme_log "restored configuration changed, keeping internal root"
			return 1
		}
		touch /tmp/nvme-restore || return 1
	fi
	echo "$uuid-$digest $slot" > "$trial" && sync || return 1
	mount --bind "$disk/$slot" "$target" || return 1
	# A bound or published root is never a cleanup target on failure.
	fresh=
	if [ -f "$state.pending" ]; then
		mv "$state.pending" "$state" && sync || return 1
	fi
	# Publish only a candidate. mount_root promotes it after the actual pivot.
	echo "$backing" > /tmp/nvme-backing &&
		cat "/sys/class/block/${dev##*/}/dev" > /tmp/nvme-device &&
		cp "$trial" /tmp/nvme-candidate || return 1
	nvme_log "verified $dev/$slot for kernel $(uname -r)"
)

# Only block extroot invokes this file as a script.
if [ "$0" = /lib/upgrade/nvme.sh ] && [ "$1" = select ]; then
	nvme_select "$2" "$3" "$4"
	exit $?
fi
