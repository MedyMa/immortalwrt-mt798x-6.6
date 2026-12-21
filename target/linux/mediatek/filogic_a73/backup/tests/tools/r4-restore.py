#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host regression. Requires BusyBox ash, GNU tar, UCI, e2fsprogs, cc and zlib.
Uses a sparse ordinary file, never mounts or opens real block devices.
"""
import gzip
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

BOARD = Path(__file__).resolve().parents[3]
BASE = BOARD.parents[3] / "package/base-files/files"
UPGRADE = BOARD / "base-files/lib/upgrade"


def section(path, start, end):
    text = path.read_text()
    return text[text.index(start):text.index(end, text.index(start))]


class Restore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for name in ("uci", "busybox", "mkfs.ext4", "tar", "cc"):
            if not shutil.which(name):
                raise RuntimeError("Missing " + name)
        cls.tools = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tools.cleanup)
        cls.archive = Path(cls.tools.name) / "mtk-archive"
        subprocess.run(["cc", "-Wall", "-Werror", BOARD / "backup/archive.c",
                        "-lz", "-o", cls.archive], check=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.disk = self.root / "disk"
        self.ram = self.root / "ram"
        self.tar = self.ram / "sysupgrade.tar"
        self.config = self.root / "etc/config"
        for name in ("ram/sysinfo", "etc/config", "overlay", "etc/uci-defaults"):
            (self.root / name).mkdir(parents=True)
        (self.ram / "sysinfo/board_name").write_text("bananapi,bpi-r4\n")
        (self.root / "fit0").write_bytes(b"firmware-A")
        (self.root / "size").write_text("393216\n")
        with self.disk.open("wb") as f:
            f.truncate(192 * 1024 * 1024)
        self.mounts = self.root / "mounts"
        self.mounts.write_text("/dev/fitrw /overlay ext4 rw,noatime 0 0\n"
                               "overlayfs:/overlay / overlay rw,upperdir=/overlay/upper,workdir=/overlay/work 0 0\n")
        for name in ("passwd", "group", "shadow"):
            (self.root / "etc" / name).write_text("root:x\n")
        (self.config / "network").write_text("config interface 'lan'\n")
        (self.config / "system").write_text("config system 'main'\n")
        (self.config / "non package").write_bytes(bytes(range(256)) * 512)
        self.files = ["etc/config/network", "etc/config/system", "etc/config/non package"]
        self.pack()
        # Redirect only fixed runtime paths. Keep the /proc/mounts patterns.
        restore = (UPGRADE / "mtk_restore.sh").read_text()
        restore = restore.replace("dev=/dev/fitrw", "dev=$PWD/disk")
        restore = restore.replace("/proc/self/mountinfo", "before-mount", 1)
        restore = restore.replace("/proc/self/mountinfo", "mountinfo")
        restore = restore.replace("[ ! -b /dev/fitrw ]", "[ ! -f disk ]")
        restore = restore.replace("[ -b /dev/fitrw ]", "[ -f disk ]")
        restore = restore.replace("/.nvme-trial", "./.nvme-trial")
        self.info = self.root / "mountinfo"
        self.live = ("24 27 254:1 / /overlay rw,noatime - ext4 /dev/fitrw rw\n"
                     "27 1 0:23 / / rw - overlay overlayfs:/overlay "
                     "rw,lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/work\n")
        self.info.write_text(self.live)
        restore = restore.replace("/sys/class/block/fitrw/dev", "device-id")
        (self.root / "device-id").write_text("254:1\n")
        (self.root / "before-mount").write_text("1 0 0:1 / / rw - tmpfs tmpfs rw\n")
        restore = restore.replace("/sys/class/block/fitrw/size", "size")
        restore = restore.replace("/dev/fit0", "fit0").replace("/proc/mounts", "mounts")
        restore = restore.replace("/overlay/.fs_state", "overlay/.fs_state")
        restore = restore.replace("config=/etc/config", "config=etc/config")
        restore = restore.replace("tar -C / ", "tar -C . ")
        restore = restore.replace("/sysupgrade.tgz", "./sysupgrade.tgz")
        restore = restore.replace("cp /etc/passwd /etc/group /etc/shadow", "cp etc/passwd etc/group etc/shadow")
        restore = restore.replace('"/etc/$name"', '"etc/$name"')
        restore = restore.replace("/tmp/", "$PWD/ram/")
        self.script = restore + "\n" + section(BASE / "lib/preinit/80_mount_root",
                                                "missing_lines()", "# Rootfs")
        self.script += """
dd() { busybox dd "$@"; }
hexdump() { busybox hexdump "$@"; }
mount_root() { touch done-called && ln -sf 2 overlay/.fs_state; }
sync() { :; }
"""
        self.script += section(UPGRADE / "mtk_fit.sh", "r4_check_archive()", "r4_mmc_fit()")
        self.script += section(BASE / "sbin/sysupgrade", "r4_complete_list()",
                               "build_list_of_backup_config_files()").replace("find /etc/config", "find etc/config")
        backup = (BOARD / "base-files/sbin/mtk-backup").read_text()
        backup = backup.replace(". /lib/upgrade/nvme.sh", ":").replace("/tmp/", str(self.ram) + "/")
        backup = backup.replace("/usr/libexec/mtk-archive", str(self.archive))
        backup = backup.replace('tar -C / "$@"', 'tar -C "$fixture" "$@"')
        (self.root / "check").write_text(backup)

    def pack(self):
        subprocess.run(["tar", "-cf", self.tar, *self.files], cwd=self.root, check=True)
        (self.root / "backup").write_bytes(gzip.compress(self.tar.read_bytes()))
        (self.root / "list").write_text("".join(f + "\n" for f in self.files))

    def ash(self, command, ok=True):
        result = subprocess.run(["busybox", "ash", "-c", self.script + "\n" + command],
                                cwd=self.root, env=dict(os.environ, fixture=str(self.root)),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, ok, command + "\n" + result.stderr)

    def reboot(self):
        shutil.rmtree(self.ram)
        self.ram.mkdir()

    def test_real_list_and_content(self):
        self.ash("echo /etc/config/network > selected; SAVE_OVERLAY=0; SKIP_UNCHANGED=0; r4_complete_list selected")
        self.assertEqual((self.root / "selected").read_text().splitlines(),
                         sorted("/" + f for f in self.files))
        check = 'busybox ash check preserve "$PWD/backup" "$PWD/list" 0'
        self.ash(check)
        self.ash(check.replace("preserve", "verify"))
        (self.config / "non package").write_bytes(b"x" * 131072)
        self.ash(check, False)
        self.ash(check.replace("preserve", "verify"), False)

    def test_mounted_volume_is_not_formatted(self):
        (self.root / "before-mount").write_text("2 1 254:1 / /overlay rw - ext4 /dev/other-name rw\n")
        self.ash("r4_journal prepare", False)
        self.ash("r4_journal idle")

    def test_incremental_keeps_core(self):
        self.ash(": > selected; SAVE_OVERLAY=0; SKIP_UNCHANGED=1; r4_complete_list selected")
        self.assertEqual((self.root / "selected").read_text().splitlines(),
                         ["/etc/config/network", "/etc/config/system"])

    def test_missing_member_and_duplicate(self):
        (self.root / "list").write_text("etc/config/network\netc/config/system\n")
        self.ash('busybox ash check preserve "$PWD/backup" "$PWD/list" 0', False)
        self.files.append("etc/config/system")
        self.pack()
        self.ash("r4_check_archive backup", False)

    def test_service_only_and_corrupt_stream(self):
        self.ash("r4_check_archive backup")
        self.ash("head -c 30 backup > bad; r4_check_archive bad", False)
        self.files = ["etc/uci-defaults/10_disable_services"]
        (self.root / self.files[0]).write_text("exit 0\n")
        self.pack()
        self.ash("r4_check_archive backup", False)
        self.ash("r4_journal prepare", False)

    def test_generated_archive_and_live_manifest(self):
        # Exercise the real tar_print_member prefix, list hooks and the
        # archive verifier together. No access to host service scripts.
        upgrade = BASE / "sbin/sysupgrade"
        hooks = section(upgrade, "build_list_of_backup_config_files()", "build_list_of_backup_overlay_files()")
        hooks = hooks.replace("/etc/sysupgrade.conf /lib/upgrade/keep.d/*", "paths")
        create = section(upgrade, "create_backup_archive()", "if [ $CONF_BACKUP_LIST -eq 1 ];")
        create = create.replace("-C / ", "-C . ").replace("/etc/init.d/*", "etc/init.d/*")
        create = create.replace("/etc/rc.d", "etc/rc.d")
        (self.root / "etc/rc.d").mkdir()
        (self.root / "paths").write_text("/missing-optional\n")
        (self.root / "check").chmod(0o700)
        self.script += (BASE / "lib/upgrade/tar.sh").read_text() + hooks + create
        self.script += """
list_changed_conffiles() { :; }
rootfs_type() { echo overlay; }
run_hooks() { build_list_of_backup_config_files "$1"; }
ask_bool() { return 1; }
v() { :; }
mtk_backup="$PWD/check"
SAVE_INSTALLED_PKGS=0 SAVE_OVERLAY=0 SKIP_UNCHANGED=0 VERBOSE=1 CONFFILES=$PWD/selected
"""
        self.ash('create_backup_archive "$PWD/live.tgz" && r4_check_archive live.tgz')
        listing = subprocess.check_output(["tar", "tzf", "live.tgz"], cwd=self.root, text=True)
        self.assertEqual(sorted(listing.splitlines()),
                         sorted(self.files + ["etc/uci-defaults/10_disable_services"]))
        self.ash('find() { return 1; }; create_backup_archive "$PWD/fail.tgz"', False)

    def test_lost_stage2_backup_never_becomes_discard(self):
        fit = (UPGRADE / "mtk_fit.sh").read_text()
        self.script += fit[fit.index("r4_fit_upgrade()"):].replace("/tmp/mtk-upgrade-intent", "intent")
        self.script += """
export_fitblk_bootdev() { CI_METHOD=emmc; }
r4_mmc_fit() { touch called; }
"""
        self.ash('r4_digest backup > intent; r4_fit_upgrade image install ""', False)
        self.assertFalse((self.root / "called").exists())
        self.ash("r4_fit_upgrade image install backup")
        self.ash("echo discard > intent; r4_fit_upgrade image install backup", False)
        self.ash('r4_fit_upgrade image install ""')

    def test_pending_blocks_nvme_and_trial_ack(self):
        # Stop at the identity check, before any candidate disk is opened.
        gate = section(UPGRADE / "nvme.sh", "nvme_select() (", "identity=$(nvme_id /)")
        gate = gate.replace("/tmp/", "ram/").replace("/proc/mounts", "mounts")
        gate = gate.replace('[ -b "$dev" ]', "true")
        self.script += gate + "touch eligible\n)\n"
        self.mounts.write_text("/dev/fitrw ram/overlay ext4 rw,noatime 0 0\n")
        (self.ram / "overlay").mkdir()
        (self.ram / "overlay/.fs_state").symlink_to("2")
        select = "nvme_select /dev/nvme0n1p1 11111111-2222-3333-4444-555555555555 ram/extroot/mnt"
        self.tar.unlink()
        self.ash("touch ram/mtk-pending; " + select, False)
        self.assertFalse((self.root / "eligible").exists())
        self.ash("rm ram/mtk-pending; " + select)
        self.assertTrue((self.root / "eligible").exists())
        ack = (BOARD / "base-files/etc/init.d/nvme").read_text()
        self.script += ack.replace("/tmp/", "ram/").replace("/.nvme-trial", "./.nvme-trial")
        self.ash("echo slot > ram/nvme-trial; cp ram/nvme-trial .nvme-trial; boot", False)
        self.assertTrue((self.root / ".nvme-trial").exists())
        self.ash("touch ram/mtk-boot-ready; boot")
        self.assertFalse((self.root / ".nvme-trial").exists())

    def test_payload_damage_prevents_ready(self):
        self.ash("r4_journal prepare && r4_restore && touch ram/mtk-preinit-ok")
        with self.disk.open("r+b") as disk:
            disk.seek(-65536 - 8192, 2)
            disk.write(b"!")
        self.ash("r4_done", False)
        self.assertFalse((self.root / "done-called").exists())
        self.reboot()
        self.ash("r4_journal resume", False)
        self.assertFalse(self.tar.exists())

    def test_invalid_uci_before_format(self):
        (self.config / "network").write_text("invalid\n")
        self.pack()
        self.ash("r4_journal prepare", False)
        with self.disk.open("rb") as disk:
            self.assertEqual(disk.read(4096), bytes(4096))

    def test_damaged_first_magic_never_looks_idle(self):
        self.ash("r4_journal prepare")
        self.reboot()
        with self.disk.open("r+b") as disk:
            disk.seek(-4096, 2)
            disk.write(b"!")
        self.ash("r4_journal resume", False)
        self.ash("r4_journal idle", False)

    def test_live_config_lost_before_ready(self):
        self.ash("r4_journal prepare && r4_restore && touch ram/mtk-preinit-ok")
        (self.config / "network").write_text("")
        self.ash("r4_done", False)
        self.assertFalse((self.root / "done-called").exists())
        self.ash("r4_journal idle", False)

    def test_preinit_to_s95(self):
        preinit = section(BASE / "lib/preinit/80_mount_root", "do_mount_root()", '[ "$INITRAMFS"')
        done = section(BASE / "etc/init.d/done", "boot() {", "# process user commands")
        # Run only the board-specific hooks. The generic fallback must
        # never invoke host paths, even on a failed assertion.
        preinit = preinit.split("\n\t[ -f /sysupgrade.tgz -o")[0] + "\n}\n"
        done = done.split("\n\telse")[0] + "\n\tfi\n}\n"
        hooks = (preinit + done).replace("/lib/upgrade/mtk_restore.sh", "./helper")
        hooks = hooks.replace("/tmp/", "ram/").replace("/lib/upgrade/nvme.sh", "./helper")
        (self.root / "helper").touch()
        self.script += hooks + """
compose_rootfs_mount_options() { :; }
boot_run_hook() { :; }
mount_root() {
    case "$1" in
        start) return "$mount_status";;
        done) touch done-called && ln -sf 2 overlay/.fs_state;;
    esac
}
"""
        self.ash("r4_journal prepare")
        self.ash("mount_status=1; do_mount_root", False)
        self.ash("boot", False)
        self.assertFalse((self.root / "done-called").exists())
        self.assertTrue((self.ram / "mtk-restore-failed").exists())
        self.reboot()
        (self.ram / "sysinfo").mkdir()
        (self.ram / "sysinfo/board_name").write_text("bananapi,bpi-r4\n")
        self.ash("mount_status=0; r4_journal resume && do_mount_root && boot && test -f ram/mtk-boot-ready")
        self.assertTrue((self.ram / "mtk-boot-ready").exists())
        self.ash("r4_journal idle")

    def test_no_space(self):
        (self.root / "size").write_text("262144\n")
        self.ash("r4_journal prepare", False)

    def test_reset_before_mkfs(self):
        self.ash("mkfs.ext4() { return 1; }; r4_journal prepare", False)
        self.reboot()
        self.ash("r4_journal resume")
        self.assertTrue(self.tar.exists())

    def test_reset_after_format_and_after_extract(self):
        expected = self.tar.read_bytes()
        self.ash("r4_journal prepare")
        for _ in range(2):
            self.reboot()
            (self.config / "system").unlink()
            self.ash("r4_journal resume && r4_restore")
            self.assertEqual(self.tar.read_bytes(), expected)
            self.assertEqual((self.config / "system").read_text(), "config system 'main'\n")
        self.ash("touch ram/mtk-preinit-ok; r4_done")
        self.assertFalse(self.tar.exists())
        self.assertTrue((self.ram / "mtk-boot-ready").exists())
        self.ash("r4_journal idle && r4_journal resume")
        self.assertFalse(self.tar.exists())

    def test_failed_tar_and_tmpfs(self):
        self.ash("r4_journal prepare")
        self.ash("tar() { return 2; }; r4_restore", False)
        self.ash("touch ram/mtk-preinit-ok; r4_done", False)
        self.assertFalse((self.root / "done-called").exists())
        self.info.write_text("1 0 0:1 / / rw - tmpfs tmpfs rw\n")
        self.ash("r4_restore", False)
        self.ash("r4_journal idle", False)

    def test_ready_write_failure(self):
        self.ash("r4_journal prepare && r4_restore && touch ram/mtk-preinit-ok")
        self.ash("mount_root() { return 1; }; r4_done", False)
        self.assertTrue(self.tar.exists())
        self.ash("mount_root() { return 0; }; r4_done", False)
        self.ash("r4_journal idle", False)

    def test_internal_root_proof_without_pending(self):
        self.tar.unlink()
        for fs in ("ext4", "f2fs"):
            live = self.live.replace("ext4", fs)
            for invalid in (live.replace("/overlay/upper", "/tmp/root/upper"),
                            live.replace("/overlay/work", "/tmp/root/work"),
                            live.replace("254:1", "254:2"),
                            live.replace("/dev/fitrw", "/dev/other"),
                            live.replace(" /overlay ", " /tmp/overlay "),
                            live.replace("rw,noatime", "ro,noatime"),
                            live + "42 24 0:1 / /overlay/upper rw - tmpfs tmpfs rw\n"):
                self.info.write_text(invalid)
                self.ash("touch ram/mtk-preinit-ok; r4_done", False)
                self.assertFalse((self.ram / "mtk-boot-ready").exists())
                self.assertFalse((self.root / "done-called").exists())
            self.info.write_text(live)
            self.ash("r4_done && test -f ram/mtk-boot-ready")
            (self.ram / "mtk-boot-ready").unlink()
            (self.root / "done-called").unlink()

    def test_nvme_select_failures_and_internal_fallback(self):
        self.tar.unlink()
        code = section(UPGRADE / "nvme.sh", "nvme_state_path() {", "# Only block extroot")
        code = code.replace("/tmp/", "ram/").replace("/proc/mounts", "mounts")
        code = code.replace('[ -b "$dev" ]', "true")
        code = code.replace('"/sys/class/block/${dev##*/}/dev"', "device-id")
        self.script += code + """
nvme_log() { :; }
nvme_id() { echo 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef; }
nvme_copy() { :; }
mount() { [ "$1" != --bind ] || [ "$failure" != bind ]; }
umount() { :; }
mv() { [ "$failure" != rename ] && command mv "$@"; }
"""
        self.mounts.write_text("/dev/fitrw ram/overlay ext4 rw,noatime 0 0\n")
        for failure in ("bind", "rename", "pivot"):
            for path in ("overlay", "extroot/disk/sbin", "extroot/disk/etc"):
                (self.ram / path).mkdir(parents=True)
            (self.ram / "overlay/.fs_state").symlink_to("2")
            disk = self.ram / "extroot/disk"
            (disk / "sbin/init").touch()
            (disk / "etc/openwrt_release").write_text("DISTRIB_TARGET='mediatek/filogic_a73'\n")
            self.ash("failure=" + failure + "; nvme_select /dev/nvme0n1p1 "
                     "11111111-2222-3333-4444-555555555555 ram/extroot/mnt", failure == "pivot")
            marker, = disk.glob(".nvme-root.*/.nvme-trial")
            self.assertEqual((self.ram / "nvme-candidate").exists(), failure == "pivot")
            self.assertFalse((self.ram / "nvme-trial").exists())
            self.ash("touch ram/mtk-preinit-ok; r4_done && test -f ram/mtk-boot-ready")
            self.assertTrue(marker.exists())
            self.assertFalse((self.ram / "nvme-candidate").exists())
            self.reboot()
            (self.ram / "sysinfo").mkdir()
            (self.ram / "sysinfo/board_name").write_text("bananapi,bpi-r4\n")

    def test_nvme_only_matching_active_root_is_promoted(self):
        self.tar.unlink()
        (self.ram / "nvme-device").write_text("259:1\n")
        trial = "test .nvme-root.Abc123\n"
        (self.ram / "nvme-candidate").write_text(trial)
        (self.root / ".nvme-trial").write_text(trial)
        live = "1 0 259:1 /.nvme-root.Abc123 / rw - ext4 /dev/nvme0n1p1 rw\n"
        for wrong in ("259:2", "259:3"):
            self.info.write_text(live.replace("259:1", wrong))
            self.ash("touch ram/mtk-preinit-ok; r4_done", False)
            self.assertFalse((self.ram / "mtk-boot-ready").exists())
        self.info.write_text(live)
        self.ash("r4_root && r4_done && test -f ram/nvme-trial")

    def test_lost_header_block_blocks_format(self):
        self.ash("r4_journal prepare")
        self.reboot()
        with self.disk.open("r+b") as disk:
            disk.seek(-4096, 2)
            disk.write(bytes(4096))
            disk.seek(0)
            disk.write(bytes(4096))
        self.ash("r4_journal idle", False)
        self.ash("mkfs.ext4() { touch formatted; }; r4_journal resume", False)
        self.assertFalse((self.root / "formatted").exists())

    def test_committed_cleanup_restart(self):
        for stage in ("first", "second", "wipe"):
            with self.subTest(stage=stage):
                self.reboot()
                self.pack()
                length = self.tar.stat().st_size
                start = (self.disk.stat().st_size - 69632 - length) // 4096 * 4096
                self.ash("r4_journal prepare && r4_restore && touch ram/mtk-preinit-ok")
                # Stop after the real commit. Advance the cleanup writes on
                # the file device without calling the final seal removal.
                self.ash("r4_retire() { return 1; }; r4_done", False)
                self.assertFalse((self.ram / "mtk-boot-ready").exists())
                with self.disk.open("r+b") as f:
                    f.seek(-36864, 2)
                    self.assertEqual(f.read(7), b"R4DONE1")
                    f.seek(-4096, 2)
                    f.write(bytes(4096))
                    if stage != "first":
                        f.seek(-69632, 2)
                        f.write(bytes(4096))
                    if stage == "wipe":
                        f.seek(start)
                        f.write(bytes(512))
                self.reboot()
                self.ash("r4_journal idle", False)
                self.ash("r4_journal resume && test -s ram/mtk-cleanup && test ! -e ram/sysupgrade.tar")
                self.ash("touch ram/mtk-preinit-ok; r4_done && test -f ram/mtk-boot-ready")
                self.ash("r4_journal idle")
                with self.disk.open("rb") as f:
                    f.seek(start)
                    self.assertEqual(f.read(length), bytes(length))
                    f.seek(-36864, 2)
                    self.assertEqual(f.read(512), bytes(512))

    def seal_fixture(self):
        payload = self.tar.read_bytes()
        start = (self.disk.stat().st_size - 69632 - len(payload)) // 4096 * 4096
        self.ash("r4_journal prepare && r4_restore && touch ram/mtk-preinit-ok")
        self.ash("r4_retire() { return 1; }; r4_done", False)
        self.reboot()
        with self.disk.open("r+b") as f:
            for offset in (-4096, -69632):
                f.seek(offset, 2)
                f.write(bytes(4096))
            f.seek(-36864, 2)
            seal = f.read(512)
            self.assertTrue(seal.startswith(b"R4DONE1 "))
            f.seek(start)
            self.assertEqual(f.read(len(payload)), payload)
        return start, payload, seal

    def test_seal_magic_cleanup(self):
        start, payload, seal = self.seal_fixture()
        for prefix in (b"X", bytes(7), b"\n \0\xff", b"R4DONE2"):
            with self.subTest(prefix=prefix):
                with self.disk.open("r+b") as f:
                    f.seek(-36864, 2)
                    f.write(prefix + seal[len(prefix):])
                self.reboot()
                self.ash("r4_journal idle", False)
                self.ash("r4_upgrade_idle", False)
                self.ash("r4_journal resume && test -s ram/mtk-cleanup && test ! -e ram/sysupgrade.tar")
                self.ash("r4_upgrade_idle", False)
                with self.disk.open("rb") as f:
                    f.seek(start)
                    self.assertEqual(f.read(len(payload)), payload)
        self.ash("touch ram/mtk-preinit-ok; r4_done && test -f ram/mtk-boot-ready")
        with self.disk.open("rb") as f:
            f.seek(start)
            self.assertEqual(f.read(len(payload)), bytes(len(payload)))
            f.seek(-36864, 2)
            self.assertEqual(f.read(512), bytes(512))
        self.reboot()
        self.ash("r4_journal resume && r4_upgrade_idle && test ! -e ram/mtk-cleanup")

    def test_seal_body_damage_blocks(self):
        start, payload, seal = self.seal_fixture()
        for index in (7, 8, seal.index(b"\n") - 1, 511):
            with self.subTest(index=index):
                broken = bytearray(seal)
                broken[:7] = bytes(7)
                broken[index] ^= 1
                with self.disk.open("r+b") as f:
                    f.seek(-36864, 2)
                    f.write(broken)
                for action in ("resume", "idle", "prepare", "cleanup"):
                    self.ash("r4_journal " + action, False)
                self.ash("touch ram/mtk-preinit-ok; r4_done", False)
                self.ash("test ! -e ram/mtk-boot-ready && test ! -e ram/mtk-cleanup")
                with self.disk.open("rb") as f:
                    f.seek(start)
                    self.assertEqual(f.read(len(payload)), payload)
                    f.seek(-36864, 2)
                    self.assertEqual(f.read(512), broken)

    def test_seal_changed_during_cleanup(self):
        start, payload, seal = self.seal_fixture()
        self.ash("r4_journal resume && touch ram/mtk-preinit-ok")
        with self.disk.open("r+b") as f:
            f.seek(-36864, 2)
            f.write(b"X")
        self.ash("r4_done", False)
        self.ash("test ! -e ram/mtk-boot-ready && test -s ram/mtk-cleanup")
        with self.disk.open("r+b") as f:
            f.seek(start)
            self.assertEqual(f.read(len(payload)), payload)
            # Even if the device record disappears, the live cleanup
            # marker must block a concurrent upgrade on this boot.
            f.seek(-36864, 2)
            f.write(bytes(len(seal)))
        self.ash("r4_upgrade_idle", False)

    def test_seal_remnant_and_unrelated_data(self):
        start, payload, seal = self.seal_fixture()
        last = seal.rindex(b" ")
        with self.disk.open("r+b") as f:
            f.seek(-36864, 2)
            f.write(bytes(last) + seal[last:])
        self.ash("r4_journal resume", False)
        self.ash("r4_upgrade_idle", False)
        with self.disk.open("r+b") as f:
            f.seek(start)
            self.assertEqual(f.read(len(payload)), payload)
            # Model an unrelated legacy volume without journal or backup.
            f.seek(start)
            f.write(bytes(len(payload)))
            f.seek(-36864, 2)
            f.write(bytes(range(256)) * 2)
        self.ash("r4_journal resume && r4_upgrade_idle && test ! -e ram/mtk-cleanup")

    def test_seal_rejects_wrong_uuid_or_missing_ready(self):
        self.ash("r4_journal prepare && r4_restore && touch ram/mtk-preinit-ok")
        self.ash("r4_retire() { return 1; }; r4_done", False)
        self.reboot()
        with self.disk.open("r+b") as f:
            f.seek(1128)
            uuid = f.read(16)
            f.seek(1128)
            f.write(bytes(16))
            f.flush()
            self.ash("r4_journal resume", False)
            f.seek(1128)
            f.write(uuid)
        self.ash("r4_journal resume && touch ram/mtk-preinit-ok")
        (self.root / "overlay/.fs_state").unlink()
        self.ash("r4_done", False)
        self.assertFalse((self.ram / "mtk-boot-ready").exists())
        self.ash("r4_journal idle", False)

    def test_discard_marker_and_second_upgrade(self):
        # Exercise the production writer. Metadata and block discovery
        # are fixtures, the install offset and readback use a regular file.
        raw = (UPGRADE / "mtk_fit.sh").read_text()
        self.script += raw[:raw.index("r4_check_archive()")].replace("/proc/sys/vm/drop_caches", "drop")
        self.script += section(UPGRADE / "mtk_fit.sh", "r4_mmc_fit()", "r4_flash_fit()").replace(
            "/tmp/mtk-reset", "ram/mtk-reset").replace("/dev/fit0", "absent0").replace("/dev/fitrw", "absent1")
        self.script += """
r4_fit_sectors() { cat size; }
fwtool() { if [ "$2" = - ]; then echo meta; else cat; fi; }
jsonfilter() { case "$4" in *compat_version*) echo 1.0;; *) echo bananapi,bpi-r4;; esac; }
v() { :; }
"""
        (self.root / "image").write_bytes(bytes.fromhex("d00dfeed") + bytes(1020) + bytes.fromhex("deadc0de"))
        self.ash('r4_mmc_fit image install disk ""')
        with self.disk.open("rb") as f:
            f.seek(1536)
            self.assertEqual(f.read(4096), b"R4RESET1\n" + bytes(4080) + b"R4END1\n")
        self.ash("r4_mmc_fit image install disk backup")
        with self.disk.open("rb") as f:
            f.seek(1536)
            self.assertEqual(gzip.decompress(f.read((self.root / "backup").stat().st_size)), self.tar.read_bytes())

    def test_wrong_image_and_corrupt_record(self):
        self.ash("r4_journal prepare")
        self.reboot()
        (self.root / "fit0").write_bytes(b"firmware-B")
        self.ash("r4_journal resume", False)
        (self.root / "fit0").write_bytes(b"firmware-A")
        with self.disk.open("r+b") as f:
            f.seek(-4096 + 32, 2)
            f.write(b"!")
        self.ash("r4_journal resume", False)
        self.assertFalse(self.tar.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
