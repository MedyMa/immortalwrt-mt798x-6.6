// SPDX-License-Identifier: GPL-2.0-only
/* BPI-R4 manual restore. Both candidate trees have already been checked.
 * Only the internal volume is the commit authority. Never rename a live root on NVMe.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/xattr.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE 2
#endif

/*
 * A one-use capability, outside both the backup and the selector. A stale
 * name (even with a reused inode) is insufficient. Neither mark by itself
 * authorizes removal. Only the replacement can consume the capability.
 */
#define RETIRE "trusted.r4.retire.v2"
#define REPLACED "trusted.r4.replaced.v2"
#define DIR_FLAGS (O_DIRECTORY | O_RDONLY | O_NOFOLLOW)
struct ticket {
	uint64_t from, to;
	unsigned char nonce[16];
	char key[102], old[20], next[20], config[65];
};

static int slot_name(const char *s)
{
	if (!strncmp(s, ".nvme-root.", 11))
		s += 11;
	else if (!strncmp(s, ".r4-root.", 9))
		s += 9;
	else
		return 0;
	return strlen(s) == 6 &&
		strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == 6;
}

static int mark(int newfd, const struct stat *root, const struct stat *next,
		const char *key, const char *from, const char *to, const char *config)
{
	struct ticket t = { .from = root->st_ino, .to = next->st_ino };

	if (!slot_name(from) || !slot_name(to) || !strcmp(from, to) ||
	    strlen(key) != sizeof(t.key) - 1 || strlen(config) != sizeof(t.config) - 1 ||
	    getrandom(t.nonce, sizeof(t.nonce), GRND_NONBLOCK) != sizeof(t.nonce))
		return -1;
	strcpy(t.key, key);
	strcpy(t.config, config);
	strcpy(t.old, from);
	strcpy(t.next, to);
	if (setxattr("/", REPLACED, &t, sizeof(t), 0))
		return -1;
	return fsetxattr(newfd, RETIRE, &t, sizeof(t), XATTR_CREATE);
}

/* Check for another bind of the old tree or a mount inside it. The
 * partition itself can also be mounted for data under /mnt. */
static int in_use(const char *slot)
{
	FILE *fp = fopen("/proc/self/mountinfo", "r");
	char *line = NULL;
	size_t cap = 0;
	int count = 0, busy = 1;

	if (!fp)
		return 1;
	while (getline(&line, &cap, fp) > 0) {
		char *p = line, *word;
		for (int i = 0; i < 5; i++) {
			if (!(word = strsep(&p, " ")))
				goto out;
			if (i >= 3)
				while (word) {
					char *part = strsep(&word, "/");
					if (!strcmp(part, slot))
						goto out;
				}
		}
		count++;
	}
	busy = !count || !feof(fp) || ferror(fp);
out:
	free(line);
	fclose(fp);
	return busy;
}

/* The directory is already quarantined on a fresh, private mount. Walk
 * by descriptors, never through symlinks or any user-configured /mnt. */
static int prune(int fd, dev_t dev, unsigned depth)
{
	struct dirent *entry;
	DIR *dir = depth < 256 ? fdopendir(fd) : NULL;
	int rc = -1;

	if (!dir) {
		close(fd);
		return -1;
	}
	for (;;) {
		struct stat st;
		int child, flags = 0;
		errno = 0;
		if (!(entry = readdir(dir))) {
			rc = errno ? -1 : 0;
			break;
		}
		const char *name = entry->d_name;
		if (!strcmp(name, ".") || !strcmp(name, ".."))
			continue;
		if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) || st.st_dev != dev)
			break;
		if (S_ISDIR(st.st_mode)) {
			child = openat(fd, name, DIR_FLAGS);
			if (child < 0 || prune(child, dev, depth + 1))
				break;
			flags = AT_REMOVEDIR;
		}
		if (unlinkat(fd, name, flags))
			break;
	}
	closedir(dir);
	return rc;
}

/* Only newly restored roots have this attribute. Old roots and devices
 * without trusted attributes must still boot, without auto-removal. */
static int pending(const char *path)
{
	struct ticket t;
	struct stat st;
	ssize_t n = lgetxattr(path, RETIRE, &t, sizeof(t));

	if (n < 0 && (errno == ENODATA || errno == ENOTSUP))
		return 0;
	if (n != sizeof(t) || lstat(path, &st) || !S_ISDIR(st.st_mode) ||
	    st.st_ino != t.to || t.config[64] || strspn(t.config, "0123456789abcdef") != 64)
		return 1;
	return puts(t.config) < 0 || fflush(stdout);
}

static int retire(const char *key, const char *slot, const char *dev, const char *config)
{
	struct ticket t, proof;
	struct stat live, disk, st;
	char path[] = "/tmp/nvme-retire.XXXXXX";
	char isolated[] = ".nvme-retired.XXXXXX";
	int oldfd, top, rootfd, quarantine, rc = 1;
	ssize_t n = getxattr("/", RETIRE, &t, sizeof(t));

	if (n < 0 && errno == ENODATA)
		return 0;
	if (n != sizeof(t) || t.old[sizeof(t.old) - 1] || t.next[sizeof(t.next) - 1] ||
	    t.key[sizeof(t.key) - 1] || !slot_name(slot) || strcmp(t.next, slot) ||
	    strcmp(t.key, key) || !slot_name(t.old) || !strcmp(t.old, slot) ||
	    access("/tmp/mtk-boot-ready", F_OK) || !access("/.nvme-trial", F_OK) ||
	    stat("/", &live) || stat(dev, &disk) || !S_ISBLK(disk.st_mode) ||
	    live.st_dev != disk.st_rdev || live.st_ino != t.to || t.from == t.to)
		return 1;

	/* No retries on a later unrelated boot, even if an old name reappears. */
	rootfd = open("/", DIR_FLAGS);
	if (rootfd < 0 || fremovexattr(rootfd, RETIRE) || syncfs(rootfd) ||
	    strncmp(t.config, config, sizeof(t.config)) || in_use(t.old) ||
	    unshare(CLONE_NEWNS) ||
	    mount(NULL, "/", NULL, MS_PRIVATE | MS_REC, NULL) || !mkdtemp(path))
		return 1;
	if (mount(dev, path, "ext4", MS_NOATIME, NULL))
		goto out;
	top = open(path, DIR_FLAGS);
	if (top < 0 || fchdir(top) || lstat(slot, &st) || st.st_dev != live.st_dev ||
	    st.st_ino != t.to || !S_ISDIR(st.st_mode))
		goto out;
	oldfd = open(t.old, DIR_FLAGS);
	if (oldfd < 0 || fstat(oldfd, &st) || st.st_dev != live.st_dev ||
	    st.st_ino != t.from ||
	    fgetxattr(oldfd, REPLACED, &proof, sizeof(proof)) != sizeof(proof) ||
	    memcmp(&t, &proof, sizeof(t)) || !mkdtemp(isolated))
		goto out;

	quarantine = open(isolated, DIR_FLAGS);
	if (quarantine < 0 || renameat(top, t.old, quarantine, "old") ||
	    fstatat(quarantine, "old", &st, AT_SYMLINK_NOFOLLOW) ||
	    !S_ISDIR(st.st_mode) || st.st_dev != live.st_dev || st.st_ino != t.from ||
	    syncfs(top) || prune(oldfd, live.st_dev, 0) ||
	    unlinkat(quarantine, "old", AT_REMOVEDIR) || rmdir(isolated) || syncfs(top))
		goto out;
	rc = 0;
out:
	/* The namespace and all descriptors also go away on process exit. */
	umount2(path, MNT_DETACH);
	rmdir(path);
	return rc;
}

static int record(const char *file, const char *line)
{
	int fd = open(file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
	if (fd < 0)
		return -1;
	int err = dprintf(fd, "%s\n", line) < 0 || fsync(fd);
	return close(fd) || err;
}

int main(int argc, char **argv)
{
	/* Run in the private staging directory on the internal volume. */
	struct stat old, next, root, candidate;
	char pair[256], final[160];
	int disk, fit, len;

	if (argc == 3 && !strcmp(argv[1], "pending"))
		return pending(argv[2]);
	if (argc == 6 && !strcmp(argv[1], "retire"))
		return retire(argv[2], argv[3], argv[4], argv[5]);
	if (argc != 7 || (strcmp(argv[1], "../.nvme-root") &&
	    strcmp(argv[1], "../.r4-nvme-root")))
		return 1;

	fit = open("..", DIR_FLAGS);
	disk = open(argv[5], DIR_FLAGS);
	if (fit < 0 || disk < 0 || stat("/", &root) || fstat(disk, &candidate) ||
	    candidate.st_dev != root.st_dev || candidate.st_ino == root.st_ino ||
	    lstat("../upper", &old) || lstat("upper", &next) ||
	    !S_ISDIR(old.st_mode) || !S_ISDIR(next.st_mode) ||
	    old.st_dev != next.st_dev || old.st_ino == next.st_ino)
		return 1;

	/* After a reset on either side of the exchange, preinit resolves the
	 * slot using the inode of the actual upper, never a timestamp. */
	len = snprintf(pair, sizeof(pair), "%s %s %ju %s %ju", argv[2], argv[3],
		       (uintmax_t)old.st_ino, argv[4], (uintmax_t)next.st_ino);
	if (len < 0 || (size_t)len >= sizeof(pair))
		return 1;
	len = snprintf(final, sizeof(final), "%s %s", argv[2], argv[4]);
	if (len < 0 || (size_t)len >= sizeof(final))
		return 1;
	/* Failure to arm cleanup must not prevent a safe restore. */
	if (mark(disk, &root, &candidate, argv[2], argv[3], argv[4], argv[6]))
		fprintf(stderr, "BPI-R4: cannot mark replacement, retaining previous NVMe root\n");
	if (record("pair", pair) || record("final", final) ||
	    syncfs(disk) || syncfs(fit) || rename("pair", argv[1]) || syncfs(fit))
		return 1;

	/* No non-atomic fallback, including on unsupported filesystems. */
	if (syscall(SYS_renameat2, AT_FDCWD, "upper", fit, "upper", RENAME_EXCHANGE))
		return 1;
	if (syncfs(fit) || rename("final", argv[1]) || syncfs(fit))
		return 2;
	return 0;
}
