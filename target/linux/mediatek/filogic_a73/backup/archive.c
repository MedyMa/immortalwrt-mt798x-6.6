// SPDX-License-Identifier: GPL-2.0-only
/* Validate one gzip stream, repair the old sysupgrade block boundary and
 * emit a conventional tar to a private file. Never extract into / here. */
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <zlib.h>

#define BLOCK 512
#define MAX_SIZE (128u << 20)
#define MAX_FILES 16384
static unsigned char in[32768], block[BLOCK];
static z_stream stream;
static int ended;
static char *names[MAX_FILES];
static size_t count;

static void fail(const char *msg)
{
	fprintf(stderr, "配置备份校验失败。%s\n", msg);
	exit(1);
}

static int read_block(void)
{
	stream.next_out = block;
	stream.avail_out = BLOCK;
	while (stream.avail_out && !ended) {
		if (!stream.avail_in) {
			stream.avail_in = fread(in, 1, sizeof(in), stdin);
			if (!stream.avail_in)
				fail("压缩包不完整或读取失败");
			stream.next_in = in;
		}
		int r = inflate(&stream, Z_NO_FLUSH);
		if (r == Z_STREAM_END)
			ended = 1;
		else if (r != Z_OK)
			fail("gzip 数据损坏或校验和错误");
		if (stream.total_out > MAX_SIZE)
			fail("解压后超过 128 MiB");
	}
	if (stream.avail_out == BLOCK)
		return 0;
	if (stream.avail_out)
		fail("归档尾部不完整");
	return 1;
}

static void emit(void)
{
	if (fwrite(block, 1, BLOCK, stdout) != BLOCK)
		fail("临时空间不足");
}

static unsigned octal(int off, int len)
{
	unsigned n = 0;
	int end = off + len;
	while (off < end && block[off] == ' ')
		off++;
	if (off == end || block[off] < '0' || block[off] > '7')
		fail("无效的 tar 字段");
	while (off < end && block[off] >= '0' && block[off] <= '7') {
		if (n > UINT_MAX / 8)
			fail("无效的 tar 长度");
		n = 8 * n + block[off++] - '0';
	}
	for (; off < end; off++)
		if (block[off] && block[off] != ' ')
			fail("无效的 tar 数值");
	return n;
}

static int safe(const char *s)
{
	if (!*s || *s == '/' || s[strlen(s)-1] == '/' || strstr(s, "//"))
		return 0;
	for (const char *p = s; *p; p++) {
		if ((unsigned char)*p < 32 || *p == 127 || *p == '\\')
			return 0;
		if (p == s || p[-1] == '/') {
			size_t len = strcspn(p, "/");
			if ((len == 1 && *p == '.') || (len == 2 && !strncmp(p, "..", 2)))
				return 0;
		}
	}
	return 1;
}

/* Preserve these application-owned links as links, even if their
 * runtime targets do not exist yet. Never resolve against the host. */
static int known_link(const char *name, const char *target)
{
	static const char history[] = "/etc/openclash/history/";

	if (!strcmp(name, "etc/samba/smb.conf"))
		return !strcmp(target, "/var/etc/smb.conf");
	if (!strcmp(name, "etc/openclash/clash"))
		return !strcmp(target, "/etc/openclash/core/clash_meta");
	if (!strcmp(name, "etc/openclash/cache.db") &&
	    !strncmp(target, history, sizeof(history) - 1)) {
		const char *file = target + sizeof(history) - 1;
		size_t len = strlen(file);

		return len > 3 && *file != '.' && !strchr(file, '/') &&
			safe(file) && !strcmp(file + len - 3, ".db");
	}
	return 0;
}

static int cmp(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static void check_names(void)
{
	qsort(names, count, sizeof(*names), cmp);
	for (size_t i = 0; i < count; i++) {
		if (i && !strcmp(names[i], names[i-1]))
			fail("归档有重复文件");
		char path[PATH_MAX], *key = path;
		strcpy(path, names[i]);
		for (char *p = path; (p = strchr(p, '/')); p++) {
			*p = 0;
			if (bsearch(&key, names, count, sizeof(*names), cmp))
				fail("文件与目录冲突");
			*p = '/';
		}
	}
}

/* Commit only an already checked local export. Keep both directories
 * pinned and never fall back to copying over an existing destination. */
static int publish(const char *stage, const char *name)
{
	struct stat st;
	int dir, parent = -1, file = -1, rc = 1;

	if (!*name || strchr(name, '/') || !strcmp(name, ".") || !strcmp(name, ".."))
		return 1;
	dir = open(stage, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
	if (dir < 0)
		goto out;
	parent = openat(dir, "..", O_RDONLY | O_DIRECTORY);
	if (parent < 0)
		goto out;
	file = openat(dir, "backup", O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	if (file < 0 || fstat(file, &st) || !S_ISREG(st.st_mode) ||
	    st.st_nlink != 1 || st.st_size <= 0 || fsync(file))
		goto out;
	if (!fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW)) {
		if (!S_ISREG(st.st_mode))
			goto out;
	} else if (errno != ENOENT) {
		goto out;
	}
	if (renameat(dir, "backup", parent, name))
		goto out;
	if (fsync(parent)) {
		fprintf(stderr, "备份已替换，但目录同步失败，请核对目标文件。\n");
		rc = 2;
	} else {
		rc = 0;
	}
out:
	if (rc == 1)
		fprintf(stderr, "备份未替换，请检查目标路径及剩余空间。\n");
	if (file >= 0)
		close(file);
	if (parent >= 0)
		close(parent);
	if (dir >= 0)
		close(dir);
	return rc;
}

/* On the live overlay even extracting an identical lower file copies it up.
 * Compare regular files only. Links, shared inodes and uncertain metadata
 * go through the normal restore. The whole post-image is still verified. */
static int identical(int a, int b)
{
	struct stat src, dst;
	unsigned char buf[sizeof(in)];
	ssize_t n;

	if (a < 0 || b < 0 || fstat(a, &src) || fstat(b, &dst) ||
	    !S_ISREG(src.st_mode) || src.st_mode != dst.st_mode ||
	    dst.st_nlink != 1 || src.st_uid != dst.st_uid || src.st_gid != dst.st_gid ||
	    src.st_mtime != dst.st_mtime || src.st_size != dst.st_size)
		return 0;
	while ((n = read(a, in, sizeof(in))) > 0)
		if (read(b, buf, n) != n || memcmp(in, buf, n))
			return 0;
	return !n && read(b, buf, 1) == 0;
}

static int changed(const char *root)
{
	char name[PATH_MAX + 1];
	int src = open("data", O_DIRECTORY | O_RDONLY | O_NOFOLLOW);
	int dst = open(root, O_DIRECTORY | O_RDONLY | O_NOFOLLOW);
	int flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK;

	if (src < 0 || dst < 0)
		return 1;
	while (fgets(name, sizeof(name), stdin)) {
		size_t len = strlen(name);
		if (!len || name[len - 1] != '\n')
			return 1;
		name[len - 1] = 0;
		if (!safe(name))
			return 1;
		int a = openat(src, name, flags), b = openat(dst, name, flags);
		int same = identical(a, b);
		if (a >= 0)
			close(a);
		if (b >= 0)
			close(b);
		if (!same && puts(name) < 0)
			return 1;
	}
	return !feof(stdin) || ferror(stdin) || fflush(stdout);
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "--changed"))
		return changed(argv[2]);
	if (argc == 4 && !strcmp(argv[1], "--publish"))
		return publish(argv[2], argv[3]);
	int local = argc == 2 && !strcmp(argv[1], "--local");
	if (argc != 1 && !local)
		return 1;
	static const unsigned char zero[BLOCK];
	char name[PATH_MAX] = "", link[101];
	int pad = 0, zeros = 0, longname = 0;
	if (inflateInit2(&stream, 15 + 16) != Z_OK)
		fail("无法初始化解压");
	while (read_block()) {
		if (!memcmp(block, zero, BLOCK)) {
			zeros++;
			continue;
		}
		if (zeros) {
			if (zeros != 1 || !pad)
				fail("归档提前结束或存在额外数据");
			fprintf(stderr, "已识别旧版多余的填充块，将检查后续原始配置。\n");
			zeros = 0;
		}
		unsigned sum = 0;
		for (int i = 0; i < BLOCK; i++)
			sum += (i >= 148 && i < 156) ? 32 : block[i];
		if (sum != octal(148, 8) || memcmp(block+257, "ustar", 5))
			fail("tar 头损坏或格式不支持");
		unsigned size = octal(124, 12);
		int type = block[156];
		if (size > MAX_SIZE || (octal(100, 8) & 07000))
			fail("文件过大或权限不受支持");
		pad = 0;
		if (type == 'L') {
			if (longname || !size || size > sizeof(name))
				fail("长文件名无效");
			emit();
			for (unsigned i = 0; i < size; i += BLOCK) {
				if (!read_block())
					fail("长文件名缺失");
				memcpy(name+i, block, size-i < BLOCK ? size-i : BLOCK);
				emit();
			}
			if (strnlen(name, size) != size-1)
				fail("长文件名不完整");
			longname = 1;
			continue;
		}
		if (!longname) {
			if (!block[262] && block[345])
				snprintf(name, sizeof(name), "%.155s/%.100s", block+345, block);
			else
				snprintf(name, sizeof(name), "%.100s", block);
		}
		longname = 0;
		if (!safe(name) || count == MAX_FILES)
			fail("路径异常或条目过多");
		if (type == '2') {
			snprintf(link, sizeof(link), "%.100s", block+157);
			if (size || (!local && !safe(link) && !known_link(name, link))) {
				fprintf(stderr, "配置备份校验失败。不支持的符号链接 /%s\n", name);
				return 1;
			}
		} else if (type && type != '0') {
			fail("仅支持配置文件和允许的符号链接");
		}
		if (!(names[count++] = strdup(name)))
			fail("内存不足");
		pad = size && !(size % BLOCK) &&
			(!strcmp(name, "etc/uci-defaults/10_disable_services") ||
			 !strcmp(name, "etc/backup/installed_packages.txt"));
		emit();
		for (unsigned i = 0; i < size; i += BLOCK) {
			if (!read_block() || (size-i < BLOCK &&
			    memcmp(block + (size-i), zero, BLOCK-(size-i))))
				fail("文件数据不完整或填充异常");
			emit();
		}
	}
	if (stream.avail_in || fgetc(stdin) != EOF || ferror(stdin))
		fail("压缩包包含额外数据或读取失败");
	inflateEnd(&stream);
	if (zeros < 2 || longname || !count)
		fail("空包或缺少完整的归档结束标记");
	check_names();
	memset(block, 0, BLOCK);
	emit();
	emit();
	if (fflush(stdout))
		fail("写入临时归档失败");
	return 0;
}
