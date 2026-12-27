// SPDX-License-Identifier: GPL-2.0-or-later
/* Read current MT7990 AP affiliations. No persistent cache or IP inference. */
#include <dirent.h>
#include <errno.h>
#include <linux/sockios.h>
#include <linux/wireless.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define MLD_QUERY 0x4d31
#define MAC_TABLE 0x8bff
#define MAX_ROWS 544
#define ROW 18
#define MAP_SIZE (4 + MAX_ROWS * ROW)

static bool valid_mac(const unsigned char *addr)
{
	static const unsigned char zero[6];

	return !(addr[0] & 1) && memcmp(addr, zero, 6);
}

static bool ap_name(const char *name)
{
	if (strncmp(name, "ra", 2))
		return false;
	name += 2;
	if (*name == 'i' || *name == 'x')
		name++;
	size_t n = strspn(name, "0123456789");
	return n && n <= 2 && !name[n];
}

static void write_mac(const unsigned char *m)
{
	printf(",\"%02x:%02x:%02x:%02x:%02x:%02x\"",
	       m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void snapshot(int fd, const char *name, unsigned *rows)
{
	/* Legacy handlers may ignore the requested size. Never parse an
	 * unversioned table, a partial row or a different BSS. */
	static unsigned char table[UINT16_MAX];
	struct iwreq req = {};
	struct ifreq addr = {};
	unsigned char ap[6];

	memcpy(req.ifr_name, name, strlen(name) + 1);
	memcpy(addr.ifr_name, name, strlen(name) + 1);
	if (ioctl(fd, SIOCGIFHWADDR, &addr) < 0)
		return;
	memcpy(ap, addr.ifr_hwaddr.sa_data, 6);
	if (!valid_mac(ap))
		return;
	memset(table, 0, MAP_SIZE);
	req.u.data.pointer = table;
	req.u.data.length = MAP_SIZE;
	req.u.data.flags = MLD_QUERY;
	if (ioctl(fd, MAC_TABLE, &req) < 0)
		return;
	unsigned len = req.u.data.length;
	if (len < 4 || len > MAP_SIZE || (len - 4) % ROW || memcmp(table, "BML1", 4))
		return;
	if (ioctl(fd, SIOCGIFHWADDR, &addr) < 0 || memcmp(ap, addr.ifr_hwaddr.sa_data, 6))
		return;
	for (unsigned i = 4; i < len; i += ROW) {
		const unsigned char *link = table + i + 6, *owner = link + 6;
		if (memcmp(table + i, ap, 6) || !valid_mac(link) || !valid_mac(owner) ||
		    !memcmp(link, ap, 6) || !memcmp(owner, ap, 6))
			continue;
		if (*rows >= MAX_ROWS) {
			/* Incomplete input must not hide a conflicting owner. */
			*rows = MAX_ROWS + 1;
			return;
		}
		printf("%s[\"%s\"", *rows ? "," : "", name);
		write_mac(ap);
		write_mac(link);
		write_mac(owner);
		putchar(']');
		(*rows)++;
	}
}

int main(void)
{
	unsigned rows = 0;
	DIR *dir;
	struct dirent *entry;
	int fd;

	if (access("/sys/module/mt_wifi/parameters/be14_identity_abi", F_OK) ||
	    !(dir = opendir("/sys/class/net"))) {
		puts("[]");
		return 0;
	}
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		closedir(dir);
		return 1;
	}
	putchar('[');
	while (rows <= MAX_ROWS) {
		errno = 0;
		entry = readdir(dir);
		if (!entry) {
			if (errno)
				rows = MAX_ROWS + 1;
			break;
		}
		if (ap_name(entry->d_name))
			snapshot(fd, entry->d_name, &rows);
	}
	close(fd);
	closedir(dir);
	if (rows > MAX_ROWS)
		return 1;
	puts("]");
	return 0;
}
