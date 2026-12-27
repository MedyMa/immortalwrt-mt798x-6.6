// SPDX-License-Identifier: GPL-2.0-or-later
/* Compact local bridge evidence for the station census. A partial dump must
 * never turn two conflicting entries into a single trusted association. */
#include <errno.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Native byte order, fixed width. VID zero means no VLAN attribute.
 * Preserve even rejected entries as a veto against a second match. */
struct record {
	uint32_t master, port;
	uint16_t vid, age;
	uint8_t mac[6];
	uint8_t reserved[2];
};

_Static_assert(sizeof(struct record) == 20, "FDB1 record size");

static int emit(const struct nlmsghdr *h, unsigned hz)
{
	const struct ndmsg *nd = NLMSG_DATA(h);
	struct record row = { .age = UINT16_MAX };
	struct nda_cacheinfo cache = {};
	uint32_t ext = 0;
	const struct rtattr *a;
	int left = (int)h->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*nd));
	unsigned seen = 0;
	enum { MASTER = 1, MAC = 2, VID = 4, STATS = 8, EXT = 16, REMOTE = 32 };

	if (left < 0 || nd->ndm_family != AF_BRIDGE)
		return -1;
	a = (const struct rtattr *)((const char *)nd + NLMSG_ALIGN(sizeof(*nd)));
	for (; RTA_OK(a, left); a = RTA_NEXT(a, left)) {
		unsigned bit;
		size_t size;
		void *dest;

		switch (a->rta_type & NLA_TYPE_MASK) {
		case NDA_MASTER:
			bit = MASTER; dest = &row.master; size = sizeof(row.master); break;
		case NDA_LLADDR:
			bit = MAC; dest = row.mac; size = sizeof(row.mac); break;
		case NDA_VLAN:
			bit = VID; dest = &row.vid; size = sizeof(row.vid); break;
		case NDA_CACHEINFO:
			bit = STATS; dest = &cache; size = sizeof(cache); break;
		case NDA_FLAGS_EXT:
			bit = EXT; dest = &ext; size = sizeof(ext); break;
		case NDA_DST:
			seen |= REMOTE;
			continue;
		default:
			continue;
		}
		if ((seen & bit) || RTA_PAYLOAD(a) != size || (a->rta_type & NLA_F_NET_BYTEORDER))
			return -1;
		memcpy(dest, RTA_DATA(a), size);
		seen |= bit;
	}
	if (left)
		return -1;
	if (!(seen & MASTER))
		return 0;
	if (!row.master || !(seen & MAC))
		return -1;
	if ((row.mac[0] & 1) || !memcmp(row.mac, (uint8_t[6]){}, 6))
		return 0;
	if (nd->ndm_state == NUD_REACHABLE && !(nd->ndm_flags & ~NTF_OFFLOADED) &&
	    !ext && !(seen & REMOTE) && (seen & STATS) && nd->ndm_ifindex > 0 &&
	    (!(seen & VID) || (row.vid && row.vid <= 4094)) && cache.ndm_updated / hz < 300) {
		row.age = cache.ndm_updated / hz;
		row.port = nd->ndm_ifindex;
	}
	return fwrite(&row, sizeof(row), 1, stdout) == 1 ? 0 : -1;
}

static int dump(int fd, unsigned hz)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct {
		struct nlmsghdr h;
		struct ifinfomsg ifm;
	} req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
		       .nlmsg_type = RTM_GETNEIGH, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
		       .nlmsg_seq = 1 },
		.ifm = { .ifi_family = AF_BRIDGE },
	};
	static _Alignas(struct nlmsghdr) unsigned char buf[65536];
	unsigned count = 0;

	if (sendto(fd, &req, req.h.nlmsg_len, 0, (struct sockaddr *)&kernel,
	           sizeof(kernel)) != (ssize_t)req.h.nlmsg_len || fwrite("FDB1", 4, 1, stdout) != 1)
		return -1;
	for (;;) {
		struct sockaddr_nl from = {};
		socklen_t len = sizeof(from);
		ssize_t n = recvfrom(fd, buf, sizeof(buf), MSG_TRUNC, (struct sockaddr *)&from, &len);
		struct nlmsghdr *h;

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0 || (size_t)n > sizeof(buf) || len != sizeof(from) ||
		    from.nl_family != AF_NETLINK || from.nl_pid)
			return -1;
		unsigned left = n;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
			if (h->nlmsg_seq != req.h.nlmsg_seq || (h->nlmsg_flags & NLM_F_DUMP_INTR) ||
			    NLMSG_ALIGN(h->nlmsg_len) > left)
				return -1;
			if (h->nlmsg_type == NLMSG_DONE) {
				int status;
				if (h->nlmsg_len < NLMSG_LENGTH(sizeof(status)) || NLMSG_ALIGN(h->nlmsg_len) != left)
					return -1;
				memcpy(&status, NLMSG_DATA(h), sizeof(status));
				return status || fflush(stdout) || ferror(stdout) ? -1 : 0;
			}
			if (h->nlmsg_type != RTM_NEWNEIGH || ++count > 65536 || emit(h, hz))
				return -1;
		}
		if (left)
			return -1;
	}
}

int main(void)
{
	long hz = sysconf(_SC_CLK_TCK);
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0 || hz <= 0 || hz > 1000000)
		return 1;
	alarm(1);
	int rc = dump(fd, hz);
	close(fd);
	return rc != 0;
}
