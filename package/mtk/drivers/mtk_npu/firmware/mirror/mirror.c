// SPDX-License-Identifier: BSD-3-Clause
#include "mirror.h"

#define DPDK_MAGIC 0x52344d31u
#define DPDK_HEADERS 128u
#define DPDK_STRIDE 24u

_Static_assert(sizeof(unsigned int) == 4, "TOPS mailbox word");

int mirror_net(volatile unsigned char *page, volatile unsigned int words[4])
{
	unsigned int i, count = words[1], ipv4 = 0, ipv6 = 0, arp = 0, vlan = 0;

	if (words[0] != DPDK_MAGIC)
		return 0;
	/* Count zero with the page cookie is a read-only discovery request. */
	if (!count && words[3] == 0x52345031u) {
		words[3] = 0xd000;
		words[0] = ~DPDK_MAGIC;
		return 1;
	}
	words[0] = 0;
	if (!page || !count || count > DPDK_HEADERS || words[3])
		return 1;
	for (i = 0; i < count; ++i) {
		volatile unsigned char *h = page + i * DPDK_STRIDE;
		unsigned int len = h[0], at = 13, type;

		if (len > 22 || h[23])
			return 1;
		if (len < 14)
			continue;
		type = ((unsigned int)h[at] << 8) | h[at + 1];
		vlan += type == 0x8100 || type == 0x88a8;
		while ((type == 0x8100 || type == 0x88a8) && at + 5 <= len) {
			at += 4;
			type = ((unsigned int)h[at] << 8) | h[at + 1];
		}
		ipv4 += type == 0x0800;
		ipv6 += type == 0x86dd;
		arp += type == 0x0806;
	}
	words[3] = ipv4 | (ipv6 << 8) | (arp << 16) | (vlan << 24);
	words[0] = ~DPDK_MAGIC;
	return 1;
}
