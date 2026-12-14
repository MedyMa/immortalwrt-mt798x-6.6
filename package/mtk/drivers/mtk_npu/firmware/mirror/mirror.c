// SPDX-License-Identifier: BSD-3-Clause
#include "mirror.h"

#define DPDK_MAGIC 0x52344d31u
#define DPDK_HEADERS 128u
#define DPDK_STRIDE 24u

_Static_assert(sizeof(unsigned int) == 4, "TOPS mailbox word");

int mirror_net(volatile unsigned char *page, volatile unsigned int words[4])
{
	unsigned int i, count = words[1], ipv4 = 0, ipv6 = 0, arp = 0, vlan = 0;
	unsigned int start, end, elapsed;
	unsigned int result, check = 2166136261u ^ words[2] ^ count;

	if (words[0] != DPDK_MAGIC)
		return 0;
	/* Count zero with the page cookie is a read-only discovery request. */
	if (!count && words[3] == 0x52345031u) {
		words[3] = 0x0004d000; /* v4, offset 0xd000 */
		words[0] = ~DPDK_MAGIC;
		return 1;
	}
	words[0] = 0;
	if (!page || !count || count > DPDK_HEADERS || words[3])
		return 1;
	/* Unsigned subtraction covers one CCOUNT wrap. Measure only the
	 * header scan, including the integrity check, not AP mailbox latency.
	 */
	__asm__ volatile("rsr.ccount %0" : "=a"(start) : : "memory");
	for (i = 0; i < count; ++i) {
		unsigned char h[DPDK_STRIDE];
		unsigned int j, len, at = 13, type;

		/* Classify the same bytes we acknowledge, never a second SRAM read. */
		for (j = 0; j < DPDK_STRIDE; ++j) {
			h[j] = *page++;
			check = (check ^ h[j]) * 16777619u;
		}
		len = h[0];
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
	result = ipv4 | (ipv6 << 8) | (arp << 16) | (vlan << 24);
	__asm__ volatile("rsr.ccount %0" : "=a"(end) : : "memory");
	elapsed = end - start;
	/* Keep the sequence echo and bind the cycle delta to the receipt.
	 * Discovery still uses a fixed signature. */
	words[1] = (check ^ elapsed) * 16777619u ^ result;
	words[3] = result;
	words[0] = ~DPDK_MAGIC ^ elapsed;
	return 1;
}
