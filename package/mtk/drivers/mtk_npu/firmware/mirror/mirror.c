// SPDX-License-Identifier: BSD-3-Clause
#include "mirror.h"

#define DPDK_MAGIC 0x52344d31u
#define DPDK_HEADERS 128u
#define DPDK_STRIDE 24u

_Static_assert(sizeof(unsigned int) == 4, "TOPS mailbox word");

/* CX0 reads a bounded 192-byte rule bank then one 40-byte tuple per
 * cache miss. Cache tags include all 40 bytes and require an exact rule bank match.
 * Compute the receipt from the same local copy used for classification.
 */
static inline __attribute__((always_inline)) unsigned int
flow_match(const volatile unsigned char *rule, const volatile unsigned char *tuple)
{
	unsigned int i, bits = rule[1];
	unsigned int port = (tuple[4] << 8) | tuple[5];

	if (!rule[0] || rule[0] != tuple[0] ||
	    (rule[2] && rule[2] != tuple[1]) ||
	    port < ((rule[4] << 8) | rule[5]) ||
	    port > ((rule[6] << 8) | rule[7]) ||
	    bits > (rule[0] == 4 ? 32 : 128))
		return 0;
	for (i = 0; bits >= 8; bits -= 8, ++i)
		if (rule[8+i] != tuple[22+i])
			return 0;
	return !bits || !((rule[8+i] ^ tuple[22+i]) >> (8-bits));
}

int mirror_net(volatile unsigned char *page, volatile unsigned int words[4])
{
	unsigned int i, count = words[1], ipv4 = 0, ipv6 = 0, arp = 0, vlan = 0;
	unsigned int start, end, elapsed;
	unsigned int flow = words[3] == 0x35464c57u;
	unsigned int result, check = 2166136261u ^ words[2] ^ count;

	if (words[0] != DPDK_MAGIC)
		return 0;
	/* Count zero with the page cookie is a read-only discovery request. */
	if (!count && words[3] == 0x52345031u) {
		words[3] = 0x0005d000; /* v5, offset 0xd000 */
		words[0] = ~DPDK_MAGIC;
		return 1;
	}
	words[0] = 0;
	if (!page || !count || count > (flow ? 8 : DPDK_HEADERS) || (!flow && words[3]))
		return 1;
	/* Unsigned subtraction covers one CCOUNT wrap. Measure only the
	 * header scan, including the integrity check, not AP mailbox latency.
	 */
	__asm__ volatile("rsr.ccount %0" : "=a"(start) : : "memory");
	if (flow) {
		/* Only CX0 writes lines 24..28. AP input ends at byte 3072.
		 * Eight exact-match slots of 42 bytes start at 3328. The
		 * cookie on line 31 and the dispatcher's input stay untouched.
		 * Input checksumming is unchanged, including on cache hits.
		 */
		volatile unsigned char *rules = page + DPDK_HEADERS * DPDK_STRIDE;
		volatile unsigned char *tuple = rules + 8 * 24;
		volatile unsigned char *cache = rules + 256;
		unsigned int j, changed = 0;

		check ^= 0x35464c57u;
		result = 0;
		for (i = 0; i < 8 * 24; i++) {
			unsigned char b = *page++;
			changed |= rules[i] ^ b;
			rules[i] = b;
			check = (check ^ b) * 16777619u;
		}
		if (changed)
			for (i = 0; i < 8; i++)
				cache[42 * i + 41] = 0;
		for (i = 0; i < count; i++) {
			volatile unsigned char *slot;
			unsigned int hash = 0, id;

			for (j = 0; j < 40; j++) {
				unsigned char b = *page++;
				tuple[j] = b;
				hash = hash * 33 + b;
				check = (check ^ b) * 16777619u;
			}
			slot = cache + 42 * ((hash ^ (hash >> 16)) & 7);
			j = 0;
			if (slot[41] == 1)
				while (j < 40 && tuple[j] == slot[j])
					j++;
			if (j == 40 && slot[40] <= 8) {
				id = slot[40];
			} else {
				id = 0;
				for (j = 0; j < 8; j++)
					if (flow_match(rules + j * 24, tuple)) {
						id = j + 1;
						break;
					}
				slot[41] = 0;
				for (j = 0; j < 40; j++)
					slot[j] = tuple[j];
				slot[40] = id;
				slot[41] = 1;
			}
			result |= id << (4 * i);
		}
		goto done;
	}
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
done:
	__asm__ volatile("rsr.ccount %0" : "=a"(end) : : "memory");
	elapsed = end - start;
	/* Keep the sequence echo and bind the cycle delta to the receipt.
	 * Discovery still uses a fixed signature. */
	words[1] = (check ^ elapsed) * 16777619u ^ result;
	words[3] = result;
	words[0] = ~DPDK_MAGIC ^ elapsed;
	return 1;
}
