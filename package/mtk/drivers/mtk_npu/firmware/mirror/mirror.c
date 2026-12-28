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

#define ACCOUNT 0x36434341u
#define TOTALS 2048u
#define TOTAL_SIZE 384u
typedef unsigned int word;

static inline __attribute__((always_inline)) void
add(volatile word *out, word index, word lo, word hi)
{
	volatile word *p = out + index * 2;
	word sum = p[0] + lo;

	p[0] = sum;
	p[1] += hi + (sum < lo);
}

/* AP input ends at 1728, output uses three private 128-byte lines.
 * A bounded reduction with no dynamic addressing outside this batch. */
static inline __attribute__((always_inline)) word
account(volatile unsigned char *page, word count, word check)
{
	volatile word *out = (volatile word *)(page + TOTALS);
	volatile unsigned char *ids = page + TOTALS + 348;
	word i, j, best = 0;

	for (i = 0; i < 192 + count * 48; i++)
		check = (check ^ page[i]) * 16777619u;
	for (i = 0; i < TOTAL_SIZE / 4; i++)
		out[i] = 0;
	for (i = 0; i < count; i++) {
		volatile unsigned char *t = page + 192 + i * 48;
		volatile word *bytes = (volatile word *)(t + 40);
		word id = 0, client = t[38] & 31;
		word lo = bytes[0], hi = bytes[1];

		for (j = 0; j < 8; j++)
			if (flow_match(page + j * 24, t)) {
				id = j + 1;
				break;
			}
		ids[i] = id;
		add(out, client, lo, hi);
		add(out, 32 + (t[1] == 17), lo, hi);
		add(out, 34 + id, lo, hi);
	}
	for (i = 1; i < 32; i++)
		if (out[i*2+1] > out[best*2+1] ||
		    (out[i*2+1] == out[best*2+1] && out[i*2] > out[best*2]))
			best = i;
	out[86] = best;
	for (i = 0; i < TOTAL_SIZE; i++)
		check = (check ^ page[TOTALS + i]) * 16777619u;
	for (i = 0; i < TOTAL_SIZE; i += 128)
		__asm__ volatile("memw; dhwb %0, 0; memw" :: "a"(page + TOTALS + i) : "memory");
	return check;
}

int mirror_net(volatile unsigned char *page, volatile unsigned int words[4])
{
	unsigned int i, count = words[1], ipv4 = 0, ipv6 = 0, arp = 0, vlan = 0;
	unsigned int start, end, elapsed;
	unsigned int delta = words[3] == ACCOUNT;
	unsigned int flow = words[3] == 0x35464c57u;
	unsigned int result, check = 2166136261u ^ words[2] ^ count;

	if (words[0] != DPDK_MAGIC)
		return 0;
	/* Count zero with the page cookie is a read-only discovery request. */
	if (!count && words[3] == 0x52345031u) {
		words[3] = 0x0006d000; /* v6, offset 0xd000 */
		words[0] = ~DPDK_MAGIC;
		return 1;
	}
	words[0] = 0;
	if (!page || !count || count > (delta ? 32 : flow ? 8 : DPDK_HEADERS) ||
	    (!delta && !flow && words[3]))
		return 1;
	/* Unsigned subtraction covers one CCOUNT wrap. Measure only the
	 * header scan, including the integrity check, not AP mailbox latency.
	 */
	__asm__ volatile("rsr.ccount %0" : "=a"(start) : : "memory");
	if (delta) {
		check = account(page, count, check ^ ACCOUNT);
		result = ACCOUNT;
		goto done;
	}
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
