/* SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-only */
#ifndef DPDK_MIRROR_H
#define DPDK_MIRROR_H
#include <linux/types.h>
#include <linux/ioctl.h>

/* Fixed layout for 32/64-bit clients. Two VLAN tags fit in 22 bytes. */
#define DPDK_BATCH 128
struct dpdk_header {
	__u8 len;
	__u8 data[22];
	__u8 reserved;
};
struct dpdk_batch {
	__u32 count;
	__u8 ipv4, ipv6, arp, tagged;
	struct dpdk_header frame[DPDK_BATCH];
};
#define DPDK_CLASSIFY _IOWR('R', 0x71, struct dpdk_batch)
/* Same layout, require an acknowledgement bound to this batch. */
#define DPDK_CLASSIFY_VERIFIED _IOWR('R', 0x72, struct dpdk_batch)

/* v5: fixed-size, network-order tuples. IPv4 uses the first four bytes.
 * One result nibble per tuple: zero for no match, 1..8 for the first rule.
 * No application payload, variable offsets or firmware pointers cross ABI.
 */
#define DPDK_FLOWS 8
#define DPDK_RULES 8
struct dpdk_tuple {
	__u8 family, proto, sport[2], dport[2], src[16], dst[16], pad[2];
};
struct dpdk_rule {
	__u8 family, bits, proto, pad, first[2], last[2], dst[16];
};
struct dpdk_flow_batch {
	__u32 count, result;
	struct dpdk_rule rule[DPDK_RULES];
	struct dpdk_tuple tuple[DPDK_FLOWS];
};
#define DPDK_FLOW_CLASSIFY _IOWR('R', 0x73, struct dpdk_flow_batch)

/* v6. The host assigns compact client indices for one batch. The final
 * two tuple bytes are client index and CT direction. LE byte counters
 * are pairs of 32-bit words on both sides, with no ABI alignment holes. */
#define DPDK_DELTAS 32
struct dpdk_delta {
	struct dpdk_tuple tuple;
	__u32 lo, hi;
};
struct dpdk_totals {
	__u32 client[32][2], protocol[2][2], rule[9][2];
	__u32 largest;
	__u8 match[32];
	__u32 reserved[1];
};
struct dpdk_delta_batch {
	__u32 count;
	struct dpdk_rule rule[DPDK_RULES];
	struct dpdk_delta delta[DPDK_DELTAS];
	struct dpdk_totals totals;
};
#define DPDK_ACCOUNT _IOWR('R', 0x74, struct dpdk_delta_batch)

/* Optional host receipt for one validated ACC6 exchange. No new SRAM
 * layout or firmware opcode. Times are monotonic ns, low word first.
 */
struct dpdk_account_receipt {
	__u32 version, generation, net_acks, clock_hz;
	__u32 sequence, count, ack[4];
	__u32 send[2], done[2];
};
struct dpdk_account_trace {
	struct dpdk_delta_batch batch;
	struct dpdk_account_receipt receipt;
};
#define DPDK_ACCOUNT_TRACE _IOWR('R', 0x80, struct dpdk_account_trace)

/* Only the selector and fresh challenge are inputs. The driver builds
 * the ACC6 records from its own sealed, one-shot WDMA ASM observation.
 * No packet data, pointers, forwarding configuration or DMA addresses.
 */
struct dpdk_asm_trace {
	__u32 generation, token, source;
	__u8 challenge[16];
	struct dpdk_account_trace trace;
};
#define DPDK_ASM_TRACE _IOWR('R', 0x81, struct dpdk_asm_trace)
#endif
