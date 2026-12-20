#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the real TOPS observer against synthetic WED, HPDMA and TDMA.

Tests control-flow and counters only. They cannot prove the descriptor
formats, visibility of writes, packet rate, or independence on silicon.
"""
from pathlib import Path
import os
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
fw = root / 'firmware/unicast'
platform = (fw / 'platform.h').read_text()
# Replace the five Xtensa primitives. Keep the transport, parser and rings.
platform = platform[:platform.index('static inline u32 ccount')] + r'''
static u32 tick, step = 17;
static u32 ccount(void) { return tick += step; }
static u32 prid(void) { return 0; }
static void memw(void) { __asm__ volatile("" ::: "memory"); }
static u32 rd(u32);
static void wr(u32, u32);
''' + platform[platform.index('#define WDT_KEY'):]
mgmt = (fw / 'mgmt.c').read_text()
offload = (fw / 'offload.c').read_text()
source = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#define MGMT
''' + platform + (fw / 'unicast.h').read_text().replace('#include "platform.h"', '') + '''
#include "flow.h"
''' + offload[offload.index('struct counters {'):offload.index('void tops_main(')] + \
    mgmt[mgmt.index('struct state {'):mgmt.index('void tops_main(')] + r'''
#define DDR 0x44000000u
#define HOST (DDR + 0x340000)
#define KEY (DDR + 0x39f000)
static int private_tx(u32 a)
{
	for (u32 i = 0; i < 3; ++i)
		if (a >= SH_TX(i,0) && a < SH_TX(i,0) + 2048 * SH_SLOTS && !(a & 2047))
			return 1;
	return 0;
}
#define DIR (DDR + 0x380000)
#define HDR (DDR + 0x300000)
#define RINGS (DDR + 0x80000)
#define DATA (DDR + 0x200000)
#define DRAM (DDR + 0x400000)
#define MASK 511
static u32 ddr[0x400000 / 4], cores[0x340000 / 4], wed[0x6000 / 4];
static u32 netsys[0x8000 / 4], dm[8192], ap[512], wd;
static u32 hp_delay, drift, drift_events, guarded, end_src, end_dst;
static u32 expire, at_transfer, seen_transfers;
static u32 injected, change, transfer_count, flipped, failed, stuck;
static u32 next_ring, damage, fault, writes, armed, ready, bad, trigger, revoke_word;
static struct sh_reader x[3];
static struct sh_out o;
static u32 teardown_race, stuck_reader, delay_ack;
static u32 late_reg, late_bits, sticky_reg, sticky_en;
static u32 *word(u32 a)
{
	assert(!(a & 3));
	if (a >= DDR && a < DRAM)
		return &ddr[(a - DDR) / 4];
	if (a >= 0x09600000u && a < 0x09940000u)
		return &cores[(a - 0x09600000u) / 4];
	if (a >= SH_WED(0) && a < SH_WED(3))
		return &wed[(a - SH_WED(0)) / 4];
	if (a >= NETSYS && a < NETSYS + sizeof(netsys))
		return &netsys[(a - NETSYS) / 4];
	if (a >= DTCM && a < DTCM + sizeof(dm))
		return &dm[(a - DTCM) / 4];
	if (a >= 0x09110000 && a < 0x09110000 + sizeof(ap))
		return &ap[(a - 0x09110000) / 4];
	if (a == WDT_RESTART(4))
		return &wd;
	fprintf(stderr, "unknown address %x\n", a);
	abort();
}
#define SET(a, v) (*word(a) = (v))
static u32 rd(u32 a)
{
	if (guarded) {
		assert((a >= SH_WORK(0) + 2048 && a < end_src) ||
		       (a >= SH_TX(0,0) && a < end_dst));
	}
	if (a == TXRING + (TXN - 1) * 32 + 4 && late_reg && *word(STOP)) {
		/* A fault during the last descriptor read must still be observed. */
		*word(late_reg) |= late_bits;
		late_reg = 0;
	}
	if (a == SH_READY && ready == 1 && *word(SH_BEGIN) && !*word(SH_READY)) {
		ready = 2;
		assert(!sh_canary(&o));
	}
	if (a == SH_DRAINED && ready == 2 && *word(SH_DRAIN) && !*word(SH_DRAINED)) {
		for (u32 r = 0; r < 3; r++)
			if (r + 1 != stuck_reader)
				SET(SH_FROZEN(r), 1);
		if (sh_empty(&o)) {
			sh_output_report(&o);
			tick += delay_ack;
			SET(SH_DRAINED, 1);
		}
	}
	if (a == trigger) {
		trigger = 0;
		return (*word(a))++;
	}
	return *word(a);
}
static void hp(u32 ch)
{
	u32 a = rd(ch + HP_SRC), b = rd(ch + HP_DST), n = rd(ch + HP_NUM) * 16;
	assert(a >= DDR && a < DRAM && !(a & 15) && n && n <= 1552 && a + n <= DRAM);
	assert(!(b & 15) && ((b >= 0x09720000u && b + n <= 0x0972c000u) || private_tx(b)));
	assert((a >= DIR && a + n <= DIR + 32768) ||
	       (a >= HOST && a + n <= HOST + 32768) ||
	       (a >= RINGS && a + n <= RINGS + 9 * 0x10000) ||
	       (a >= HDR && a + n <= HDR + 65536) ||
	       (a >= DATA && a + n <= DATA + 0x100000) ||
	       a + n <= DDR + 0x40000);
	transfer_count++;
	if (expire && ++seen_transfers == at_transfer) {
		SET(expire + 12, rd(expire + 8));
		expire = 0;
	}
	tick += hp_delay;
	/* Advance the producer without changing descriptor bytes (ABA).
	 * The second advance reaches the slot being copied. */
	if (drift && b == SH_WORK(0) + 32) {
		struct sh_queue *q = &x[0].q[2];
		if (drift_events++ < 2) {
			*word(q->mib) += drift;
			SET(q->regs + 8, (rd(q->regs + 8) + drift) & (q->count-1));
		}
	}
	if (stuck)
		return;
	if (failed)
		SET(ch + HP_ERR, 1);
	if (a == change && ++flipped == 2)
		*word(a) ^= 0x400;
	memcpy(word(b),word(a),n);
	SET(ch + HP_START, 0);
}
static void tx(u32 next)
{
	u32 td = TXRING + 32 * rd(TX_DTX);
	u32 a = rd(td), len = D_GETLEN(rd(td + 4)), r = next_ring++ % NRX;
	u32 n = rd(RX_DRX(r)), d = descriptor(r, n);
	assert(rd(td + 4) == (D_LEN(len) | D_LS0) && rd(td + 16) == (10u << 16));
	assert(a == SH_CANARY || private_tx(a));
	assert(rd(d) == packet(r,n) && rd(d + 4) == D_LEN(BUFSZ));
	assert(next == (rd(TX_DTX) + 1) % TXN);
	assert(len >= 14 && len <= BUFSZ);
	if (!rd(SH_READY))
		assert(a == SH_CANARY);
	else
		assert(a != SH_CANARY);
	writes++;
	if (fault == 1)
		return;
	memcpy(word(rd(d)), word(a), len);
	if (damage) {
		assert(damage <= len);
		((unsigned char *)word(rd(d)))[damage-1] ^= 1;
	}
	SET(td + 4, rd(td + 4) | D_DDONE);
	SET(TX_DTX, next);
	SET(RX_DRX(r), (n + 1) % RXN);
	SET(d + 4, SH_DDONE | D_LEN(len));
	switch (fault) {
	case 2: SET(RX_DRX((r + 1) % NRX), 1); break;
	case 3: SET(d + 4, D_DDONE | D_LEN(len)); break;
	case 4: SET(d, DATA); break;
	case 5: SET(RX_DRX(r), (n + 2) % RXN); break;
	case 6: SET(d + 4, SH_DDONE | D_LEN(len - 1)); break;
	case 7: SET(td + 4, D_LS0 | D_LEN(len)); break;
	case 8: SET(INT_STA, 1u << 29); break;
	case 9: SET(SH_ACTIVE, 0); break;
	case 10: SET(TX_DTX, (next + 1) % TXN); break;
	case 11: SET(RX_CNT(2), 52); break;
	case 12: SET(GLO_CFG, rd(GLO_CFG) | (1u << 24)); break;
	case 13: SET(d + 4, rd(d + 4) | 1); break;
	case 14: SET(TX_CTX, 77); break;
	case 15: SET(SH_READY, 0); break;
	case 16: SET(SH_TEST, 19); break;
	}
}
static unsigned int track_arm, arm_writes;
static u32 change_at, change_reg, change_to, after_change, nth_store, no_ack;

static void wr(u32 a, u32 v)
{
	if (track_arm)
		arm_writes++;
	if (no_ack)
		assert(a != no_ack);
	if (change_reg && !change_at && a >= TDMA(0) && a < TDMA(0x400))
		after_change++;
	if (guarded)
		assert(a >= SH_TX(0,0) && a < end_dst);
	/* Every CPU store to source DDR, a WED register, another PSE port
	 * or the WDMA ring is an error. The emulated DMA owner alone may
	 * update its own writebacks. */
	assert(a < DDR || a >= DRAM);
	assert(a < SH_WED(0) || a >= SH_WED(3));
	assert(a < NETSYS || a >= NETSYS + sizeof(netsys) ||
	       (a >= TDMA(0) && a < TDMA(0x400)));
	SET(a,v);
	if (a == sticky_reg && *word(STOP))
		*word(a) |= sticky_en;
	if (nth_store && a >= TDMA(0) && a < TDMA(0x400) && !--nth_store)
		change_at = a;
	if (change_reg && a == change_at) {
		SET(change_reg, change_to);
		change_at = 0;
	}
	if (revoke_word && a == SH_QUEUE(0,0)+12) {
		SET(revoke_word,0);
		revoke_word=0;
	}
	if (a == INT_STA)
		SET(a,0);
	if (a == STOP && v && teardown_race) {
		/* The last descriptor writeback can follow the CX3 drain ack. */
		SET(teardown_race, SH_DDONE | D_LEN(64));
		teardown_race = 0;
	}
	if (a == GO && v == SHADOW_ABI && ready) {
		for (u32 i = 0; i < NRX; i++)
			SET(READY(i), bad ? ABI : SHADOW_ABI);
	}
	if (a == TX_CTX && armed && (rd(GLO_CFG) & GLO_TX_EN))
		tx(v);
	if (a >= HP_CH(0) && a < HP_CH(4) && (a & 255) == HP_START)
		hp(a - HP_START);
}
static void grant(u32 p, u32 n, u32 kind)
{
	u32 e = DIR + ((p >> 12) & 1023) * 32;
	SET(e, (p & 4095) | kind | ((n - 1) << 12));
	SET(e + 4, 1);
}
static void reset_out(void)
{
	memset(&o, 0, sizeof(o));
	o.mask = MASK;
	o.start_id = 0x1a75;
	next_ring = damage = fault = writes = injected = 0;
	teardown_race = stuck_reader = delay_ack = 0;
	late_reg = late_bits = sticky_reg = sticky_en = 0;
	change = flipped = stuck = failed = bad = trigger = ready = 0;
	step = 17;
	hp_delay = drift = drift_events = guarded = 0;
	expire = at_transfer = seen_transfers = 0;
	SET(START_ID, 0x1a75);
	SET(DMA_OWNER, 0);
	SET(GO, SHADOW_ABI);
	SET(STOP, 0);
	SET(SH_READY, 0);
	SET(SH_ACTIVE, MASK);
	SET(SH_TEST, 17);
	SET(PSE_OQ_TDMA, 0);
	SET(GLO_CFG, GLO_TX_EN | GLO_RX_EN);
	SET(INT_STA, 0);
	SET(TX_BASE, TXRING);
	SET(TX_CNT, TXN);
	SET(TX_DTX, 0);
	SET(TX_CTX, 0);
	SET(TXRING + 4, D_DDONE);
	SET(CHUNK(0), DDR);
	SET(CHUNK(1), DDR + CHSIZE);
	for (u32 r = 0; r < NRX; ++r) {
		SET(RX_BASE(r), RXRING(r));
		SET(RX_CNT(r), RXN);
		SET(RX_CRX(r), RXN-1);
		SET(RX_DRX(r), 0);
		SET(HP_CH(r) + HP_START, 0);
		SET(HP_CH(r) + HP_ERR, 0);
		SET(HP_CH(r) + HP_CTRL, HP_CTRL_VAL);
		SET(PRODUCED(r), 0);
		SET(RETIRED(r), 0);
		post(r, 0);
	}
	armed = 1;
}
static void reset_all(void)
{
	memset(ddr, 0, sizeof(ddr));
	memset(cores, 0, sizeof(cores));
	memset(wed, 0, sizeof(wed));
	memset(netsys, 0, sizeof(netsys));
	memset(dm, 0, sizeof(dm));
	memset(ap, 0, sizeof(ap));
	memset(x, 0, sizeof(x));
	reset_out();
	for (u32 j = 0; j < TXN; ++j)
		SET(TXRING + j * 32 + 4, D_DDONE);
	for (u32 r = 0; r < NRX; ++r)
		for (u32 n = 0; n < RXN; n++)
			post(r, n);
	SET(SH_TABLE(DDR >> 22), DIR);
	grant(HDR, 65536, 3);
	for (u32 i = 0; i < 32; i++)
		grant(DATA + 4096 * i, 2048, i ? 2 : 1);
	for (u32 r = 0; r < 3; ++r) {
		x[r].r = r;
		x[r].hp = HP_CH(r);
		x[r].mask = MASK;
		x[r].start_id = 0x1a75;
		x[r].work = SH_WORK(r);
		SET(SH_WED(r) + 12, 1u << 25);
		for (u32 k = 0; k < 3; k++) {
			u32 q = r*3+k, base = RINGS + q*0x10000, n = k ? 2048 : 512;
			u32 h = SH_RING(q);
			SET(h, base);
			SET(h + 4, n);
			SET(h + 8, ~base);
			SET(h + 12, ~n);
			assert(!sh_init_queue(&x[r], k));
			struct sh_queue *s = &x[r].q[k];
			SET(s->regs, base);
			SET(s->regs + 4, n);
			SET(s->mib, 0xfffffffeu);
			SET(s->regs + 8, n - 2);
			SET(s->regs + 12, n - 2);
			assert(!sh_poll(&x[r], s));
		}
	}
	SET(DMA_OWNER, o.start_id);
	assert(!sh_canary(&o) && writes == 1 && rd(SH_READY) == 17);
	assert(!o.count[0] && !o.frames[0]);
}
static void fill(u32 address, u32 len, u32 serial)
{
	unsigned char *p = (void *)word(address & ~3u);
	p += address & 3;
	for (u32 i = 0; i < len; i++)
		p[i] = (i * 37 + serial) & 255;
	p[0] = p[6] = 2;
	p[12] = 8;
	p[13] = 0;
}
static u32 offer(u32 r, u32 k, u32 len, u32 pad, u32 n)
{
	struct sh_queue *q = &x[r].q[k];
	u32 pos = rd(q->regs + 8), d = q->base + q->stride * pos;

	assert(pos < q->count);
	++injected;
	if (!k) {
		fill(DATA + pad, len, injected);
		SET(d, DATA + pad);
		SET(d + 4, D_LS0 | D_LEN(len));
		SET(d + 16, 3u << 16);
	} else {
		SET(d, HDR);
		SET(d + 4, D_LS0 | (128u << 16));
		SET(HDR, 2 << 19);
		SET(HDR + 32, 0);
		SET(HDR + 36, (n << 16) | (n << 21));
		SET(HDR + 124, ((1u << n) - 1) << 16);
		for (u32 i = 0; i < n; ++i) {
			u32 a = DATA + 4096 * (i + 1) + pad, p = HDR + 48 + 12 * (i/2);
			fill(a, len, injected + i);
			SET(p + (i & 1)*8, a);
			if (i & 1)
				*word(p + 4) |= len << 16;
			else
				SET(p + 4, len | (i == 12 ? ((1u << n) - 1) << 16 : 0));
		}
	}
	pos = (pos + 1) % q->count;
	SET(q->regs + 8, pos);
	SET(q->regs + 12, (pos - 1) & (q->count - 1));
	++*word(q->mib);
	return d;
}
'''
source += r'''
static void put16(unsigned char *p, u32 v)
{
	p[0] = v >> 8;
	p[1] = v;
}
static void little(unsigned char *p, u32 v)
{
	for (u32 i = 0; i < 4; ++i)
		p[i] = v >> (8 * i);
}
/* Create the same 32-datagram train as tools/s07/sequence.py. Exercise
 * both IP versions, 0..2 VLAN tags, every queue, and cross-queue reuse. */
static void marker(u32 seq, u32 r, u32 k, u32 value, int broken)
{
	const u32 sizes[] = {50, 126, 510, 1402};
	u32 tags = seq % 3, v6 = (seq >> 2) & 1, l3 = v6 ? 40 : 20;
	u32 n = sizes[seq % 4], len = n + 8 + l3 + 14 + tags * 4;
	u32 pad = (seq * 5) & 15;
	offer(r,k,len,pad,1);
	unsigned char *p = (unsigned char *)word(DATA + (k ? 4096 : 0)) + pad + 12;
	for (u32 j = 0; j < tags; j++,p+=4)
		put16(p, j ? 0x8100 : 0x88a8);
	put16(p,v6 ? 0x86dd : 0x0800);
	p += 2;
	memset(p,0,l3 + 8);
	p[0] = v6 ? 0x60 : 0x45;
	put16(p+(v6 ? 4 : 2),n + 8 + (v6 ? 0 : 20));
	p[v6 ? 6 : 9] = 17;
	p += l3;
	put16(p+2,47988);
	put16(p+4,n+8);
	put16(p+8,0x5444);
	little(p+10,value);
	little(p+14,seq);
	little(p+18,n);
	value ^= seq * 0x01010101u;
	for (u32 j=22; j<n+8; j+=4)
		little(p+j,value += 0x9e3779b9u);
	if (broken)
		p[n+7] ^= 0x80;
	assert(!sh_poll(&x[r], &x[r].q[k]));
	assert(!sh_consume(&o,r));
}
static void marked(void)
{
	reset_all();
	o.token = 0xfedcba98;
	for (u32 q = 0; q < 9; ++q)
		o.mark[q].token = o.token;
	for (u32 seq=0; seq<32; seq++) {
		SET(SH_PAUSED,seq/12);
		marker(seq,seq%3,0,o.token,0);
		marker(seq,(seq+1)%3,1+seq%2,o.token,0);
	}
	for (u32 i = 0; i < 2; ++i) {
		assert(o.train[i] == 0xffffffffu && !o.bad && !o.repeats[i]);
		assert(o.stalled[i] == 0x00fff000u);
	}
	marker(0,0,0,o.token,0);
	marker(1,2,0,o.token,0);
	marker(2,1,1,o.token,0);
	marker(3,2,0,o.token,1);
	marker(5,0,0,o.token+1,0);
	sh_output_report(&o);
	assert(rd(SH_RESULT + 72) == o.token && rd(SH_RESULT + 68) == 1);
	assert(rd(SH_RESULT + 60) == 2 && rd(SH_RESULT + 64) == 1);
	for (u32 k = 0; k < 2; ++k) {
		u32 mask = 0;
		for (u32 i = 0; i < 4; ++i)
			mask |= rd(SH_RESULT + 20 + k * 16 + i * 4);
		assert(mask == 0xffffffffu);
	}
	puts("PASS S07 32 bidirectional IDs, IPv4/6, VLAN/QinQ, stall stamps, cross-queue repeats, corruption");
}

static void exercise(void)
{
	u32 bytes[9] = {}, frames[9] = {}, count = 0;
	tick = 0xfffff000u;
	reset_all();
	for (u32 i = 0; i < 65536; ++i) {
		u32 r = i / 3 % 3, k = i % 3, q = r * 3 + k;
		u32 n = k && i % 25 == 0 ? 8 : 1, len = 14 + (i * 71 % 1523);
		struct sh_queue *s = &x[r].q[k];
		offer(r, k, len, i & 15, n);
		assert(!sh_poll(&x[r], s));
		assert(rd(PRODUCED(r)) == frames[r*3] + frames[r*3+1] + frames[r*3+2] + n);
		for (u32 j = 0; j < n; j++) {
			assert(!sh_consume(&o, r));
			frames[q]++;
			bytes[q] += len;
			count++;
			assert(o.frames[q] == frames[q] && o.bytes[q] == bytes[q]);
		}
		assert(!sh_poll(&x[r],s) && !sh_consume(&o, r));
		assert(rd(RETIRED(r)) == rd(PRODUCED(r)));
		assert(writes == count + 1);
	}
	sh_output_report(&o);
	for (u32 r = 0; r < 3; ++r) {
		sh_report(&x[r]);
		for (u32 k = 0; k < 3; k++) {
			struct sh_stats *s = &x[r].q[k].st;
			u32 q = r*3 + k, p = SH_STAT(q);
			assert(rd(p) && !(rd(p) & 1) && rd(p+64) && !(rd(p+64) & 1));
			assert(rd(p+68) == frames[q] && rd(p+72) == bytes[q]);
			assert(s->produced == 65536/9 + (q < 65536 % 9));
			assert(!s->full && !s->denied && !s->overrun && !s->resets);
			assert(s->offered == frames[q]);
		}
	}
	assert(o.count[0]+o.count[1]+o.count[2]+o.count[3] == count);
	printf("PASS 65536 WED descriptors, %u independent TDMA receipts, 9 queues, 4 RX rings\n",count);
}

static void cursor_tests(void)
{
	struct sh_queue q = { .up = 1, .count = 512 };
	struct sh_desc d = { .mib = 65000, .pos = 65000 % 512 };
	sh_advance(&q, &d);
	u32 seed = 13, produced = 0;
	for (u32 i = 0; i < 65536; ++i) {
		seed = seed*1664525u + 1013904223u;
		u32 n = (seed >> 18) % 4097;
		d.mib = (d.mib + n) & 65535;
		d.pos = (d.pos + n) & 511;
		d.time += 100;
		sh_advance(&q, &d);
		produced += n;
		assert(q.st.pending <= 511 && q.st.produced == produced);
		assert(q.st.pending + q.st.overrun == produced);
	}
	d.time += SH_FRESH;
	sh_advance(&q, &d);
	assert(q.st.overrun == produced && !q.st.pending && q.st.resets == 1);
	d.pos ^= 1;
	sh_advance(&q, &d);
	assert(q.st.resets == 2);
	reset_all();
	struct sh_queue *s = &x[0].q[0];
	trigger = s->mib;
	SET(SH_WED(0)+12, (1u<<25) | (1u<<28));
	assert(sh_cursor(&x[0],s,&d) == BAD_INDEX && trigger == s->mib);
	SET(SH_WED(0)+12, 1u<<25);
	assert(sh_cursor(&x[0],s,&d) == SH_REUSED);
	SET(s->regs + 12, s->count);
	assert(sh_cursor(&x[0],s,&d) == BAD_INDEX);
	SET(s->regs + 12, 0);
	SET(s->regs, 0);
	assert(sh_cursor(&x[0],s,&d) == BAD_INDEX);
	SET(SH_ACTIVE, 0);
	assert(sh_cursor(&x[0],s,&d) == STALE);
	puts("PASS 65536 variable cursor advances, laps, resets and stale ring ownership");
}

static void stall(void)
{
	reset_all();
	o.first = tick - 2000000u * MHZ;
	u32 start = o.first + 2000000u * MHZ;
	SET(SH_PAUSE, SH_STALL_MS);
	assert(!sh_paused(&o,start-1));
	/* Work since the last loop tick must not shorten the visible pause. */
	tick = start + 5 * MHZ - step;
	assert(sh_paused(&o,start) && o.first == start + 5 * MHZ);
	start = o.first;
	for (u32 i = 0; i < 4096; i++) {
		offer(0, 0, 64, 2, 1);
		assert(!sh_poll(&x[0], &x[0].q[0]));
		assert(sh_paused(&o,start+10*i));
	}
	assert(!sh_paused(&o, start + 500000u * MHZ) && rd(SH_PAUSED)==2);
	assert(writes == 1 && rd(PRODUCED(0)) == SH_SLOTS);
	assert(x[0].q[0].st.full == 4096 - SH_SLOTS);
	for (u32 i = 0; i < SH_SLOTS; i++)
		assert(!sh_consume(&o, 0));
	assert(o.frames[0]==SH_SLOTS && writes==SH_SLOTS+1 && !sh_empty(&o));
	offer(0, 0, 120, 2, 1);
	assert(!sh_poll(&x[0], &x[0].q[0]));
	assert(!sh_consume(&o, 0) && o.frames[0]==SH_SLOTS+1);
	assert(!sh_paused(&o,start));
	for (u32 r = 0; r < 3; r++)
		SET(SH_FROZEN(r),1);
	assert(sh_empty(&o));
	puts("PASS 500 ms stalled consumer, 4096 synthetic frames, 4032 misses recorded, bounded recovery");
}

static void triggered(void)
{
	for (u32 k = 0; k < 3; ++k) {
		reset_all();
		o.token = o.mark[k].token = 0x12345678;
		u32 t = 0xfffff000u, stop = t + 500000u * MHZ;
		SET(SH_PAUSE, SH_STALL_MS);
		assert(!sh_paused(&o,t));
		marker(0,0,k,o.token+1,0);
		marker(0,0,k,o.token,1);
		marker(1,0,k,o.token,0);
		assert(!sh_paused(&o,t) && !rd(SH_PAUSED));
		marker(0,0,k,o.token,0);
		tick = t - step;
		assert(sh_paused(&o,t) && rd(SH_PAUSED)==1 && o.first == t);
		assert(sh_paused(&o,stop-1));
		assert(!sh_paused(&o,stop) && rd(SH_PAUSED)==2);
		marker(0,0,k,o.token,0);
		assert(!sh_paused(&o,t) && rd(SH_PAUSED)==2);
	}
	reset_all();
	SET(SH_PAUSE,SH_STALL_MS);
	SET(SH_DRAIN,1);
	assert(!sh_paused(&o,0xffffffffu) && !rd(SH_PAUSED));
	puts("PASS token-triggered pause after validated sequence 0 only, timer wrap, no rearm, drain");
}

static void negative(void)
{
	reset_all();
	struct sh_queue *up = &x[0].q[0], *down = &x[0].q[1];
	u32 d = offer(0,0,512,0,1);
	SET(d, 0x15100000);
	assert(!sh_poll(&x[0],up) && up->st.denied == 1);
	d = offer(0,0,512,0,1);
	SET(d, DATA + 0x1000);
	assert(!sh_poll(&x[0],up) && up->st.denied == 2);
	d = offer(0,0,512,0,1);
	SET(d, DATA + 2048-16);
	assert(!sh_poll(&x[0],up) && up->st.denied == 3);
	d = offer(0,0,64,0,1);
	SET(d+4, D_LEN(64));
	assert(!sh_poll(&x[0],up) && up->st.split == 1);
	d = offer(0,0,64,0,1);
	SET(d+4, D_LEN(64) | D_LS0 | 1);
	assert(!sh_poll(&x[0],up) && up->st.unsupported == 1);
	offer(0,0,64,0,1);
	*word(DATA) |= 1;
	assert(!sh_poll(&x[0],up) && up->st.group == 1);
	offer(0,0,64,0,1);
	change = DATA;
	assert(!sh_poll(&x[0],up) && up->st.stale == 1);
	change = offer(0,0,64,0,1);
	flipped = 0;
	assert(!sh_poll(&x[0],up) && up->st.stale == 2);
	offer(0,1,128,0,1);
	change = HDR;
	flipped = 0;
	assert(!sh_poll(&x[0],down) && down->st.stale == 1);
	offer(0,1,128,0,1);
	SET(HDR + 32, 0x80);
	assert(!sh_poll(&x[0],down) && down->st.unsupported == 1);
	offer(0,1,128,0,2);
	*word(HDR+36) ^= 1u << 21;
	assert(!sh_poll(&x[0],down) && down->st.split == 1);
	assert(!rd(PRODUCED(0)) && writes==1);
	offer(0,1,128,0,13);
	assert(!sh_poll(&x[0],down) && !down->st.full && down->st.offered == 13);
	SET(SH_QUEUE(0,0)+4, 8);
	assert(sh_consume(&o, 0) == INVALID_DESC && writes==1);
	SET(PRODUCED(1), SH_SLOTS+1);
	assert(sh_consume(&o, 1) == INVALID_DESC && writes==1);
	stuck = 1;
	offer(0,0,64,0,1);
	assert(sh_poll(&x[0],up) == HP_STUCK);
	stuck = 0;
	failed = 1;
	offer(0,1,64,0,1);
	SET(HP_CH(0)+HP_START, 0);
	assert(sh_poll(&x[0],down) == HP_ERROR);
	reset_all();
	struct sh_grant g;
	u32 slot = DIR + ((DATA >> 12) & 1023) * 32;
	assert(!sh_lookup(&x[0], DATA, 1536, 1, &g));
	SET(slot + 4, 2);
	assert(sh_confirm(&x[0], DATA, 1536, 1, &g) == SH_REUSED);
	grant(DATA+1024, 1024, 1);
	SET(slot + 4, 0xffffffffu);
	assert(sh_lookup(&x[0], DATA + 1024, 1536, 1, &g) == SH_DENIED);
	assert(!sh_lookup(&x[0], DATA + 1024, 1024, 1, &g));
	SET(slot, 0);
	assert(sh_confirm(&x[0], DATA + 1024, 1024, 1, &g) == SH_DENIED);
	grant(DATA + 3968, 2048, 1);
	assert(!sh_lookup(&x[0], DATA + 4096, 1536, 1, &g));
	assert(sh_lookup(&x[0], DATA + 4096, 2048, 1, &g) == SH_DENIED);
	puts("PASS atomic range, grant reuse, direction, descriptor, payload, HPDMA, 13 subframes");
}

static u32 host_packet(u32 r, u32 k, u32 generation, u32 n)
{
	struct sh_queue *s = &x[r].q[k];
	u32 id = (((KEY >> 4) ^ (KEY >> 13) ^ (KEY >> 22)) & 2047) * 4;
	u32 rec = HOST + (((id & 127)+3) << 8);
	SET(SH_HOST_DIR(id >> 7),HOST);
	SET(rec, KEY);
	SET(rec+4, generation);
	SET(rec+8, n);
	SET(rec+12, ~generation);
	SET(rec+124, 1u << s->id);
	SET(rec+128+4*s->id, rd(s->mib));
	for (u32 i = 0; i < n; i++) {
		u32 a = DATA + 0x20000 + 4096*i + (i & 15);
		SET(rec+16+8*i, a);
		SET(rec+20+8*i, 48+i);
		fill(a,48+i, generation+i);
	}
	u32 d = offer(r,k,64,0,1);
	SET(d,KEY);
	return rec;
}

static void retired_host(void)
{
	/* A released entry can retain valid fields while the key is zero. */
	reset_all();
	struct sh_queue *q = &x[0].q[1];
	SET(SH_HOST_DIR(0), HOST);
	SET(HOST, 0);
	SET(HOST+4, 234);
	SET(HOST+8, 1);
	SET(HOST+12, ~234u);
	SET(HOST+16, DATA+0x20000);
	SET(HOST+20, 128);
	SET(HOST+124, 1u<<q->id);
	SET(HOST+128+4*q->id,rd(q->mib));
	fill(DATA+0x20000,128,37);
	u32 d = offer(0,1,64,0,1);
	SET(d,0);
	SET(d+12,0);
	u32 before = transfer_count;
	assert(!sh_poll(&x[0],q));
	assert(transfer_count == before + 1); /* Descriptor only. */
	assert(q->st.denied == 1 && !q->st.offered && !rd(PRODUCED(0)));
	puts("PASS retired host key and residual metadata");
}

static void ownership(void)
{
	for (u32 k = 0; k < 3; ++k) {
		struct sh_queue *q = &x[0].q[k];
		u32 d, before;

		/* Even two equal reads of recycled payload would be wrong. */
		reset_all();
		d = offer(0,k,128,2,1);
		SET(q->regs + 12, rd(q->regs + 8));
		before = transfer_count;
		assert(!sh_poll(&x[0], q) && q->st.stale == 1);
		assert(transfer_count == before && !q->st.offered);
		d = offer(0,k,128,2,1);
		SET(d + 4, rd(d + 4) | D_DDONE);
		assert(!sh_poll(&x[0], q) && q->st.stale == 2);
		assert(transfer_count == before + 1 && !rd(PRODUCED(0)));

		/* Simulate owner retirement at every DMA completion through
		 * the final descriptor check, leaving all bytes identical. */
		for (u32 n = 1; ; ++n) {
			reset_all();
			if (k == 2)
				host_packet(0,k,975,1);
			else
				offer(0,k,128,2,1);
			expire = q->regs;
			at_transfer = n;
			assert(n <= 32 && !sh_poll(&x[0], q));
			if (expire) {
				assert(q->st.offered == 1 && !q->st.stale);
				break;
			}
			assert(q->st.stale == 1 && !rd(PRODUCED(0)));
		}
		/* Producer wraps through zero, only the live suffix remains. */
		reset_all();
		for (u32 n = 0; n < 9; ++n)
			offer(0,k,128,0,1);
		SET(q->regs + 12, (rd(q->regs + 8) - 3) & (q->count - 1));
		for (u32 n = 0; n < 3; ++n)
			assert(!sh_poll(&x[0], q));
		assert(q->st.produced == 9 && q->st.stale == 6);
		assert(q->st.offered == 3 && !q->st.pending && !q->st.resets);
	}
	puts("PASS WED ownership before and during DMA, DDONE, wrap, live suffix only");
}

static void burst_pressure(void)
{
	struct sh_reader *r = &x[0];
	struct sh_queue *up = &r->q[0], *down = &r->q[1];

	for (u32 host = 0; host < 2; ++host) {
		reset_all();
		for (u32 n = 0; n < SH_SLOTS - 1; ++n) {
			offer(0,0,128,0,1);
			assert(!sh_poll(r, up));
		}
		if (host)
			host_packet(0,1,17,13);
		else
			offer(0,1,128,2,13);
		assert(!sh_poll(r, down) && down->demand == 13);
		assert(down->st.pending == 1 && !down->st.full && !down->st.offered);
		offer(0,0,128,0,1);
		u32 before = transfer_count;
		assert(!sh_poll(r, up) && up->st.pending && transfer_count == before);
		for (u32 j = 0; j < 12; j++) {
			assert(!sh_consume(&o,0));
			assert(!sh_poll(r, up) && up->st.pending);
			assert(!sh_poll(r, down));
		}
		assert(!down->demand && !down->st.pending && !down->st.full);
		assert(down->st.offered == 13 && !down->st.stale);
		assert(!sh_consume(&o,0) && !sh_poll(r,up));
		assert(up->st.offered == SH_SLOTS && !up->st.full);
		for (u32 n = 0; n < SH_SLOTS; ++n)
			assert(!sh_consume(&o,0));
		assert(o.frames[0] == SH_SLOTS && o.frames[1] == 13);
		assert(rd(PRODUCED(0)) == rd(RETIRED(0)));
	}
	/* No stalled receiver can indefinitely retain a WED grant. */
	for (u32 mode = 0; mode < 3; ++mode) {
		tick = 0xffff0000u;
		reset_all();
		for (u32 n = 0; n < SH_SLOTS; ++n) {
			offer(0,0,64,0,1);
			assert(!sh_poll(r,up));
		}
		offer(0,0,64,0,1);
		u32 before = transfer_count;
		assert(!sh_poll(r,up) && up->demand && up->st.pending);
		assert(transfer_count == before && !up->st.full);
		if (!mode) {
			tick += SH_FRESH / 2;
			assert(!sh_poll(r,up) && up->st.pending);
			tick += SH_FRESH / 2;
			assert(!sh_poll(r,up) && up->st.full == 1);
		} else if (mode == 1) {
			SET(up->regs+12,rd(up->regs+8));
			assert(!sh_poll(r,up) && up->st.stale == 1);
			assert(transfer_count == before && !r->turn);
		} else {
			SET(SH_DRAIN,1);
			assert(!sh_poll(r,up) && up->st.full == 1);
		}
		assert(!up->st.pending && !up->st.resets && !up->st.overrun);
		assert(rd(PRODUCED(0)) == SH_SLOTS && !rd(RETIRED(0)));
	}
	puts("PASS bounded pressure, 13-frame PAO and host reservations, timeout, release, drain");
}

static void host_reuse(void)
{
	reset_all();
	struct sh_queue *s = &x[2].q[1];
	for (u32 i = 1; i <= 4096; i++) {
		u32 n = 1 + i % 13;
		host_packet(2,1,i,n);
		assert(!sh_poll(&x[2],s));
		for (u32 j=0; j<n; j++)
			assert(!sh_consume(&o,2));
		assert(o.frames[s->id] == s->st.offered && !s->st.pao && s->st.host == s->st.offered);
	}
	assert(!s->st.stale && !s->st.denied && !s->st.full && s->st.host > 28000);
	u32 count = s->st.host;
	host_packet(2,1,4096,1);
	assert(!sh_poll(&x[2],s) && s->st.stale == 1);
	u32 rec = host_packet(2,1,4097,1);
	SET(rec+128+4*s->id, rd(s->mib));
	assert(!sh_poll(&x[2],s) && s->st.stale == 2);
	rec = host_packet(2,1,4098,1);
	SET(rec+124,1);
	assert(!sh_poll(&x[2],s) && s->st.stale == 3);
	rec = host_packet(2,1,4099,1);
	SET(rec+12,0);
	assert(!sh_poll(&x[2],s) && s->st.stale == 4);
	rec = host_packet(2,1,4100,1);
	SET(rec,0);
	assert(!sh_poll(&x[2],s) && s->st.denied == 1);
	host_packet(2,1,4101,1);
	change = rec;
	flipped = 0;
	assert(!sh_poll(&x[2],s) && s->st.stale == 5);
	assert(count == s->st.host && rd(RETIRED(2)) == rd(PRODUCED(2)));
	printf("PASS 4096 host TX token reuses, %u MSDUs, stale and cross-queue receipts rejected\n",count);
}

static void revoke_before_publish(void)
{
	const u32 words[] = { SH_ACTIVE, SH_READY, SH_TEST, GO, START_ID, DMA_OWNER };
	for (u32 i = 0; i < sizeof(words) / sizeof(words[0]); ++i) {
		reset_all();
		revoke_word = words[i];
		offer(0,0,120,0,1);
		assert(sh_poll(&x[0], &x[0].q[0]) == STALE);
		assert(!revoke_word && !rd(PRODUCED(0)) && !x[0].head && writes == 1);
		for (u32 j = 0; j < 128; j += 4)
			assert(!rd(SH_TX(0,0) + j));
		reset_all();
		offer(0,0,120,0,1);
		assert(!sh_poll(&x[0], &x[0].q[0]));
		SET(words[i], 0);
		assert(sh_consume(&o, 0) && writes == 1 && !rd(RETIRED(0)));
	}
	puts("PASS revocation before publish and before TDMA handoff");
}

static void completion(void)
{
	u32 ring;
	reset_all();
	for (u32 i = 1; i <= BUFSZ; ++i) {
		reset_out();
		SET(DMA_OWNER, o.start_id);
		SET(SH_READY, 17);
		damage = i;
		fill(SH_TX(0,0), BUFSZ, i);
		assert(sh_trip(&o,0,BUFSZ,&ring) == INVALID_DESC);
		assert(!o.tx && !o.frames[0] && !rd(RETIRED(0)));
	}
	for (u32 i = 1; i <= 14; ++i) {
		reset_out();
		SET(DMA_OWNER, o.start_id);
		fault = i;
		step = 2000;
		assert(sh_canary(&o) && !rd(SH_READY) && !o.tx);
	}
	reset_out();
	SET(DMA_OWNER, o.start_id);
	SET(SH_READY,17);
	SET(TX_BASE,0);
	assert(sh_trip(&o,0,64,&ring) && !writes);
	for (u32 i = 15; i <= 16; ++i) {
		reset_all();
		fault = i;
		fill(SH_TX(0,0), 64, i);
		assert(sh_trip(&o,0,64,&ring) == RX_ERROR);
	}
	puts("PASS all 1536 single-byte corruptions and 16 TDMA failure modes rejected");
}

/* Recheck after the AP's last poll and before any management-core
 * store. An idle vendor ring is still owned by the vendor image. */
static void startup_ownership(void)
{
	static const u32 regs[] = {
		PREF_TX, PREF_RX, PREF_TX, PREF_RX,
		WRBK_TX, WRBK_RX, WRBK_TX, WRBK_RX,
		GLO_CFG, GLO_CFG, GLO_CFG, GLO_CFG, GLO_CFG,
		TX_BASE, TX_CNT, TX_DTX, TX_CTX, PSE_OQ_TDMA,
	};
	static const u32 bits[] = {
		PREF_EN, PREF_EN, PREF_BUSY, PREF_BUSY,
		WRBK_EN, WRBK_EN, WRBK_BUSY, WRBK_BUSY,
		GLO_TX_EN, GLO_RX_EN, GLO_TX_BUSY, GLO_RX_BUSY, 1u << 24,
		0x098216f0u, 52, TXN, TXN, 1,
	};
	u32 cases = 0, faults = sizeof(regs) / sizeof(regs[0]);
	for (u32 mode = 0; mode < 3; ++mode) {
		for (u32 i = 0; i < faults + 6 * NRX + 2; ++i) {
			struct state m = {};
			reset_all();
			SET(GO, 0);
			SET(DMA_OWNER, 0);
			SET(GLO_CFG, 0);
			if (i < faults) {
				SET(regs[i], bits[i]);
			} else if (i < faults + 6 * NRX) {
				u32 r = (i - faults) % NRX;
				switch ((i - faults) / NRX) {
				case 0: SET(RX_BASE(r), 0x09818000u + 0x3250u * r); break;
				case 1: SET(RX_CNT(r), 52); break;
				case 2: SET(RX_CRX(r), RXN); break;
				case 3: SET(RX_DRX(r), RXN); break;
				case 4: SET(HP_CH(r) + HP_START, HP_GO); break;
				case 5: SET(HP_CH(r) + HP_START, HP_BUSY); break;
				}
			} else {
				SET(TX_BASE, 0);
				for (u32 r = 0; r < NRX; ++r)
					SET(RX_BASE(r), 0);
				if (i == faults + 6 * NRX)
					SET(RX_BASE(3), 0x098216f0u);
				else
					SET(RX_CNT(3), ~0u);
			}
			assert(!command(&m, 0x16, ABI));
			assert(!command(&m, 0x1c, DDR));
			assert(!command(&m, 0x1c, (DDR + CHSIZE) | 1));
			track_arm = 1;
			arm_writes = 0;
			u32 ret = command(&m, mode == 0 ? 0x20 : mode == 1 ? 0x23 : 0x24,
					  mode == 0 ? 0 : mode == 1 ? 31 : SHADOW_ABI);
			track_arm = 0;
			assert(ret && !m.started && !m.active && !arm_writes);
			cases++;
		}
	}
	printf("PASS %u late ownership conflicts, inline/loopback/observer, no setup stores\n", cases);
}

static void takeover_races(void)
{
	static const u32 at[] = {
		TXRING + (TXN - 1) * 32 + 28, GO, DMA_OWNER, PREF_TX, PREF_RX,
		GLO_CFG, WRBK_TX, WRBK_RX,
	};
	static const u32 target[] = { START_ID, DMA_OWNER, RX_CNT(3) };

	for (u32 t = 0; t < 3; t++) {
		for (u32 i = 0; i < 8; ++i) {
			struct state m = {};
			reset_all();
			reset_out();
			SET(GO, 0);
			SET(GLO_CFG, 0);
			ready = 1;
			step = 50000;
			assert(!command(&m, 0x16, ABI));
			assert(!command(&m, 0x1c, DDR));
			assert(!command(&m, 0x1c, (DDR + CHSIZE) | 1));
			if (i >= 3)
				assert(!command(&m, 0x24, SHADOW_ABI) && m.active);
			change_at = at[i];
			change_reg = target[t];
			change_to = t == 2 ? 52 : 0x22;
			after_change = 0;
			u32 ret = i >= 3 ? command(&m, 0x21, 0) : command(&m, 0x24, SHADOW_ABI);
			assert(ret && m.fault && !change_at && !after_change);
			if (i < 3)
				assert(!m.active && !rd(GLO_CFG) && !writes);
			if (i < 2 && t != 1)
				assert(!rd(DMA_OWNER));
			change_reg = 0;
		}
	}
	puts("PASS 24 session/geometry changes during descriptor fill, READY, grant and teardown");
}

/* Count actual TDMA MMIO stores, including repeated writes to the
 * same register. Inject immediately after each store, before readback. */
static void setup_boundaries(void)
{
	static const u32 targets[] = { START_ID, DMA_OWNER, RX_CNT(3) };
	const u32 stores = 3 + NRX * 3 + 25 + 8;
	u32 runs = 0;

	for (u32 cold = 0; cold < 2; ++cold) {
		for (u32 t = 0; t < 3; ++t) {
			for (u32 i = 1; i <= stores + 1; ++i) {
				struct state m = { .requested = 1, .chunks = {DDR, DDR + CHSIZE} };
				reset_all();
				reset_out();
				SET(GO, 0);
				SET(GLO_CFG, 0);
				if (cold) {
					SET(TX_BASE, 0);
					SET(TX_CNT, 17);
					for (u32 j = 0; j < NRX; ++j) {
						SET(RX_BASE(j), 0);
						SET(RX_CNT(j), 9 + j);
					}
				}
				ready = 1;
				step = 50000;
				nth_store = i;
				change_at = ~0u;
				change_reg = targets[t];
				change_to = t == 2 ? 52 : 0x22;
				after_change = 0;
				/* Do not inject at the later canary TX doorbell in
				 * the positive control. */
				if (i > stores)
					change_reg = 0;
				u32 ret = command(&m, 0x24, SHADOW_ABI);
				if (i <= stores) {
					assert(ret && m.fault && !m.active && !writes);
					assert(!nth_store && !change_at && !after_change);
					++runs;
				} else {
					assert(!ret && !m.fault && m.active && writes == 1);
					assert(!nth_store && change_at == TX_CTX);
				}
				change_reg = 0;
			}
		}
	}
	printf("PASS %u cold/warm handovers across %u TDMA stores and 6 positive controls\n", runs, stores);
}

static void revoke_after(u32 where, u32 what)
{
	change_at = where;
	change_reg = what;
	change_to = what == RX_CNT(3) ? 52 : 0x22;
	after_change = 0;
}

static void refused(void)
{
	assert(!change_at && !after_change);
	change_reg = 0;
}

static void live_boundaries(void)
{
	static const u32 targets[] = { START_ID, DMA_OWNER, RX_CNT(3) };

	for (u32 t = 0; t < 3; ++t) {
		u32 hit, d = descriptor(0, 0), copy = RECEIVED(0, 0);
		struct state m = { .active = 1, .start_id = 0x1a75 };

		/* TX and RX in the ordinary path use the original buffer. */
		reset_all();
		armed = 0;
		SET(TX_CTX, 0);
		SET(TX_DTX, 0);
		SET(d + 4, SH_DDONE | D_LEN(64));
		SET(d + 8, 2u << 8);
		for (u32 i = 0; i < 32; i += 4)
			SET(copy + i, rd(d + i));
		revoke_after(TXRING + 4, targets[t]);
		assert(submit(&m, 0) == STALE && !m.sent && !rd(TX_CTX));
		refused();
		SET(START_ID, m.start_id);
		SET(DMA_OWNER, m.start_id);
		SET(RX_CNT(3), RXN);
		SET(TXRING + 4, D_DDONE);
		assert(!submit(&m, 0) && m.sent == 1 && rd(TX_CTX) == 1);
		SET(TXRING + 4, D_DDONE);
		SET(PRODUCED(0), 1);
		m.checked = tick;
		revoke_after(d + 4, targets[t]);
		assert(forward(&m) == STALE && !m.done && !rd(RETIRED(0)));
		refused();

		/* Private-copy path with a real emulated canary already retired. */
		reset_all();
		fill(SH_TX(0, 0), 64, 19);
		revoke_after(TXRING + 32 * o.tx + 4, targets[t]);
		assert(sh_trip(&o, 0, 64, &hit) && writes == 1);
		refused();
		reset_all();
		fill(SH_TX(0, 0), 64, 21);
		u32 r = next_ring % NRX;
		revoke_after(descriptor(r, o.rx[r]) + 4, targets[t]);
		assert(sh_trip(&o, 0, 64, &hit) && writes == 2);
		refused();
	}

	for (u32 r = 0; r < 3; ++r) {
		reset_all();
		offer(r, 0, 120, 0, 1);
		u32 before = transfer_count;
		revoke_after(HP_CH(r) + HP_NUM, DMA_OWNER);
		assert(sh_poll(&x[r], &x[r].q[0]) == STALE && transfer_count == before);
		refused();
		reset_all();
		before = transfer_count;
		revoke_after(HP_CH(r) + HP_START, START_ID);
		no_ack = HP_CH(r) + HP_CLRIRQ;
		assert(sh_fetch(&x[r], DATA, x[r].work, 1) == STALE && transfer_count == before + 1);
		no_ack = 0;
		refused();
		before = transfer_count;
		/* Two matching shared words still do not identify our boot. */
		SET(DMA_OWNER, 0x22);
		assert(sh_fetch(&x[r], DATA, x[r].work, 1) == STALE && transfer_count == before);
		u32 hit;
		assert(sh_trip(&o, 0, 64, &hit) && writes == 1);
	}
	puts("PASS live TX, recycle, pre-HPDMA and replacement session fences");
}

static void control(void)
{
	for (u32 i = 0; i < 3; ++i) {
		struct state m = {};
		reset_all();
		reset_out();
		SET(GO,0);
		SET(GLO_CFG,0);
		assert(command(&m,0x24,ABI) && !m.started);
		assert(!command(&m,0x16,ABI));
		assert(!command(&m,0x1c,DDR));
		assert(!command(&m,0x1c,(DDR + CHSIZE) | 1));
		ready=1;
		bad=i==1;
		step=50000;
		if (i==2)
			SET(SH_ACTIVE, 0x200);
		if (i) {
			assert(command(&m,0x24,SHADOW_ABI) && !m.active && !writes);
			continue;
		}
		assert(!command(&m,0x24,SHADOW_ABI) && m.active && m.shadow==MASK);
		assert(rd(SH_READY) && rd(DTCM_WORD(75))==SHADOW_ABI && writes==1);
		assert(command(&m,0x22,0) && command(&m,0x20,0));
		assert(!sh_health(&m));
		tick += TIMEOUT;
		assert(sh_health(&m)==STALE);
		for (u32 j=0;j<NRX;j++)
			SET(PULSE(j), 1);
		assert(!sh_health(&m));
		assert(!command(&m,0x21,0) && !m.active && rd(STOP));
		assert(!(rd(GLO_CFG)&(GLO_TX_EN|GLO_RX_EN)) && !rd(DTCM_WORD(75)));
	}
	puts("PASS management ownership, start, canary, fail closed, heartbeat and controlled drain");
}

/* Exercise the real shadow management command after the last completion.
 * Do not add a later submission that could hide a missing drain check. */
static void report_wrap(void)
{
	reset_all();
	SET(SH_STAT(0), 0xfffffffeu);
	SET(SH_STAT(0) + 64, 0xfffffffeu);
	SET(SH_RESULT, 0xfffffffeu);
	sh_report(&x[0]);
	sh_output_report(&o);
	assert(rd(SH_STAT(0)) == 2 && rd(SH_STAT(0) + 64) == 2 && rd(SH_RESULT) == 2);
	puts("PASS report sequence wrap skips reserved generation zero");
}

static void final_writeback(void)
{
	static const u32 engines[] = { PREF_TX, PREF_RX, WRBK_TX, WRBK_RX };
	for (u32 ring = 0; ring < NRX; ++ring) {
		for (u32 i = 0; i < 38; ++i) {
			struct state m = {};
			reset_all();
			reset_out();
			SET(GO, 0);
			SET(GLO_CFG, 0);
			next_ring = ring;
			ready = 1;
			step = 50000;
			assert(!command(&m, 0x16, ABI));
			assert(!command(&m, 0x1c, DDR));
			assert(!command(&m, 0x1c, (DDR + CHSIZE) | 1));
			assert(!command(&m, 0x24, SHADOW_ABI));
			assert(m.active && o.rx[ring] == 1 && writes == 1);
			tick = ~0u - 3 * step;
			u32 d = descriptor(ring, 1);
			switch (i) {
			case 0: SET(SH_RESULT, 0xfffffffeu); break;
			case 1: SET(d + 4, SH_DDONE | D_LEN(64)); SET(RX_DRX(ring), 2); break;
			case 2: SET(d + 4, SH_DDONE | D_LEN(64)); break;
			case 3: SET(RX_CRX(ring), 1); break;
			case 4: SET(RX_CRX(ring), 1); SET(RX_DRX(ring), 2); break;
			case 5: SET(RX_DRX(ring), RXN); break;
			case 6: SET(descriptor(ring, RXN - 1) + 4, D_DDONE); break;
			case 7: SET(d, DATA); break;
			case 8: SET(TX_CTX, 2); SET(TX_DTX, 2); break;
			case 9: SET(TXRING + (TXN - 1)*32 + 4, 0); break;
			case 10: SET(SH_DRAINED, 1); break;
			case 11: SET(SH_FROZEN(ring % 3), 1); break;
			case 12: SET(HP_CH(ring) + HP_START, HP_BUSY); break;
			case 13: SET(INT_STA, 1u << 29); break;
			case 14: teardown_race = d + 4; break;
			case 15: stuck_reader = (ring % 3) + 1; break;
			case 16: SET(SH_TEST, 17); SET(SH_READY, 17); break;
			case 17: SET(PSE_OQ_TDMA, 1); break;
			case 18: SET(RX_BASE(ring), 0x09818000); break;
			case 19: SET(CHUNK(0), DDR + 4096); break;
			case 20: SET(RX_CNT(ring), 52); break;
			case 21: case 22: case 23: case 24:
				sticky_reg = engines[i - 21];
				sticky_en = i < 23 ? PREF_EN : WRBK_EN;
				break;
			case 25: case 26: case 27: case 28:
				late_reg = engines[i - 25];
				late_bits = i < 27 ? PREF_BUSY : WRBK_BUSY;
				break;
			case 29: late_reg = INT_STA; late_bits = 1u << 29; break;
			case 30: late_reg = PSE_OQ_TDMA; late_bits = 1; break;
			case 31: late_reg = HP_CH(ring) + HP_START; late_bits = HP_BUSY; break;
			case 32: late_reg = SH_RESULT; late_bits = 4; break;
			case 33: delay_ack = TIMEOUT; break;
			case 34: SET(START_ID, 0); break;
			case 35: SET(DMA_OWNER, 0); break;
			case 36: SET(DMA_OWNER, 3); SET(START_ID, 3); break;
			case 37: late_reg = DMA_OWNER; late_bits = 2; break;
			}
			u32 ret = command(&m, 0x21, 0);
			if (!i) {
				assert(!ret && !m.active && rd(STOP) && !rd(DTCM_WORD(75)));
			} else {
				assert(ret && m.fault && rd(DTCM_WORD(75)) == SHADOW_ABI);
				if (i == 15 || i == 33)
					assert(ret == TX_TIMEOUT);
				if (i == 18 || i == 20)
					assert(rd(GLO_CFG) & GLO_RX_EN);
				assert(command(&m, 0x21, 0));
			}
			assert(writes == 1);
		}
	}
	puts("PASS all 4 canary rings, 148 invalid final states including late stop writeback and drain timeout");
}

static void host_high(void)
{
	/* A 36-bit HIF key can alias a perfectly valid 32-bit PAO grant.
	 * Populate the matching low header too. It must never be read. */
	for (u32 n = 0; n < 30; ++n) {
		u32 hi = n % 15 + 1, low = n < 15 ? HDR : 0;
		reset_all();
		struct sh_queue *q = &x[0].q[1];
		u32 d = offer(0,1,64,0,1);
		u32 key = low | hi;
		u32 id = (((key >> 4) ^ (key >> 13) ^ (key >> 22) ^
			   (hi << 7)) & 2047) * 4;
		u32 rec = HOST + ((id & 127) << 8);
		SET(SH_HOST_DIR(id >> 7), HOST);
		SET(d,low);
		SET(d+12, hi);
		SET(rec, key);
		SET(rec+4, 37);
		SET(rec+8, 1);
		SET(rec+12, ~37u);
		SET(rec+16, DATA + 0x20000);
		SET(rec+20, 96);
		SET(rec+124, 1 << q->id);
		SET(rec+128+4*q->id, rd(q->mib)-1);
		fill(DATA+0x20000,96,37);
		change = HDR;
		assert(!sh_poll(&x[0],q) && !sh_consume(&o,0));
		assert(q->st.host==1 && !q->st.pao && o.bytes[1]==96 && !flipped);
		d = offer(0,1,64,0,1);
		SET(d,low);
		SET(d+12, hi == 15 ? 1 : hi+1);
		assert(!sh_poll(&x[0],q) && q->st.denied==1 && !flipped);
		d = offer(0,1,64,0,1);
		SET(d+12,16);
		assert(!sh_poll(&x[0],q) && q->st.unsupported==1 && !flipped);
		assert(q->st.offered==1);
	}
	puts("PASS 36-bit host keys, low PAO aliases, wrong high bits and out-of-range addresses");
}
static void alignment(void)
{
	u32 a = SH_WORK(0)+2048, b = SH_TX(0,0);
	unsigned char *src = (void *)word(a), *dst = (void *)word(b);
	for (u32 i = 0; i < 2048; i++)
		src[i] = (i * 239u + (i >> 8) + 1) & 255;
	for (u32 pad = 0; pad < 16; pad++) {
		for (u32 n = 14; n <= BUFSZ; n++) {
			u32 size = (pad+n+15) & ~15u;
			end_src = a + size;
			end_dst = b + size;
			memcpy(dst,src,size);
			memset(dst+size,0xee,4);
			guarded = 1;
			sh_align_frame(b,a,pad,n,size);
			guarded = 0;
			assert(!memcmp(dst,src+pad,n));
			for (u32 i = n; i < size; ++i)
				assert(!dst[i]);
			assert(rd(b+size) == 0xeeeeeeee);
		}
	}
	puts("PASS 24368 Ethernet lengths/offsets with aligned SRAM bounds and zero padding");
}
static void subframes(void)
{
	struct sh_queue *q = &x[0].q[2], *u = &x[0].q[0], *v = &x[0].q[1];

	for (u32 host = 0; host < 2; host++) {
		tick = 0xfffff000u;
		reset_all();
		/* More than 1 ms total, less than 1 ms per subframe. */
		hp_delay = 24 * MHZ;
		u32 then = tick;
		if (host)
			host_packet(0,2,91,13);
		else
			offer(0,2,BUFSZ,2,13);
		offer(0,0,64,2,1);
		assert(!sh_poll(&x[0],q));
		assert(tick - then > SH_FRESH);
		assert(q->st.offered == 13 && !q->st.stale && q->st.produced == 1);
		assert(!q->st.resets && !u->st.resets && !v->st.resets);
		assert(u->st.produced == 1 && u->st.pending == 1 && !u->st.offered);
		assert(!sh_poll(&x[0],u) && !sh_poll(&x[0],v) && !sh_poll(&x[0],q));
		assert(!q->st.resets && !u->st.resets && !v->st.resets);
		assert(u->st.offered == 1 && !u->st.pending && !v->st.pending);
		for (u32 i = 0; i < 14; i++)
			assert(!sh_consume(&o,0));
		assert(rd(RETIRED(0)) == 14);
		reset_all();
		if (host)
			host_packet(0,2,91,13);
		else
			offer(0,2,BUFSZ,2,13);
		drift = q->count / 2;
		assert(!sh_poll(&x[0],q));
		assert(drift_events == 2 && q->st.offered == 1 && q->st.stale == 12);
		assert(q->st.pending == drift && q->st.produced == drift + 1);
		assert(!sh_consume(&o,0) && rd(PRODUCED(0)) == 1);
		reset_all();
		hp_delay = SH_FRESH;
		if (host)
			host_packet(0,2,91,13);
		else
			offer(0,2,BUFSZ,2,13);
		assert(!sh_poll(&x[0],q) && !q->st.offered && q->st.stale == 13);
		assert(!rd(PRODUCED(0)));
	}
	reset_all();
	v->count = 0;
	SET(v->regs, 0);
	assert(!sh_peers(&x[0],q));
	SET(SH_WED(0) + 12, (1u << 28) | (1u << 25));
	trigger = u->mib;
	assert(sh_peers(&x[0],q) == BAD_INDEX && trigger == u->mib);
	puts("PASS PAO/host aggregate checkpoints, pending peers, ABA lap, expired samples and read-clear guards");
}

static void host_ledger(void)
{
	reset_all();
	/* Exercise both sides of the private/spill boundary and all readers.
	 * A combined 13-bit hash must never alias the next reader's ledger. */
	assert(SH_HOST_IDS == 8192);
	SET(SH_SPILL(0) - 4, 17);
	SET(SH_SPILL(3), 23);
	for (u32 r = 0; r < 3; r++)
		for (u32 i = 0; i < SH_HOST_IDS; i++) {
			assert(!sh_seen_generation(&x[r], i));
			sh_remember(&x[r], i, 0xffffffffu - (r * SH_HOST_IDS + i));
		}
	for (u32 r = 0; r < 3; r++)
		for (u32 i = 0; i < SH_HOST_IDS; i++)
			assert(sh_seen_generation(&x[r], i) == 0xffffffffu - (r * SH_HOST_IDS + i));
	sh_wipe(SH_SPILL(1), SH_SPILL_BYTES);
	for (u32 r = 0; r < 3; r++)
		for (u32 i = 0; i < SH_HOST_IDS; i++) {
			u32 expected = r == 1 && i >= SH_PRIVATE_WORDS ?
				0 : 0xffffffffu - (r * SH_HOST_IDS + i);
			assert(sh_seen_generation(&x[r], i) == expected);
		}
	assert(rd(SH_SPILL(0) - 4) == 17 && rd(SH_SPILL(3)) == 23);
}

int main(void)
{
	host_ledger();
	alignment();
	subframes();
	host_high();
	marked();
	exercise();
	cursor_tests();
	stall();
	triggered();
	negative();
	retired_host();
	ownership();
	burst_pressure();
	host_reuse();
	revoke_before_publish();
	completion();
	startup_ownership();
	takeover_races();
	setup_boundaries();
	live_boundaries();
	control();
	report_wrap();
	final_writeback();
	return 0;
}
'''


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        prog = Path(tmp) / 'shadow'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-Werror', '-Wall', '-Wextra',
                        '-Wno-unused-function', '-fno-strict-aliasing', '-O1', '-no-pie',
                        '-fno-sanitize-recover=all', '-fsanitize=undefined,address',
                        '-I', str(fw), '-x', 'c', '-', '-o', prog],
                       text=True, input=source, check=True)
        subprocess.run([prog], check=True)
