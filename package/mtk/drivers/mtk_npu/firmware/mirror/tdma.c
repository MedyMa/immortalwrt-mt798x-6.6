// SPDX-License-Identifier: BSD-3-Clause
/* ReBB MT7988 only. In the owning RX task, make a private copy of
 * completed WDMA-path frames. Never advance CRX or submit a DMA request. */
typedef unsigned int u32;
#define REG(a) (*(volatile const u32 *)(a))
#define TDMA 0x15106000u
/* Same RX_DMA_EN and !LB_MODE requirement as the host, including
 * rejecting a missing device that reads as all ones. */
#define NATIVE_RX() ((REG(TDMA + 0x204) & 0x01000004u) == 4)
#define SLOTS 52u
#define DONE 0xc0000000u
#define LIMIT 512u
/* The stock consumer waits for this hook. Bound dwell as well as work
 * and never poll an incomplete slot. 32000 ticks at 800 MHz = 40 us.
 * Check before starting each extra header, not a hard realtime deadline. */
#define MAX_TICKS 32000u
#define FENCE() __asm__ volatile("memw" ::: "memory")

struct stats {
	/* Ten bits each: QDMA, WDMA group, WDMA unicast outside
	 * the copy pass. Bit 31 records a consumer gap between wakes. */
	u32 generation, frames, bytes, classes, wdma, ipv4, ipv6, arp, vlan;
	u32 rejected, attempts, cycles, end;
	u32 from_wdma, to_wdma, both, wifi_bytes, wifi_ipv4, wifi_ipv6, wifi_arp, wifi_vlan;
	u32 peak_pending, partial;
	/* Private prefix of completed slots, relative to head. */
	u32 head, seen, candidates, shift;
	/* Stay inside one word-addressed cache line. In a train, marks
	 * packs two 16-bit counters (total, corrupt), copies packs the
	 * byte sum below bit 20 and the number of full copies above it. */
	union {
		struct { u32 marks, copies, upstream, downstream, peer; };
		struct { u32 copied_bytes, digest, directions, tcp, udp; };
	};
};
/* Stage descriptor and request state in the existing private scratch
 * line so the stock RX stack frame stays at 112 bytes. Only this
 * task uses its local state. Keep the L2 words and descriptor fields
 * word-addressed, including masks that require only half a word. */
struct header {
	volatile u32 words[6];
	u32 len, ports, proto, digest;
	volatile u32 src, dst;
	volatile u32 flags;
	u32 live, token, take, type_at, group, payload, end, pattern;
	u32 bank, bucket, train_id;
};

/* Lines 13..16 belong to one RX core each. Lines 17..18 are read-only
 * after activation. Count only complete TCP/UDP copies, bucket 0 = miss. */
/* Private to one ring. In joint mode the first three distinct unicast
 * WDMA destinations are exact, never alias an overflow into a client.
 * Bits 20..29 count frames, low 20 bits count bytes (LIMIT * 1600).
 * Keep the native wire words private, including across host ioctls. */
struct dest {
	u32 mac, tail, volume;
};
struct hits {
	u32 generation, frames[9], bytes[9], end;
	struct dest dest[3];
	u32 egress, total;
};
_Static_assert(sizeof(struct hits) <= 128, "one rule line per ring");
_Static_assert(LIMIT * 1600 < (1u << 20), "train byte sum overflow");
_Static_assert(sizeof(struct stats) == 128, "one private line per ring");
_Static_assert(sizeof(struct header) <= 128, "one scratch line per ring");

static inline __attribute__((always_inline)) u32 cycles(void)
{
	u32 n;
	__asm__ volatile("rsr.ccount %0" : "=a"(n) :: "memory");
	return n;
}

static inline __attribute__((always_inline)) int wireless(u32 port)
{
	return port == 8 || port == 9 || port == 13;
}

/* Word-only SRAM accesses. Keep exactly the 14/18/22-byte L2 header,
 * never packet payload. A copy stays inside this RX task and is erased
 * before returning to the stock consumer, even after a failed recheck. */
static inline __attribute__((always_inline)) int
snapshot(struct header *h, u32 buf, u32 len, u32 ports)
{
	u32 i, word;

	h->words[0] = REG(buf);
	h->words[1] = REG(buf+4);
	h->words[2] = REG(buf+8);
	for (i = 3; i < 6; ++i) {
		if (len < i * 4 + 4)
			return 0;
		word = REG(buf + i * 4);
		if (i == 5 || ((word & 65535) != 0x0081 && (word & 65535) != 0xa888)) {
			h->words[i] = word & 65535;
			h->type_at = i;
			h->ports = ports;
			h->len = len;
			return 1;
		}
		h->words[i] = word;
	}
	return 0;
}

static inline __attribute__((always_inline)) void
consume(struct header *h, volatile struct stats *s)
{
	u32 i, t, src = h->ports >> 8, dst = h->ports & 15;

	i = h->type_at;
	t = h->words[i];
	s->frames++;
	s->bytes += h->len;
	s->classes += src == 5 || dst == 5;
	s->ipv4 += t == 0x0008;
	s->ipv6 += t == 0xdd86;
	s->arp += t == 0x0608;
	s->vlan += i != 3;
	if (wireless(src) || wireless(dst)) {
		/* Count independently of the train selector and rule bank.
		 * In ordinary unicast mode the last field covers the gap
		 * between opening the RX observer and enabling full copies. */
		if (h->words[0] & 1)
			s->classes += 1u << 10;
		else if (!h->live)
			s->classes += 1u << 20;
		s->wdma++;
		s->from_wdma += wireless(src);
		s->to_wdma += wireless(dst);
		s->both += wireless(src) && wireless(dst);
		s->wifi_bytes += h->len;
		s->wifi_ipv4 += t == 0x0008;
		s->wifi_ipv6 += t == 0xdd86;
		s->wifi_arp += t == 0x0608;
		s->wifi_vlan += i != 3;
	}
}

static inline __attribute__((always_inline)) u32 net16(u32 v)
{
	return ((v & 255) << 8) | ((v >> 8) & 255);
}

/* The same first-match destination rules as the exclusive consumer.
 * Walk the private chunk, with aligned word reads even at offset 14.
 * The bank is serialized in wire order. No SR1/HPDMA or CX0 mailbox. */
static inline __attribute__((always_inline)) u32
match(volatile u32 *data, u32 j, u32 p, u32 proto, volatile u32 *bank)
{
	u32 family = (data[j] & 65535) == 8 ? 4 : 6;
	u32 port = net16(data[p+1]);

	data += j + (family == 4 ? 4 : 6);
	__asm__ volatile("dhi %0, 0; dhi %0, 128; memw" :: "a"(bank) : "memory");
	for (u32 i = 1; i <= 8; ++i, bank += 6) {
		u32 key = bank[0], ports = bank[1];
		u32 bits = (key >> 8) & 255, protocol = (key >> 16) & 255;

		if ((key & 255) != family || (protocol && protocol != proto) ||
		    port < net16(ports) || port > net16(ports >> 16))
			continue;
		for (u32 k = 0; k < 4 && bits; ++k) {
			u32 part = bits < 32 ? bits : 32;
			u32 diff = ((data[k] >> 16) | (data[k+1] << 16)) ^ bank[k+2];

			if (((net16(diff) << 16) | net16(diff >> 16)) >> (32 - part))
				break;
			bits -= part;
		}
		if (!bits)
			return i;
	}
	return 0;
}

/* Packed direction counts have ten bits each, bounded by LIMIT.
 * Classify only complete transport headers in the first private chunk.
 * As in the dedicated consumer, never guess ports on fragments. */
_Static_assert(LIMIT < 1024, "direction counter overflow");
static inline __attribute__((always_inline)) u32
transport(volatile u32 *data, u32 len, struct header *h, volatile u32 *bank)
{
	u32 type, p, proto, end, size, j = h->type_at;

	type = data[j] & 65535;
	/* Each aligned offset precedes the protocol header by two bytes. */
	if (type == 0x0008 && len >= 4*j + 22) {
		if (((data[j] >> 20) & 15) != 4 || (net16(data[j+2]) & 0xbfff))
			return 0;
		p = (data[j] >> 16) & 15;
		if (p < 5)
			return 0;
		end = 4*j + 2 + net16(data[j+1]);
		proto = data[j+2] >> 24;
		p += j;
	} else if (type == 0xdd86 && len >= 4*j + 42) {
		if (((data[j] >> 20) & 15) != 6)
			return 0;
		end = 4*j + 42 + net16(data[j+1] >> 16);
		proto = data[j+2] & 255;
		p = j + 10;
		for (u32 k = 0; k < 3 && (proto == 0 || proto == 43 || proto == 60); k++) {
			if (4*p + 10 > end || p >= 30 || end > len || (!proto && k))
				return 0;
			size = data[p] >> 16;
			proto = size & 255;
			p += 2 + (size >> 8) * 2;
		}
	} else {
		return 0;
	}
	if (end > len || 4*p + 2 > end)
		return 0;
	size = end - 4*p - 2;
	if (proto == 17) {
		if (size < 8 || p > 29 || net16(data[p+1] >> 16) != size)
			return 0;
	} else if (proto == 6 && size >= 20 && p <= 26) {
		u32 hdr = ((data[p+3] >> 20) & 15) * 4;

		if (hdr < 20 || hdr > size || 4*p + 2 + hdr > 128)
			return 0;
	} else {
		return 0;
	}
	if (h->bank)
		h->bucket = match(data, j, p, proto, bank);
	return proto;
}

/* One explicitly requested test train. No addresses or packet data are
 * exported by the observer. Parse Ethernet + 0..2 tags + direct UDP over IPv4/IPv6.
 * UDP payload: "TD", LE cookie, LE sequence, LE payload length and
 * deterministic LE words. The first word after "TD" is 4-byte aligned.
 * Return 0 for unrelated traffic, 1..32 for a candidate sequence and
 * 33 for a corrupt marked datagram. Ignore L2 padding beyond IP length. */
static inline __attribute__((always_inline)) u32
check_train(struct header *h, u32 buf, u32 len, u32 token)
{
	u32 i, t, p, end, size, seq, word;

	/* Untagged HNAT ASM only. 01:00:5e:7f:4f:58,
	 * source:47987 to 239.255.79.88:47988, aligned LE words. */
	if (h->group && (len < 56 || !wireless(h->ports >> 8) || wireless(h->ports & 15) ||
	    h->words[0] != 0x7f5e0001 ||
	    (h->words[1] & 65535) != 0x584f || h->type_at != 3 || h->words[3] != 8 ||
	    ((REG(buf+24) >> 16) | (REG(buf+28) << 16)) != h->group ||
	    (REG(buf+28) >> 16) != 0xffef || REG(buf+32) != 0x73bb584f))
		return 0;
	i = h->type_at;
	t = h->words[i];
	/* p is two bytes before the start of the IP header. */
	p = i * 4;
	if (t == 0x0008 && p + 44 <= len) {
		if (((REG(buf+p) >> 16) & 255) != 0x45 ||
		    (REG(buf+p+8) >> 24) != 17 || (net16(REG(buf+p+8)) & 0xbfff))
			return 0;
		end = p + 2 + net16(REG(buf+p+4));
		p += 20;
	} else if (t == 0xdd86 && p + 64 <= len) {
		if (((REG(buf+p) >> 20) & 15) != 6 || (REG(buf+p+8) & 255) != 17)
			return 0;
		end = p + 42 + net16(REG(buf+p+4) >> 16);
		p += 40;
	} else {
		return 0;
	}
	/* p now precedes UDP by two bytes. Never trust network lengths
	 * for accesses before checking against the owned descriptor. */
	word = REG(buf+p+4);
	if (net16(word) != 47988 || (REG(buf+p+8) >> 16) != 0x4454 ||
	    REG(buf+p+12) != token)
		return 0;
	size = net16(word >> 16);
	seq = REG(buf+p+16);
	/* Bind length to the sequence, not a sender-supplied claim. */
	if (seq >= 32 || size != ((seq & 3) == 0 ? 58u : (seq & 3) == 1 ? 134u :
				(seq & 3) == 2 ? 518u : 1410u) || p+2+size != end ||
	    end > len || REG(buf+p+20) != size-8)
		return 33;
	h->payload = p + 24;
	h->end = end;
	h->pattern = token ^ (seq * 0x01010101u);
	return seq + 1;
}

/* Same rolling word digest as the dedicated TOPS consumer. Stream the
 * whole unicast frame through a private cache line while ReBB owns the
 * completion. No HPDMA reservation, second ring owner or payload export.
 * Check train payload on the same private words, never a second copy. */
static inline __attribute__((always_inline)) u32
copy_unicast(volatile u32 *chunk, u32 buf, u32 len, u32 digest, u32 start,
	     struct header *h, u32 id, volatile u32 *control)
{
	u32 n, word, data;

	if (h->token) {
		/* A marked train must verify its per-word pattern too. */
		for (n = 0; n < len; n += 4) {
			word = REG(buf + n);
			if (len - n < 4)
				word &= (1u << (8 * (len - n))) - 1;
			chunk[(n >> 2) & 31] = word;
			data = chunk[(n >> 2) & 31];

			/* Do not credit a changed L2 header to the earlier unicast
			 * snapshot. The final header word ends at EtherType. */
			if (n < 24 && n / 4 <= h->type_at) {
				u32 mask = n / 4 == h->type_at ? 65535 : ~0u;

				if ((data & mask) != h->words[n / 4])
					break;
			}
			if (data != word)
				break;
			if (id && n >= h->payload && n < h->end) {
				h->pattern += 0x9e3779b9u;
				if (data != h->pattern)
					break;
			}
			if ((n & 127) == 124 && cycles() - start >= MAX_TICKS)
				break;
		}
		goto out;
	}

	/* snapshot() checked the complete aligned word at type_at.
	 * Revalidate L2 before streaming the rest of the frame. */
	digest ^= len;
	for (n = 0; n / 4 <= h->type_at; n += 4) {
		u32 mask = n / 4 == h->type_at ? 65535 : ~0u;

		word = REG(buf + n);
		chunk[n >> 2] = word;
		data = chunk[n >> 2];
		if (data != word || (data & mask) != h->words[n >> 2])
			goto fail;
		digest = ((digest << 5) | (digest >> 27)) ^ data;
	}
	do {
		u32 stop = (n | 127u) + 1;

		if (stop > len)
			stop = len;

		/* Keep both pairs within this private line. Fold words in
		 * arrival order only after reading back the exact copy. */
		while (n + 16 <= stop) {
			volatile u32 *dst = chunk + ((n >> 2) & 31);
			u32 a = REG(buf + n);
			u32 b = REG(buf + n + 4);

			dst[0] = a;
			dst[1] = b;
			if (dst[0] != a || dst[1] != b)
				goto fail;
			digest = ((digest << 5) | (digest >> 27)) ^ a;
			digest = ((digest << 5) | (digest >> 27)) ^ b;
			a = REG(buf + n + 8);
			b = REG(buf + n + 12);
			dst[2] = a;
			dst[3] = b;
			if (dst[2] != a || dst[3] != b)
				goto fail;
			digest = ((digest << 5) | (digest >> 27)) ^ a;
			digest = ((digest << 5) | (digest >> 27)) ^ b;
			n += 16;
		}
		/* Up to three whole words and one zero-padded tail. */
		while (n < stop) {
			word = REG(buf + n);
			if (stop - n < 4)
				word &= (1u << (8 * (stop - n))) - 1;
			chunk[(n >> 2) & 31] = word;
			data = chunk[(n >> 2) & 31];
			if (data != word)
				goto fail;
			digest = ((digest << 5) | (digest >> 27)) ^ data;
			n += 4;
		}
		/* Parse once, before the next block reuses the line. */
		if (n <= 128)
			h->proto = transport(chunk, len, h, control + 17 * 32);
		if (cycles() - start >= MAX_TICKS)
			goto fail;
	} while (n < len);
	h->digest = digest;
	goto out;
fail:
	n = 0;
out:
	for (u32 j = 0; j < 32; ++j)
		chunk[j] = 0;
	__asm__ volatile("memw; dhwb %0, 0; memw" :: "a"(chunk) : "memory");
	return n >= len;
}

/* At most SLOTS - 1 completions can be pending. Process the entire
 * initial DRX snapshot. A full-copy window follows new arrivals only
 * within the original time/attempt budget and with CRX fixed. With
 * a single consumer, observed slots form one contiguous prefix.
 * Retiring that prefix needs no bitmap or extra access to packet memory.
 */
void observe_rx(u32 ring, volatile u32 *control, u32 generation)
{
	u32 start = cycles(), r, base, head, slot, d, buf, len;
	u32 i, j, drx, distance, pending, touched = 0;
	volatile struct stats *s;
	struct header *h;

	if (ring >= 4 || !generation)
		return;
	s = (volatile struct stats *)(control + 32 * (ring + 1));
	h = (struct header *)(control + 32 * (ring + 5));
	if (s->generation != generation) {
		for (i = 0; i < sizeof(*s) / 4; i++)
			((volatile u32 *)s)[i] = 0;
		s->shift = control[1] <= 8 ? control[1] : 0;
		s->generation = generation;
	}
	if (s->attempts >= LIMIT)
		return;
	s->end = 0;
	s->attempts++;
	r = TDMA + 0x100 + 16 * ring;
	base = 0x09818000u + ring * 0x3640;
	if (!NATIVE_RX() || REG(r) != base || REG(r+4) != SLOTS)
		goto reject;
	head = REG(r+8);
	drx = REG(r+12);
	if (head >= SLOTS || drx >= SLOTS)
		goto reject;
	slot = head + 1 == SLOTS ? 0 : head + 1;
	pending = drx >= slot ? drx - slot : SLOTS + drx - slot;
	if (s->peak_pending < pending)
		s->peak_pending = pending;
	distance = head >= s->head ? head - s->head : SLOTS + head - s->head;
	/* ReBB may consume later arrivals without another wake. A gap
	 * cannot be recovered by rereading slots after CRX has moved. */
	if (s->attempts > 1 && distance > s->seen)
		s->classes |= 1u << 31;
	s->head = head;
	i = distance < s->seen ? s->seen - distance : 0;
	/* Only CRX retirement can shorten the observed prefix. A transient
	 * DRX rollback (even to empty) must not rearm completed slots. */
	s->seen = i;
	if (i > pending)
		goto reject;
	slot += i;
	if (slot >= SLOTS)
		slot -= SLOTS;
	/* Validate the ownership boundary even on a repeated interrupt.
	 * Never read packet memory a second time for an observed slot. */
	if (i) {
		u32 flags, last = slot ? slot - 1 : SLOTS - 1;

		d = base + 32 * last;
		flags = REG(d+4);
		if (!(flags >> 31))
			goto partial;
		FENCE();
		len = (flags >> 8) & 0xffff;
		if ((flags & DONE) != DONE || len < 16 || len > 1600 ||
		    REG(d) != 0x09700200u + ring * 0x40000 + last * 2048)
			goto reject;
	}
	if (i == pending)
		goto publish;
	for (; i < pending; i++) {
		if (touched) {
			if (s->attempts >= LIMIT || cycles() - start >= MAX_TICKS)
				goto partial;
			/* Stop promptly on close, reset, or a new window. */
			__asm__ volatile("dhi %0, 0; memw" :: "a"(control) : "memory");
			if (control[0] != generation)
				goto partial;
			s->attempts++;
			if (++slot == SLOTS)
				slot = 0;
		}
		d = base + 32 * slot;
		touched = 1;
		h->flags = REG(d+4);
		if (!(h->flags >> 31))
			goto partial;
		FENCE();
		len = (h->flags >> 8) & 0xffff;
		buf = 0x09700200u + ring * 0x40000 + slot * 2048;
		if ((h->flags & DONE) != DONE || len < 16 || len > 1600 || REG(d) != buf)
			goto reject;
		h->dst = REG(d+8);
		h->src = REG(d+16);
		/* Count stable completions, not interrupts. Skip packet memory
		 * entirely for unselected slots. Ownership stays with ReBB. */
		h->token = s->shift ? 0 : control[2];
		h->take = !(s->candidates & ((1u << s->shift) - 1));
		if (h->take && !snapshot(h, buf, len, ((h->src >> 8) & 0xf00) | ((h->dst >> 8) & 15)))
			goto reject;
		/* A train shares the unicast pass. Verify the marked subset
		 * in place and never credit a failed or incomplete copy.
		 * WDMA may deliver unpadded Ethernet, e.g. a 54-byte TCP ACK.
		 * snapshot() already validated the complete L2 header. */
		h->group = h->token ? control[4] : 0;
		h->live = h->take && !s->shift && (h->token || control[3] == generation) &&
			  !!(h->words[0] & 1) == !!h->group &&
			  (wireless(h->ports >> 8) || wireless(h->ports & 15));
		h->train_id = h->live && h->token ?
			check_train(h, buf, len, h->token) : 0;
		if (h->group && !h->train_id)
			h->live = 0;
		/* The complement selects joint processing on the same bank.
		 * Neither selector can be zero for a valid generation. */
		h->bank = h->live && !h->token ? control[5] : 0;
		/* Yield the joint pass at 75% occupancy. ReBB still consumes. */
		if (h->bank && h->bank != generation &&
		    (h->bank != ~generation || pending >= SLOTS * 3 / 4))
			goto partial;
		if (h->live && h->train_id <= 32 &&
		    !copy_unicast(control + 32 * (9 + ring), buf, len,
				  h->token ? 0 : s->digest, start, h, h->train_id, control)) {
			if (!h->train_id)
				goto partial;
			h->train_id = 33;
		}
		if (h->token || h->live) {
			__asm__ volatile("dhi %0, 0; memw" :: "a"(control) : "memory");
			if (control[0] != generation || control[2] != h->token ||
			    (h->live && !h->token && control[3] != generation) ||
			    (h->bank && control[5] != h->bank) ||
			    (h->token && control[4] != h->group) ||
			    cycles() - start >= MAX_TICKS)
				goto partial;
		}
		FENCE();
		drx = REG(r+12);
		if (drx >= SLOTS || drx == slot || REG(d+8) != h->dst || REG(d+16) != h->src ||
		    REG(d+4) != h->flags || REG(d) != buf || REG(r+8) != head ||
		    REG(r) != base || REG(r+4) != SLOTS || !NATIVE_RX())
			goto reject;
		if ((drx > head ? drx - head - 1 : SLOTS + drx - head - 1) < pending)
			goto reject;
		s->candidates++;
		if (h->take)
			consume(h, s);
		/* Publish only after the descriptor and control rechecks. */
		if (h->live && h->token && h->train_id <= 32)
			s->copies += (1u << 20) + len;
		if (h->live && !h->token) {
			if (h->bank && (h->proto || h->bank != generation)) {
				volatile struct hits *v = (volatile struct hits *)(control + 32 * (13 + ring));

				if (v->generation != generation) {
					for (j = 0; j < sizeof(*v) / 4; ++j)
						((volatile u32 *)v)[j] = 0;
					v->generation = generation;
				}
				v->end = 0;
				if (h->proto) {
					v->frames[h->bucket]++;
					v->bytes[h->bucket] += len;
				}
				if (h->bank != generation) {
					u32 volume = (1u << 20) + len;

					v->total += volume;
					if (wireless(h->ports & 15)) {
						u32 mac = h->words[0], tail = h->words[1] & 65535;

						v->egress += volume;
						for (j = 0; (mac | tail) && j < 3; j++) {
							volatile struct dest *a = &v->dest[j];

							if (a->volume && (a->mac != mac || a->tail != tail))
								continue;
							a->mac = mac;
							a->tail = tail;
							a->volume += volume;
							break;
						}
					}
				}
				v->end = ~generation;
				__asm__ volatile("memw; dhwb %0, 0; memw" :: "a"(v) : "memory");
			}
			s->copied_bytes += len;
			s->digest = h->digest;
			s->tcp += h->proto == 6;
			s->udp += h->proto == 17;
			if (!wireless(h->ports >> 8))
				s->directions += 1u << 10;
			else if (!wireless(h->ports & 15))
				s->directions++;
			else
				s->directions += 1u << 20;
		} else if (h->train_id) {
			s->marks++;
			if (h->train_id > 32)
				s->marks += 1u << 16;
			else if (!wireless((h->src >> 16) & 15))
				s->downstream |= 1u << (h->train_id - 1);
			else if (!wireless((h->dst >> 8) & 15))
				s->upstream |= 1u << (h->train_id - 1);
			else
				s->peer |= 1u << (h->train_id - 1);
		}
		s->seen = i + 1;
		/* ReBB may drain a second or later arrival before sleeping.
		 * Follow the already validated producer only to the end of
		 * this ring (at most SLOTS - 1). Never wait or reset start. */
		if (i + 1 == pending && !h->token && !s->shift &&
		    control[3] == generation) {
			pending = drx > head ? drx - head - 1 : SLOTS + drx - head - 1;
			if (s->peak_pending < pending)
				s->peak_pending = pending;
		}
	}
	goto publish;
reject:
	s->rejected++;
partial:
	s->partial++;
publish:
	if (touched) {
		for (j = 0; j < sizeof(*h) / 4; ++j)
			((volatile u32 *)h)[j] = 0;
		__asm__ volatile("memw; dhwb %0, 0; memw" :: "a"(h) : "memory");
	}
	s->cycles += cycles() - start;
	FENCE();
	s->end = ~generation;
	__asm__ volatile("memw; dhwb %0, 0; memw" :: "a"(s) : "memory");
}
