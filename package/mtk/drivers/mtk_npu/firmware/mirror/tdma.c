// SPDX-License-Identifier: BSD-3-Clause
/* ReBB MT7988 only. In the owning RX task, make a private L2 copy of
 * completed WDMA-path frames. Never advance CRX or submit a DMA request. */
typedef unsigned int u32;
#define REG(a) (*(volatile const u32 *)(a))
#define TDMA 0x15106000u
#define SLOTS 52u
#define DONE 0xc0000000u
#define LIMIT 512u
/* The stock consumer waits for this hook. Bound dwell as well as work
 * and never poll an incomplete slot. 32000 ticks at 800 MHz = 40 us.
 * Check before starting each extra header, not a hard realtime deadline. */
#define MAX_TICKS 32000u
#define FENCE() __asm__ volatile("memw" ::: "memory")

struct stats {
	u32 generation, frames, bytes, qdma, wdma, ipv4, ipv6, arp, vlan;
	u32 rejected, attempts, cycles, end;
	u32 from_wdma, to_wdma, both, wifi_bytes, wifi_ipv4, wifi_ipv6, wifi_arp, wifi_vlan;
	u32 peak_pending, partial;
	/* Private prefix of completed slots, relative to head. */
	u32 head, seen, candidates, shift;
	/* Controlled datagrams only. Three disjoint directions, 32 IDs. */
	u32 marked, corrupt, upstream, downstream, peer;
};
struct header {
	u32 words[6], len, ports;
};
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
snapshot(volatile struct header *h, u32 buf, u32 len, u32 ports)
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
			h->ports = ports;
			h->len = len;
			return 1;
		}
		h->words[i] = word;
	}
	return 0;
}

static inline __attribute__((always_inline)) void
consume(volatile struct header *h, volatile struct stats *s)
{
	u32 i, t, src = h->ports >> 8, dst = h->ports & 15;

	for (i = 3; i < 6; ++i) {
		t = h->words[i] & 65535;
		if (t != 0x0081 && t != 0xa888)
			break;
	}
	s->frames++;
	s->bytes += h->len;
	s->qdma += src == 5 || dst == 5;
	s->ipv4 += t == 0x0008;
	s->ipv6 += t == 0xdd86;
	s->arp += t == 0x0608;
	s->vlan += i != 3;
	if (wireless(src) || wireless(dst)) {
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

/* One explicitly requested test train. No addresses or packet data are
 * exported by the observer. Parse Ethernet + 0..2 tags + direct UDP over IPv4/IPv6.
 * UDP payload: "TD", LE cookie, LE sequence, LE payload length and
 * deterministic LE words. The first word after "TD" is 4-byte aligned.
 * Return 0 for unrelated traffic, 1..32 for a verified sequence and
 * 33 for a corrupt marked datagram. Ignore L2 padding beyond IP length. */
static inline __attribute__((always_inline)) u32 net16(u32 v)
{
	return ((v & 255) << 8) | ((v >> 8) & 255);
}

static inline __attribute__((always_inline)) u32
check_train(volatile struct header *h, u32 buf, u32 len, u32 token)
{
	u32 src = h->ports >> 8, dst = h->ports & 15;
	u32 i, t, p, end, size, n, seq, word;

	if (!wireless(src) && !wireless(dst))
		return 0;
	for (i = 3; i < 6; ++i) {
		t = h->words[i] & 65535;
		if (t != 0x0081 && t != 0xa888)
			break;
	}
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
	word = token ^ (seq * 0x01010101u);
	for (n = p+24; n < end; n += 4) {
		word += 0x9e3779b9u;
		if (REG(buf+n) != word)
			return 33;
	}
	return seq + 1;
}

/* At most SLOTS - 1 completions can be pending. Process the entire
 * initial DRX snapshot, never chase the producer. With a single consumer
 * the completed slots we have already seen form one contiguous prefix.
 * Retiring that prefix needs no bitmap or extra access to packet memory.
 */
void observe_rx(u32 ring, volatile u32 *control, u32 generation)
{
	u32 start = cycles(), r, base, head, slot, d, buf, flags, len, src, dst;
	u32 i, j, drx, distance, pending, touched = 0, take;
	u32 id;
	volatile struct stats *s;
	volatile struct header *h;

	if (ring >= 4 || !generation)
		return;
	s = (volatile struct stats *)(control + 32 * (ring + 1));
	h = (volatile struct header *)(control + 32 * (ring + 5));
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
	base = 0x09818000u + ring * 0x3250;
	if (!(REG(TDMA + 0x204) & 4) || REG(r) != base || REG(r+4) != SLOTS)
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
	s->head = head;
	i = distance < s->seen ? s->seen - distance : 0;
	/* A shrinking prefix indicates a reset or an unseen wrap. Never
	 * re-count an ambiguous completion on a repeated interrupt. */
	if (i > pending) {
		s->seen = pending;
		if (pending)
			goto reject;
		goto publish;
	}
	s->seen = i;
	slot += i;
	if (slot >= SLOTS)
		slot -= SLOTS;
	/* Validate the ownership boundary even on a repeated interrupt.
	 * Never read packet memory a second time for an observed slot. */
	if (i) {
		u32 last = slot ? slot - 1 : SLOTS - 1;

		d = base + 32 * last;
		flags = REG(d+4);
		if (!(flags >> 31)) {
			s->seen = i - 1;
			goto partial;
		}
		FENCE();
		len = (flags >> 8) & 0xffff;
		if ((flags & DONE) != DONE || len < 16 || len > 1600 ||
		    REG(d) != 0x09700200u + ring * 0x40000 + last * 2048)
			goto reject;
	}
	for (; i < pending; i++) {
		u32 token;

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
		flags = REG(d+4);
		if (!(flags >> 31))
			goto partial;
		FENCE();
		len = (flags >> 8) & 0xffff;
		buf = 0x09700200u + ring * 0x40000 + slot * 2048;
		if ((flags & DONE) != DONE || len < 16 || len > 1600 || REG(d) != buf)
			goto reject;
		dst = REG(d+8);
		src = REG(d+16);
		touched = 1;
		/* Count stable completions, not interrupts. Skip packet memory
		 * entirely for unselected slots. Ownership stays with ReBB. */
		take = !(s->candidates & ((1u << s->shift) - 1));
		if (take && !snapshot(h, buf, len, ((src >> 8) & 0xf00) | ((dst >> 8) & 15)))
			goto reject;
		token = s->shift ? 0 : control[2];

		id = take && token ? check_train(h, buf, len, token) : 0;
		if (token) {
			__asm__ volatile("dhi %0, 0; memw" :: "a"(control) : "memory");
			if (control[0] != generation || control[2] != token ||
			    cycles() - start >= MAX_TICKS)
				goto partial;
		}
		FENCE();
		drx = REG(r+12);
		if (drx >= SLOTS || drx == slot || REG(d+8) != dst || REG(d+16) != src ||
		    REG(d+4) != flags || REG(d) != buf || REG(r+8) != head ||
		    REG(r) != base || REG(r+4) != SLOTS || !(REG(TDMA + 0x204) & 4))
			goto reject;
		if ((drx > head ? drx - head - 1 : SLOTS + drx - head - 1) < pending)
			goto reject;
		s->candidates++;
		if (take)
			consume(h, s);
		/* Publish ID evidence only after the descriptor recheck. */
		if (id) {
			s->marked++;
			if (id > 32)
				s->corrupt++;
			else if (!wireless((src >> 16) & 15))
				s->downstream |= 1u << (id - 1);
			else if (!wireless((dst >> 8) & 15))
				s->upstream |= 1u << (id - 1);
			else
				s->peer |= 1u << (id - 1);
		}
		s->seen = i + 1;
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
