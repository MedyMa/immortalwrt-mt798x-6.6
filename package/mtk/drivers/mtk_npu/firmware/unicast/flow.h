// SPDX-License-Identifier: GPL-2.0-only
/* Per RX core. Only inspect the scratch copy, never the forwarding buffer.
 * Rules are the immutable 8 x 24 byte network-order PPE rule bank. */
struct pair64 { u32 lo, hi; };
struct station { u32 mac, tail; struct pair64 bytes; };
struct report {
	u32 tcp, udp, unknown, hit, limited, busy, elapsed, peak, depth;
	u32 matches[9]; /* zero is unmatched */
	struct pair64 bytes[9];
	struct station station[3];
	u32 token, up, down, peer, duplicate, corrupt;
};
_Static_assert(sizeof(struct report) == REPORT_WORDS * 4, "flow report");

struct tuple {
	u32 family, proto, ports, src[4], dst[4];
};
struct entry { struct tuple key; u32 rule; };
struct classifier {
	struct entry cache[16];
	u32 bank[48], busy, start, limited, pressure;
};

static inline void charge(struct pair64 *v, u32 len)
{
	v->lo += len;
	v->hi += v->lo < len;
}

/* The cluster permits aligned 32-bit accesses only. */
static inline u32 octet(u32 a)
{
	return (rd(a & ~3u) >> ((a & 3) * 8)) & 255;
}

static inline u32 be16(u32 a)
{
	return (octet(a) << 8) | octet(a + 1);
}

static inline u32 be32(u32 a)
{
	return (be16(a) << 16) | be16(a + 2);
}

/* Never infer ports on fragments, encrypted headers or short packets.
 * The key describes the frame at TDMA, potentially after NAT. */
static u32 decode(u32 ip, u32 n, u32 type, struct tuple *k)
{
	u32 offset, end, proto, size;

	if (type == 0x0008) {
		if (n < 20 || (octet(ip) >> 4) != 4 || (be16(ip + 6) & 0xbfff))
			return 0;
		offset = (octet(ip) & 15) * 4;
		end = be16(ip + 2);
		if (offset < 20 || end > n || offset > end)
			return 0;
		k->family = 4;
		k->src[0] = be32(ip + 12);
		k->dst[0] = be32(ip + 16);
		proto = octet(ip + 9);
	} else if (type == 0xdd86) {
		if (n < 40 || (octet(ip) >> 4) != 6)
			return 0;
		offset = 40;
		end = 40 + be16(ip + 4);
		if (end > n)
			return 0;
		proto = octet(ip + 6);
		for (u32 i = 0; i < 3 && (proto == 0 || proto == 43 || proto == 60); ++i) {
			if (offset + 8 > end || (!proto && offset != 40))
				return 0;
			size = 8 + 8 * octet(ip + offset + 1);
			proto = octet(ip + offset);
			offset += size;
			if (offset > end)
				return 0;
		}
		k->family = 6;
		for (u32 i = 0; i < 4; ++i) {
			k->src[i] = be32(ip + 8 + 4 * i);
			k->dst[i] = be32(ip + 24 + 4 * i);
		}
	} else {
		return 0;
	}
	if (proto == 6) {
		if (offset + 20 > end)
			return 0;
		size = (octet(ip + offset + 12) >> 4) * 4;
		if (size < 20 || size > end - offset)
			return 0;
	} else if (proto != 17 || offset + 8 > end || be16(ip + offset + 4) != end - offset) {
		return 0;
	}
	k->proto = proto;
	k->ports = be32(ip + offset);
	return 1;
}

static u32 lookup(struct classifier *c, struct tuple *k, struct report *v)
{
	u32 hash = 0, port = k->ports & 65535, rule = 0;
	const u32 *key = (const u32 *)k;
	struct entry *e;

	for (u32 i = 0; i < sizeof(*k) / 4; ++i)
		hash = (hash ^ key[i]) * 16777619u;
	e = &c->cache[(hash ^ (hash >> 16)) & 15];
	for (u32 i = 0; i < sizeof(*k) / 4; ++i)
		if (((const u32 *)&e->key)[i] != key[i])
			goto miss;
	v->hit++;
	return e->rule;
miss:
	for (u32 i = 0; i < 8; ++i) {
		const u32 *b = c->bank + i * 6;
		u32 proto = (b[0] >> 8) & 255, bits = (b[0] >> 16) & 255;
		if ((b[0] >> 24) != k->family || (proto && proto != k->proto) ||
		    port < (b[1] >> 16) || port > (b[1] & 65535))
			continue;
		for (u32 j = 0; j < 4 && bits; ++j) {
			u32 take = bits < 32 ? bits : 32;
			if ((k->dst[j] ^ b[j + 2]) >> (32 - take))
				break;
			bits -= take;
		}
		if (!bits) {
			rule = i + 1;
			break;
		}
	}
	for (u32 i = 0; i < sizeof(*k) / 4; ++i)
		((u32 *)&e->key)[i] = key[i];
	e->rule = rule;
	return rule;
}

/* Only identify a visible destination on a WDMA egress. An upstream
 * post-NAT router MAC would falsely merge clients. Keep bounded exact
 * counters, never merge collisions or extrapolate to unseen traffic. */
static void account_station(struct report *v, u32 buf, u32 len)
{
	u32 mac = be32(buf), tail = be16(buf + 4);

	if (!(mac | tail))
		return;
	for (u32 i = 0; i < 3; ++i) {
		struct station *s = &v->station[i];

		if (!(s->mac | s->tail) || (mac == s->mac && tail == s->tail)) {
			s->mac = mac;
			s->tail = tail;
			charge(&s->bytes, len);
			return;
		}
	}
}

/* Optional, single-session diagnostic using the stock TDMA observer's
 * 32-datagram format. Never expose payload or touch forwarding metadata. */
static void observe(struct report *v, u32 ip, u32 n, u32 type, u32 from, u32 to)
{
	u32 udp, end, size, seq, value, bit, length;

	if (type == 0x0008 && n >= 42 && octet(ip) == 0x45 &&
	    octet(ip + 9) == 17 && !(be16(ip + 6) & 0xbfff)) {
		udp = ip + 20;
		end = be16(ip + 2);
	} else if (type == 0xdd86 && n >= 62 && (octet(ip) >> 4) == 6 &&
		   octet(ip + 6) == 17) {
		udp = ip + 40;
		end = 40 + be16(ip + 4);
	} else {
		return;
	}
	/* UDP starts at 2 mod 4, the token and sequence are aligned. */
	if (be16(udp + 2) != 47988 || be16(udp + 8) != 0x5444 ||
	    rd(udp + 10) != v->token)
		return;
	size = be16(udp + 4);
	seq = rd(udp + 14);
	length = (seq & 3) == 0 ? 50u : (seq & 3) == 1 ? 126u :
		 (seq & 3) == 2 ? 510u : 1402u;
	if (seq >= 32 || size != length + 8 || end > n ||
	    udp - ip + size != end || rd(udp + 18) != length)
		goto bad;
	value = v->token ^ (seq * 0x01010101u);
	for (u32 pos = udp + 22; pos < ip + end; pos += 4) {
		value += 0x9e3779b9u;
		if (rd(pos) != value)
			goto bad;
	}
	bit = 1u << seq;
	if ((v->up | v->down | v->peer) & bit)
		v->duplicate++;
	else if (from && to)
		v->peer |= bit;
	else if (from)
		v->up |= bit;
	else
		v->down |= bit;
	return;
bad:
	v->corrupt++;
}

static void classify(struct classifier *c, struct report *v, u32 buf,
		     u32 len, u32 l2, u32 type, u32 to)
{
	struct tuple key;
	u32 rule;

	if (c->limited || c->pressure) {
		v->limited++;
		return;
	}
	if (to)
		account_station(v, buf, len);
	for (u32 i = 0; i < sizeof(key) / 4; ++i)
		((u32 *)&key)[i] = 0;
	if (!decode(buf + l2, len - l2, type, &key)) {
		v->unknown++;
		return;
	}
	v->tcp += key.proto == 6;
	v->udp += key.proto == 17;
	rule = lookup(c, &key, v);
	v->matches[rule]++;
	charge(&v->bytes[rule], len);
}

/* Service cycles exclude idle polling and MGMT. Shed optional work
 * only, with hysteresis, never discard a frame or bypass completion. */
static void window(struct classifier *c, struct report *v, u32 now)
{
	u32 elapsed = now - c->start;

	if (elapsed < 100000u * MHZ)
		return;
	v->elapsed = elapsed;
	v->busy = c->busy;
	if (c->busy >= elapsed - elapsed / 20)
		c->limited = 1;
	else if (c->busy < elapsed - elapsed / 10)
		c->limited = 0;
	c->start = now;
	c->busy = 0;
}
