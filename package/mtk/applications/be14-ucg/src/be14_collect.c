// SPDX-License-Identifier: GPL-2.0-or-later
/* Read-only MT7990 acquisition. No persistent driver state, cache or daemon.
 * The caller owns the socket and one WEXT buffer for a complete census.
 * The legacy MAC-table ioctl may ignore the requested length. */
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <linux/genetlink.h>
#include <linux/if_addr.h>
#include <linux/neighbour.h>
#include <linux/nl80211.h>
#include <linux/rtnetlink.h>
#include <linux/wireless.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_PEERS 544
#define TABLE 0x8bff
#define QUERY 0x8be1
#define PARAM "/sys/module/mt_wifi/parameters/be14_"

static bool valid_mac(const uint8_t *mac)
{
	return !(mac[0] & 1) && memcmp(mac, (uint8_t[6]){0}, 6);
}

static bool advertised(const char *path)
{
	char value[3];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	ssize_t n = read(fd, value, sizeof(value));
	close(fd);
	return (n == 1 || (n == 2 && value[1] == '\n')) && value[0] == '1';
}

static int get(int fd, const char *name, unsigned request, uint16_t flag,
               void *buffer, uint16_t length)
{
	struct iwreq req = {0};
	size_t n = strnlen(name, IFNAMSIZ);

	if (!n || n >= IFNAMSIZ ||
	    strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != n)
		return -1;
	memcpy(req.ifr_name, name, n);
	req.u.data.pointer = buffer;
	req.u.data.length = length;
	req.u.data.flags = flag;
	if (ioctl(fd, request, &req) != 0)
		return -2;
	if (req.u.data.length > length ||
	    (request == TABLE && req.u.data.flags != flag))
		return -1;
	return req.u.data.length;
}

/* Use bytes for unaligned little-endian wire fields. All numeric validation
 * here needs only zero/equality checks, never a host-endian reinterpretation. */
struct address {
	uint8_t ip[4], age, port[4], bridge[4];
} __attribute__((packed));

struct address6 {
	uint8_t ip[16], age, port[4], bridge[4];
} __attribute__((packed));

struct identities {
	uint8_t link[6], owner[6], role, generation[8], ticket[8], setup, links;
} __attribute__((packed));

struct metrics {
	uint8_t mask, counter[5][8];
} __attribute__((packed));

struct observation {
	struct address v4;
	struct address6 v6;
} __attribute__((packed));

struct peer {
	struct identities id;
	struct metrics stats;
	uint8_t mpdu[8];
	struct observation addresses;
} __attribute__((packed));

/* BML2 is the short legacy identity, BML3 adds per-link metrics. BML6
 * appends a TX MPDU total. BML4/7/8 append address evidence instead. */
struct header {
	uint8_t magic[4], cookie[8];
};
struct format {
	uint16_t flag, size;
};
static const struct format formats[] = {
	[2] = {0x4d32, 35}, [3] = {0x4d33, 78}, [4] = {0x4d35, 91},
	[6] = {0x4d38, 86}, [7] = {0x4d39, 116}, [8] = {0x4d3b, 116},
};
_Static_assert(sizeof(struct peer) == 118 && sizeof(struct header) == 12, "peer layout");
_Static_assert(sizeof(struct header) + MAX_PEERS * sizeof(struct peer) <= UINT16_MAX,
               "normalised records fit the WEXT workspace");

static bool nonzero(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (p[i])
			return true;
	return false;
}

static bool ports_valid(const uint8_t *port, const uint8_t *bridge)
{
	return nonzero(port, 4) && nonzero(bridge, 4) && memcmp(port, bridge, 4);
}

static bool valid_peer(const struct peer *p, const uint8_t *ap, int version)
{
	const struct identities *id = &p->id;
	unsigned role = id->role, mask = p->stats.mask;
	const unsigned bits[] = {1, 1, 2, 2, 4};
	const struct address *v4 = &p->addresses.v4;
	const struct address6 *v6 = &p->addresses.v6;

	if (!valid_mac(id->link) || !memcmp(id->link, ap, 6) || role > 2 ||
	    (role != 0) != nonzero(id->generation, 8) || (role == 2) != nonzero(id->ticket, 8) ||
	    (!role && nonzero(id->owner, 6)) ||
	    (role && (!valid_mac(id->owner) || !memcmp(id->owner, ap, 6))) ||
	    (role == 1 && memcmp(id->link, id->owner, 6)))
		return false;
	if (version == 2)
		return true;
	if (id->setup > 1 || (id->setup && role != 2) ||
	    (!role && (id->links || mask)) || (role == 1 && id->links != 1) ||
	    (role == 2 && ((mask & 2) || !id->links || id->links > 16)) ||
	    (mask & ~(version == 6 ? 15u : 7u)) || (!(mask & 8) && nonzero(p->mpdu, 8)))
		return false;
	for (unsigned i = 0; i < 5; i++)
		if (!(mask & bits[i]) && nonzero(p->stats.counter[i], 8))
			return false;
	if (nonzero((const uint8_t *)v4, sizeof(*v4))) {
		bool conflict = v4->age == 255 && !nonzero(v4->ip, 4) &&
		                !nonzero(v4->port, 4) && !nonzero(v4->bridge, 4);
		if (!role || (!conflict && (!nonzero(v4->ip, 4) || v4->age >= 120 ||
		                            !ports_valid(v4->port, v4->bridge))))
			return false;
	}
	if (nonzero((const uint8_t *)v6, sizeof(*v6))) {
		bool global = v6->ip[0] >> 5 == 1;
		bool local = (v6->ip[0] & 0xfe) == 0xfc ||
		             (v6->ip[0] == 0xfe && (v6->ip[1] & 0xc0) == 0x80);
		if ((!global && !local) || (role != 2 && !(role == 1 && version == 8 && global)) ||
		    v6->age >= 120 || !ports_valid(v6->port, v6->bridge))
			return false;
	}
	return true;
}

/* Open addressing uses indices into this call's workspace. At most 544
 * distinct entries in 1024 slots, including unclassified peers. */
struct table {
	struct header header;
	struct peer peers[];
};

struct index {
	uint16_t slots[1024];
};

static uint16_t *lookup(struct index *index, const struct table *t, const uint8_t *mac)
{
	unsigned hash = 0;
	for (unsigned i = 0; i < 6; i++)
		hash = hash * 31 + mac[i];
	for (;;) {
		uint16_t *slot = &index->slots[hash++ & 1023];
		if (!*slot || !memcmp(t->peers[*slot - 1].id.link, mac, 6))
			return slot;
	}
}

static int read_table(int fd, const char *name, const uint8_t *ap, int version,
                      struct table *t, struct index *index)
{
	const struct format *fmt = &formats[version];
	int cap = sizeof(struct header) + MAX_PEERS * fmt->size;
	memset(t, 0, cap);
	int n = get(fd, name, TABLE, fmt->flag, t, cap);
	if (n == -2)
		return n;
	if (n < (int)sizeof(struct header) || memcmp(t->header.magic, "BML", 3) ||
	    t->header.magic[3] != '0' + version || !nonzero(t->header.cookie, 8))
		return -1;
	n -= sizeof(struct header);
	if (n % fmt->size)
		return -1;
	n /= fmt->size;
	memset(index, 0, sizeof(*index));
	/* Expand backwards to avoid overwriting a not-yet-decoded row. */
	for (int i = n - 1; i >= 0; i--) {
		const uint8_t *raw = (uint8_t *)t + sizeof(struct header) + i * fmt->size;
		struct peer row = {0};
		if (memcmp(raw, ap, 6))
			return -1;
		if (version == 2)
			memcpy(&row.id, raw + 6, 35 - 6);
		else {
			memcpy(&row, raw + 6, 78 - 6);
			if (version == 6)
				memcpy(row.mpdu, raw + 78, 8);
			else if (version != 3)
				memcpy(&row.addresses, raw + 78, fmt->size - 78);
		}
		if (!valid_peer(&row, ap, version))
			return -1;
		uint16_t *slot = lookup(index, t, row.id.link);
		if (*slot)
			return -1;
		t->peers[i] = row;
		*slot = i + 1;
	}
	return n;
}

/* BML9 is a diagnostics-only view. Keep it outside the normal peer census
 * and never retry it through a legacy ioctl. All masks use protocol IDs. */
struct link_detail {
	uint8_t ap[6];
	struct identities id;
	uint8_t link_id, caps, valid[2], active[2], nstr[2], dl, ul;
} __attribute__((packed));
_Static_assert(sizeof(struct link_detail) == 47, "BML9 wire size");

static unsigned detail_mask(const uint8_t p[2])
{
	return p[0] | ((unsigned)p[1] << 8);
}

/* BWP1: diagnostics, never a regulatory decision or a transmit command.
 * Collapse each pair of driver-adjusted half-dB limits to the lower
 * equivalent at 20 MHz. Reject the whole table on inconsistent entries. */
int be14_policy(int fd, const char *name, const uint8_t *ap, uint8_t *buf, size_t size)
{
	if (!buf || size < UINT16_MAX || !ap || !valid_mac(ap) ||
	    !advertised(PARAM "policy_abi"))
		return -1;
	bool extended = advertised(PARAM "eml_diag_abi");
	bool live = extended && advertised(PARAM "outcome_abi");
	int length = live ? 144 : extended ? 140 : 114;
	memset(buf, 0, length);
	if (get(fd, name, TABLE, live ? 0x4d43 : extended ? 0x4d3f : 0x4d3e, buf, length) != length ||
	    memcmp(buf, live ? "BWP3" : extended ? "BWP2" : "BWP1", 4) || memcmp(buf + 4, ap, 6) ||
	    !buf[10] || buf[10] > 233 || buf[11] > 2 || buf[12] > 1 ||
	    buf[13] > buf[12] || buf[14] > 2 || buf[15] > 3)
		return -1;
	if (live) {
		int primary = (int)buf[10] - buf[142] + 30;
		unsigned mask = buf[140] | (buf[141] << 8);
		if (buf[143] >= 3 || (!buf[142] && mask) ||
		    (buf[142] && (!buf[12] || buf[142] < 31 || buf[142] > 191 ||
		     (buf[142] - 31) % 32 || primary < 0 || primary > 60 || primary % 4 ||
		     (mask & (1u << (primary / 4))))))
			return -1;
	}
	if (buf[12] && buf[10] != 2 && (buf[10] - 1) % 4)
		return -1;
	if (extended) {
		for (int pos = 114; pos < 130; pos += 8)
			if (nonzero(buf + pos, 8))
				for (int j = pos; j < pos + 8; j++)
					if (buf[j] < '0' || buf[j] > '9')
						return -1;
		/* No positive execution capability in this wire version. */
		if (buf[130] > 2 || (buf[130] && !buf[13]) || buf[131] || !nonzero(buf + 132, 8))
			return -1;
	}
	if (!buf[13] && nonzero(buf + 14, 100))
		return -1;
	if (buf[15] != 3 || buf[16] || buf[17])
		return nonzero(buf + 22, 92) ? -1 : 0;
	if (!buf[14] || !nonzero(buf + 18, 4))
		return -2;
	int count = 0;
	for (int i = 0; i < 46; i++) {
		int psd = (int8_t)buf[22 + 2*i], eirp = (int8_t)buf[23 + 2*i];
		if ((psd == 127 && eirp == 127) || (psd == 126 && eirp == 126))
			continue;
		/* The vendor also uses zero for missing values. Do not infer
		 * a usable limit from an ambiguous zero-initialized pair. */
		if (!psd && !eirp)
			continue;
		if (!psd || !eirp || psd > 72 || eirp > 72 || psd == -128 || eirp == -128)
			return -2;
		buf[22 + 2*count] = i;
		buf[23 + 2*count] = (uint8_t)(psd + 26 < eirp ? psd + 26 : eirp);
		count++;
	}
	return count ? count : -2;
}

static int read_link_details(int fd, const char *name, const uint8_t *ap,
                             void *work, size_t size, unsigned version)
{
	struct header *h = work;
	const struct link_detail *rows = (const struct link_detail *)(h + 1);
	if (!work || size < UINT16_MAX || !ap || !valid_mac(ap) || !advertised(PARAM "link_details_abi"))
		return -1;
	bool extended = advertised(PARAM "eml_diag_abi");
	bool caps = version >= 2 && extended && advertised(PARAM "peer_caps_abi");
	bool outcomes = version >= 3 && caps && advertised(PARAM "outcome_abi");
	const int stride = sizeof(*rows) + (outcomes ? 29 : caps ? 4 : extended ? 3 : 0);
	const int cap = sizeof(*h) + MAX_PEERS * stride;
	memset(work, 0, cap);
	int n = get(fd, name, TABLE, outcomes ? 0x4d42 : caps ? 0x4d41 : extended ? 0x4d40 : 0x4d3d, work, cap);
	if (n < (int)sizeof(*h) || memcmp(h->magic, outcomes ? "BMLC" : caps ? "BMLB" : extended ? "BMLA" : "BML9", 4) ||
	    !nonzero(h->cookie, 8))
		return -1;
	n -= sizeof(*h);
	if (n % stride)
		return -1;
	n /= stride;
	for (int i = 0; i < n; i++) {
		const uint8_t *raw = (const uint8_t *)rows + i * stride;
		const struct link_detail *r = (const struct link_detail *)raw;
		if (outcomes && ((raw[51] & ~3u) ||
		    (r->id.role != 2 && raw[51]) ||
		    (!(raw[51] & 1) && nonzero(raw + 52, 8)) ||
		    (!!(raw[51] & 2) != !!nonzero(raw + 60, 16)) ||
		    nonzero(raw + 56, 4) || nonzero(raw + 64, 4) || nonzero(raw + 72, 4)))
			return -1;
		if (caps && raw[50] && (r->id.role != 2 || (raw[50] & 0xf0) != 0x80))
			return -1;
		if (extended && (raw[47] > 7 || raw[49] ||
		    (raw[48] != 255 && raw[48] > 7) ||
		    (r->id.role != 2 && nonzero(raw + 47, 3)) ||
		    (r->id.role == 2 && !(r->caps & 2) && raw[48] != 255)))
			return -1;
		struct peer peer = {.id = r->id};
		if (memcmp(ap, r->ap, 6) || !valid_peer(&peer, ap, 2))
			return -1;
		if (r->id.role != 2) {
			if (nonzero((const uint8_t *)r + 35, sizeof(*r) - 35))
				return -1;
			continue;
		}
		unsigned valid = detail_mask(r->valid), active = detail_mask(r->active);
		unsigned nstr = detail_mask(r->nstr);
		if (r->link_id >= 16 || r->id.setup > 1 || (r->caps & ~15u) ||
		    !(valid & (1u << r->link_id)) || __builtin_popcount(valid) != r->id.links ||
		    ((active | nstr) & ~valid) || (nstr & (1u << r->link_id)) ||
		    !!(active & (1u << r->link_id)) != !!(r->dl | r->ul))
			return -1;
	}
	return n;
}

/* Existing callers only understand BML9 and BMLA row lengths. */
int be14_link_details(int fd, const char *name, const uint8_t *ap, void *work, size_t size)
{
	return read_link_details(fd, name, ap, work, size, 1);
}

int be14_link_details_v2(int fd, const char *name, const uint8_t *ap, void *work, size_t size)
{
	return read_link_details(fd, name, ap, work, size, 2);
}

int be14_link_details_v3(int fd, const char *name, const uint8_t *ap, void *work, size_t size)
{
	return read_link_details(fd, name, ap, work, size, 3);
}

static int addresses(int fd, const char *name, const uint8_t *ap, bool dual, bool ipv4,
                     struct table *t, struct index *idx)
{
	int n;
	if (advertised(PARAM "inform6_abi") && (n = read_table(fd, name, ap, 8, t, idx)) >= 0)
		return n;
	if (dual && advertised(PARAM "dual_abi") && (n = read_table(fd, name, ap, 7, t, idx)) >= 0)
		return n;
	if (ipv4 && advertised(PARAM "uplink_abi"))
		return read_table(fd, name, ap, 4, t, idx);
	return -1;
}

/* Return only a complete observation. A second view can decorate an MPDU
 * sample only if the entire association set, setup flags, generations,
 * group tickets, link counts and driver instance agree, in any row order. */
int be14_peers(int fd, const char *name, const uint8_t *ap, int view, void *work, size_t size)
{
	struct index idx;
	struct table *t = work;
	enum { CONTROLLER, DISPLAY, STATIONS };
	if (size < UINT16_MAX || !valid_mac(ap) || view < CONTROLLER || view > STATIONS)
		return -1;
	bool extended = advertised(PARAM "link_stats_abi");
	if (view != CONTROLLER && extended) {
		int n = addresses(fd, name, ap, view == STATIONS, true, t, &idx);
		if (n >= 0)
			return n;
	}
	bool mpdu = view == CONTROLLER && advertised(PARAM "mpdu_abi");
	if (mpdu && !extended)
		return -1;
	int n = read_table(fd, name, ap, mpdu ? 6 : extended ? 3 : 2, t, &idx);
	if (mpdu && n == -2) {
		/* A staged driver downgrade can remove the MPDU ioctl. Keep
		 * discovery, but never retry a malformed or contradictory table. */
		extended = advertised(PARAM "link_stats_abi");
		n = read_table(fd, name, ap, extended ? 3 : 2, t, &idx);
	}
	if (view != CONTROLLER || !extended || n <= 0)
		return n;
	bool mlo = false;
	for (int i = 0; i < n; i++)
		mlo |= t->peers[i].id.role == 2;
	bool ipv4 = mlo || !strcmp(name, "ra0") || !strcmp(name, "rai0") || !strcmp(name, "rax0");
	/* Save only populated rows, not another full legacy ioctl buffer. */
	size_t used = sizeof(struct header) + n * sizeof(struct peer);
	struct table *primary = malloc(used);
	if (!primary)
		return n;
	memcpy(primary, t, used);
	int count = addresses(fd, name, ap, mlo, ipv4, t, &idx);
	if (count == n && !memcmp(primary->header.cookie, t->header.cookie, 8)) {
		int i;
		for (i = 0; i < n; i++) {
			const struct identities *id = &primary->peers[i].id;
			uint16_t slot = *lookup(&idx, t, id->link);
			if (!slot || memcmp(id, &t->peers[slot - 1].id, sizeof(*id)))
				break;
		}
		if (i == n) {
			for (i = 0; i < n; i++) {
				struct peer *p = &primary->peers[i];
				uint16_t slot = *lookup(&idx, t, p->id.link);
				p->addresses = t->peers[slot - 1].addresses;
			}
			/* The private result header identifies the address source. */
			memcpy(primary->header.magic, t->header.magic, 4);
		}
	}
	memcpy(t, primary, used);
	free(primary);
	return n;
}

/* TR-181 uses the target's unsigned long size and alignment, unlike BML. */
struct sta_stats {
	uint8_t mac[6], other[6];
	uint16_t aid;
	uint8_t state;
	uint32_t flags;
	int16_t signal[2];
	uint8_t mode;
	uint32_t rates[2];
	unsigned long totals[4];
	uint32_t counters[6], link[6];
	uint8_t repeater, valid;
};

struct radio_stats {
	unsigned long counters[8];
	uint32_t reserved[4];
	unsigned long misc[9];
	uint32_t retries[7];
	unsigned long packets[6];
	int32_t noise;
};

struct bss_stats {
	unsigned long traffic[4];
	uint32_t errors[8];
	unsigned long unicast[2];
	uint32_t drops[2];
	unsigned long group[4];
	uint32_t reserved;
	unsigned long more[8];
	uint32_t extra[8];
};

_Static_assert(sizeof(struct sta_stats) <= 1024 && sizeof(struct radio_stats) <= 1024 &&
               sizeof(struct bss_stats) <= 1024, "TR-181 query size");
_Static_assert(sizeof(unsigned long) != 8 || (sizeof(struct sta_stats) == 128 &&
               sizeof(struct radio_stats) == 240 && sizeof(struct bss_stats) == 224),
               "TR-181 64-bit ABI");

/* Return an explicit validity bitmap. A measured zero must survive. */
int be14_counters(int fd, const char *name, int oid, const uint8_t *mac, uint64_t *values)
{
	union {
		uint8_t bytes[1024];
		struct sta_stats sta;
		struct radio_stats radio;
		struct bss_stats bss;
	} reply = {0};
	int n;
	unsigned mask = (1u << 14) - 1;

	switch (oid) {
	case 0x1981: /* OID_802_11_STA */
		if (!mac || !valid_mac(mac))
			return 0;
		memcpy(reply.bytes, mac, 6);
		n = get(fd, name, QUERY, oid, reply.bytes, sizeof(reply));
		if (n != (int)sizeof(reply.sta) || memcmp(reply.sta.mac, mac, 6) || reply.sta.valid != 1)
			return 0;
		values[0] = reply.sta.counters[4];
		values[1] = reply.sta.counters[0];
		return 3;
	case 0x190d: /* OID_802_11_RADIO_STATS */
		n = get(fd, name, QUERY, oid, reply.bytes, sizeof(reply));
		if (n != (int)sizeof(reply.radio))
			return 0;
		for (unsigned i = 0; i < 8; i++)
			values[i] = reply.radio.counters[i];
		for (unsigned i = 0; i < 6; i++) {
			values[8 + i] = reply.radio.packets[i];
			if (i < 2 && values[8 + i] > values[2 + i])
				mask &= ~(1u << (8 + i));
		}
		if (reply.radio.noise >= -127 && reply.radio.noise < 0) {
			values[14] = -reply.radio.noise;
			mask |= 1u << 14;
		}
		return mask;
	case 0x1931: /* OID_802_11_WIFI_SSID_STATS */
		n = get(fd, name, QUERY, oid, reply.bytes, sizeof(reply));
		if (n != (int)sizeof(reply.bss))
			return 0;
		for (unsigned i = 0; i < 4; i++) {
			values[i] = reply.bss.traffic[i];
			values[10 + i] = reply.bss.group[i];
		}
		values[4] = reply.bss.errors[0];
		values[5] = reply.bss.errors[7];
		for (unsigned i = 0; i < 2; i++) {
			values[6 + i] = reply.bss.drops[i];
			values[8 + i] = reply.bss.unicast[i];
		}
		return mask;
	case 0x099b: /* MAP AP metrics */
		n = get(fd, name, QUERY, oid, reply.bytes, sizeof(reply));
		if (!mac || n < 19 || n >= (int)sizeof(reply) || memcmp(mac, reply.bytes, 6))
			return 0;
		values[0] = (100u * reply.bytes[6] + 127u) / 255u;
		return 1;
	case 0x050c: { /* RT_OID_802_11_PHY_MODE with OID_802_11_BW */
		unsigned long mode = 0;
		mask = 0;
		if (get(fd, name, QUERY, oid, reply.bytes, sizeof(mode)) == (int)sizeof(mode)) {
			memcpy(&mode, reply.bytes, sizeof(mode));
			values[0] = mode;
			mask |= 1;
		}
		reply.bytes[0] = 255;
		if (get(fd, name, QUERY, 0x1903, reply.bytes, 1) == 1 && reply.bytes[0] <= 7) {
			values[1] = reply.bytes[0];
			mask |= 2;
		}
		return mask;
	}
	default:
		return 0;
	}
}

int be14_survey(int fd, const char *name, const uint8_t *ap, int channel, uint8_t *buf, size_t size)
{
	if (size < UINT16_MAX || !valid_mac(ap) || channel <= 0 || channel > 255)
		return 0;
	memset(buf, 0, 52);
	if (get(fd, name, TABLE, 0x4d3c, buf, 52) != 52 || memcmp(buf, "BRF1", 4) ||
	    memcmp(buf + 4, ap, 6) || buf[10] != channel)
		return 0;
	unsigned age = buf[12] | (unsigned)buf[13] << 8;
	return !nonzero(buf + 14, 6) && age >= 240 && age <= 1500;
}

/* BRF1 counts microseconds over 500 ms. Match Python's ties-to-even
 * rounding, including the single shared boundary between TX and RX. */
static int airtime_percent(uint64_t us)
{
	if (us > 500000)
		return -1;
	int n = us / 5000, remainder = us % 5000;
	return n + (remainder > 2500 || (remainder == 2500 && (n & 1)));
}

int be14_airtime(int fd, const char *name, const uint8_t *ap, int channel, uint8_t *buf, size_t size)
{
	if (!be14_survey(fd, name, ap, channel, buf, size))
		return 0;
	uint64_t v[4] = {0};
	for (unsigned i = 0; i < 4; i++)
		for (unsigned j = 0; j < 8; j++)
			v[i] |= (uint64_t)buf[20 + i * 8 + j] << (j * 8);
	int8_t result[] = {airtime_percent(v[0]), -1, -1, airtime_percent(v[3])};
	if (result[0] >= 0 && v[1] <= v[0] && v[2] <= v[0] - v[1]) {
		result[1] = airtime_percent(v[1]);
		result[2] = airtime_percent(v[1] + v[2]) - result[1];
	}
	memcpy(buf + 20, result, sizeof(result));
	return 1;
}

/* ACK signal on the MT7990 64-bit WEXT table, with no rate resampling.
 * Compact rows in place. Python checks the complete set against the
 * existing pre-census before selecting only the missing signal values. */
int be14_signals(int fd, const char *name, unsigned expected, uint8_t *buf, size_t size)
{
	enum { ROW = 80, CAP = 8 + MAX_PEERS * ROW };
	if (size < UINT16_MAX || !expected || expected > MAX_PEERS ||
	    sizeof(unsigned long) != 8 || !advertised(PARAM "rate_retry_abi"))
		return -1;
	memset(buf, 0, CAP);
	if (get(fd, name, TABLE, 0x4d37, buf, CAP) != CAP ||
	    (buf[0] | (unsigned)buf[1] << 8) != expected || nonzero(buf + 2, 6))
		return -1;
	for (unsigned i = 0; i < expected; i++) {
		const uint8_t *row = buf + 8 + i * ROW;
		int best = -127;
		if (!valid_mac(row + 1))
			return -1;
		for (unsigned j = 0; j < 4; j++) {
			int dbm = (int8_t)row[12 + j];
			if (dbm > best && dbm < 0 && dbm - row[16] >= -128)
				best = dbm;
		}
		memcpy(buf + 7 * i, row + 1, 6);
		buf[7 * i + 6] = (uint8_t)best;
	}
	return expected;
}

/* Stream /proc/net/dev once for all VAPs and the Ethernet uplink.
 * Preserve RX dropped including missed, and all 64 counter bits. */
struct device {
	char name[IFNAMSIZ];
	uint64_t fields[10];
};
_Static_assert(sizeof(struct device) == 96, "device counters layout");

static int read_devices(struct device **rows, size_t capacity, bool grow)
{
	FILE *file = fopen("/proc/net/dev", "r");
	char line[1024];
	size_t count = 0;
	if (!file)
		return -1;
	while (fgets(line, sizeof(line), file)) {
		char *p = strrchr(line, ':');
		if (!strchr(line, '\n')) {
			fclose(file);
			return -1;
		}
		if (!p)
			continue;
		char *name = line + strspn(line, " \t");
		size_t n = p - name;
		while (n && (name[n - 1] == ' ' || name[n - 1] == '\t'))
			n--;
		if (!n || n >= IFNAMSIZ)
			continue;
		struct device row = {0};
		memcpy(row.name, name, n);
		unsigned field = 0;
		p++;
		for (;;) {
			p += strspn(p, " \t\r\n");
			if (!*p)
				break;
			if (*p < '0' || *p > '9')
				goto invalid;
			errno = 0;
			unsigned long long value = strtoull(p, &p, 10);
			if (errno || (*p && !strchr(" \t\r\n", *p)))
				goto invalid;
			if (field < 4)
				row.fields[field] = value;
			else if (field >= 8 && field < 12)
				row.fields[field - 4] = value;
			else if (field == 7 || field == 13)
				row.fields[field == 7 ? 8 : 9] = value;
			field++;
		}
		if (field < 16)
			continue;
		if (count == capacity) {
			/* Only grow the owned snapshot, never a caller's fixed buffer. */
			if (!grow || capacity >= 4096) {
				fclose(file);
				return -1;
			}
			capacity = capacity ? capacity * 2 : 16;
			struct device *larger = realloc(*rows, capacity * sizeof(row));
			if (!larger) {
				fclose(file);
				return -1;
			}
			*rows = larger;
		}
		(*rows)[count++] = row;
invalid:
		;
	}
	int rc = ferror(file) ? -1 : (int)count;
	fclose(file);
	return rc;
}

/* Retain the fixed-buffer ABI for an older binding during upgrades. */
int be14_devices(struct device *rows, size_t capacity)
{
	return read_devices(&rows, capacity, false);
}

int be14_device_table(struct device **rows)
{
	*rows = NULL;
	return read_devices(rows, 0, true);
}

void be14_free_devices(struct device *rows)
{
	free(rows);
}

/* One report, no process-global counter state. The caller keeps its own
 * baseline so separate Inform sessions cannot share deltas. */
struct system_sample {
	uint64_t ticks[8], memory[5], busy, total;
	uint32_t count, present;
};
_Static_assert(sizeof(struct system_sample) == 128, "system counters layout");

static bool counter_value(char **cursor, uint64_t *value)
{
	char *p = *cursor + strspn(*cursor, " \t");
	if (p == *cursor || *p < '0' || *p > '9')
		return false;
	errno = 0;
	*value = strtoull(p, cursor, 10);
	return !errno && (!**cursor || strchr(" \t\r\n", **cursor));
}

static void read_cpu(struct system_sample *out, const uint64_t *prev, unsigned count)
{
	char line[512];
	FILE *file = fopen("/proc/stat", "r");
	if (!file)
		return;
	bool ok = fgets(line, sizeof(line), file) && strchr(line, '\n') && !ferror(file);
	fclose(file);
	if (!ok || strncmp(line, "cpu", 3))
		return;
	char *p = line + 3;
	unsigned n = 0;
	/* Exclude guest and guest_nice. They are already included in user/nice. */
	while (n < 8 && p[strspn(p, " \t\r\n")]) {
		if (!counter_value(&p, &out->ticks[n]))
			return;
		n++;
	}
	if (n < 4)
		return;
	out->count = n;
	if (!prev || count != n)
		return;
	uint64_t total = 0, busy = 0;
	for (unsigned i = 0; i < n; i++) {
		if (out->ticks[i] < prev[i])
			return;
		uint64_t delta = out->ticks[i] - prev[i];
		if (delta > UINT64_MAX - total)
			return;
		total += delta;
		if (i != 3 && i != 4)
			busy += delta;
	}
	out->total = total;
	out->busy = busy;
}

static void read_memory(struct system_sample *out)
{
	static const char *const keys[] = {"MemTotal:", "MemFree:", "Buffers:", "Cached:", "MemAvailable:"};
	enum { ALL_FIELDS = (1u << 5) - 1, AVAILABLE = 1u << 4, BOTH = 1u | AVAILABLE };
	char line[512];
	FILE *file = fopen("/proc/meminfo", "r");
	if (!file)
		return;
	while (out->present != ALL_FIELDS && fgets(line, sizeof(line), file)) {
		if (!strchr(line, '\n')) {
			out->present = 0;
			break;
		}
		for (unsigned i = 0; i < 5; i++) {
			size_t len = strlen(keys[i]);
			if (strncmp(line, keys[i], len))
				continue;
			char *p = line + len;
			uint64_t kb;
			if (counter_value(&p, &kb) && kb <= UINT64_MAX / 1024 &&
			    !strncmp(p, " kB", 3) && !p[3 + strspn(p + 3, " \t\r\n")]) {
				out->memory[i] = kb * 1024;
				out->present |= 1u << i;
			}
			break;
		}
	}
	if (ferror(file))
		out->present = 0;
	fclose(file);
	/* Slot 4 is exported only as used bytes, never as available bytes. */
	if ((out->present & BOTH) == BOTH && out->memory[0] && out->memory[4] <= out->memory[0])
		out->memory[4] = out->memory[0] - out->memory[4];
	else
		out->present &= ~AVAILABLE;
}

void be14_system(struct system_sample *out, const uint64_t *prev, unsigned count)
{
	memset(out, 0, sizeof(*out));
	read_cpu(out, prev, count);
	read_memory(out);
}

/* No long-lived sysfs paths. Thermal and hwmon devices can be renumbered
 * while the agent stays up. Return only live, labelled inputs. */
struct sensor {
	int64_t value, fan;
	char chip[128], label[128];
};
_Static_assert(sizeof(struct sensor) == 272, "sensor layout");

static bool text_value(const char *path, char *out, size_t size)
{
	FILE *src = fopen(path, "r");
	if (!src)
		return false;
	size_t n = fread(out, 1, size, src);
	bool ok = n < size && !ferror(src) && !memchr(out, 0, n);
	fclose(src);
	if (!ok)
		return false;
	out[n] = 0;
	size_t start = strspn(out, " \t\r\n");
	while (n > start && strchr(" \t\r\n", out[n - 1]))
		n--;
	memmove(out, out + start, n - start);
	out[n - start] = 0;
	return n > start;
}

int be14_loadavg(char *out, size_t size)
{
	if (!size || !text_value("/proc/loadavg", out, size))
		return 0;
	char *p = out;
	for (int i = 0; i < 3; i++) {
		p += strspn(p, " \t");
		size_t digits = strspn(p, "0123456789");
		if (!digits)
			return 0;
		p += digits;
		if (*p == '.') {
			digits = strspn(++p, "0123456789");
			if (!digits)
				return 0;
			p += digits;
		}
		if (*p && *p != ' ' && *p != '\t')
			return 0;
	}
	*p = 0;
	return 1;
}

static bool same_sensor(const char *a, const char *b)
{
	while (*a && *b) {
		if ((*a == '-' ? '_' : *a) != (*b == '-' ? '_' : *b))
			return false;
		a++;
		b++;
	}
	return !*a && !*b;
}

static int sensor_glob(const char *root, const char *pattern, glob_t *paths)
{
	char path[PATH_MAX];
	int n = snprintf(path, sizeof(path), "%s/%s", root, pattern);
	if (n < 0 || (size_t)n >= sizeof(path))
		return -1;
	int rc = glob(path, 0, NULL, paths);
	return (rc == 0 || rc == GLOB_NOMATCH) ? 0 : -1;
}

static int read_inputs(const char *dir, bool thermal, struct sensor **rows, int count, int zones)
{
	char path[PATH_MAX], raw[32], chip[128];
	if (strlen(dir) + 16 >= sizeof(path))
		return -1;
	snprintf(path, sizeof(path), "%s/%s", dir, thermal ? "type" : "name");
	if (!text_value(path, chip, sizeof(chip))) {
		if (thermal)
			return count;
		const char *name = strrchr(dir, '/') + 1;
		if (strlen(name) >= sizeof(chip))
			return -1;
		strcpy(chip, name);
	}
	bool exported = false;
	for (int i = 0; i < zones; i++)
		exported |= same_sensor(chip, (*rows)[i].chip);
	glob_t inputs = {0};
	if (sensor_glob(dir, thermal ? "temp" : "*_input", &inputs))
		count = -1;
	for (size_t j = 0; count >= 0 && j < inputs.gl_pathc; j++) {
		char *input = inputs.gl_pathv[j];
		const char *base = strrchr(input, '/') + 1;
		bool fan = !thermal && !strncmp(base, "fan", 3);
		if (!thermal && ((!fan && (exported || strncmp(base, "temp", 4))) ||
		    !strchr("0123456789", base[fan ? 3 : 4])))
			continue;
		if (!text_value(input, raw, sizeof(raw)))
			continue;
		char *digits = raw + (!fan && raw[0] == '-');
		size_t len = strspn(digits, "0123456789");
		if (!len || digits[len] || (!fan && len > 6))
			continue;
		errno = 0;
		int64_t value = strtoll(raw, NULL, 10);
		if (errno || (!fan && (value < -40000 || value > 150000)))
			continue;
		struct sensor row = {.value = value, .fan = fan};
		strcpy(row.chip, chip);
		if (!thermal) {
			size_t k = strcspn(base, "_");
			if (k >= sizeof(row.label) || strlen(dir) + k + 8 > sizeof(path)) {
				count = -1;
				break;
			}
			size_t prefix = strlen(dir);
			memcpy(path, dir, prefix);
			path[prefix++] = '/';
			memcpy(path + prefix, base, k);
			memcpy(path + prefix + k, "_label", sizeof("_label"));
			if (!text_value(path, row.label, sizeof(row.label))) {
				memcpy(row.label, base, k);
				row.label[k] = 0;
			}
		}
		if (!(count % 8)) {
			struct sensor *more = count < 512 ? realloc(*rows, (count + 8) * sizeof(row)) : NULL;
			if (!more) {
				count = -1;
				break;
			}
			*rows = more;
		}
		(*rows)[count++] = row;
	}
	globfree(&inputs);
	return count;
}

int be14_sensors(const char *root, struct sensor **rows)
{
	*rows = NULL;
	int count = 0;
	for (int kind = 0; kind < 2 && count >= 0; kind++) {
		glob_t dirs = {0};
		int zones = count;
		if (sensor_glob(root, kind ? "hwmon/hwmon[0-9]*" : "thermal/thermal_zone[0-9]*", &dirs))
			count = -1;
		for (size_t i = 0; count >= 0 && i < dirs.gl_pathc; i++)
			count = read_inputs(dirs.gl_pathv[i], !kind, rows, count, zones);
		globfree(&dirs);
	}
	return count;
}

void be14_free_sensors(struct sensor *rows)
{
	free(rows);
}

/* Equivalent to the two read-only iw dumps on cfg80211 interfaces.
 * Use a private socket per request, no cached family across module reloads.
 * Do not publish a prefix of an interrupted multipart dump. */
struct idle_entry {
	uint8_t mac[6];
	uint32_t seconds;
} __attribute__((packed));

struct channel_sample {
	uint64_t mask, ms[4];
	int8_t noise, cu[3];
} __attribute__((packed));
_Static_assert(sizeof(struct channel_sample) == 44 && sizeof(struct idle_entry) == 10,
               "nl80211 results");

static const struct nlattr *attribute(const void *bytes, size_t len, unsigned type)
{
	const struct nlattr *found = NULL;
	while (len) {
		const struct nlattr *a = bytes;
		if (len < NLA_HDRLEN || a->nla_len < NLA_HDRLEN ||
		    (size_t)NLA_ALIGN(a->nla_len) > len)
			return NULL;
		if ((unsigned)(a->nla_type & NLA_TYPE_MASK) == type) {
			if (found)
				return NULL;
			found = a;
		}
		len -= NLA_ALIGN(a->nla_len);
		bytes = (const uint8_t *)bytes + NLA_ALIGN(a->nla_len);
	}
	return found;
}

static bool field(const void *bytes, size_t len, unsigned type, void *out, size_t size)
{
	const struct nlattr *a = attribute(bytes, len, type);
	if (!a || a->nla_len != NLA_HDRLEN + size)
		return false;
	memcpy(out, (const uint8_t *)a + NLA_HDRLEN, size);
	return true;
}

static int radio_row(const void *attrs, size_t len, uint32_t index, uint32_t freq,
                     void *rows, int count)
{
	uint32_t device;
	if (!field(attrs, len, NL80211_ATTR_IFINDEX, &device, sizeof(device)) || device != index)
		return -1;
	unsigned type = freq ? NL80211_ATTR_SURVEY_INFO : NL80211_ATTR_STA_INFO;
	const struct nlattr *nested = attribute(attrs, len, type);
	if (!nested)
		return -1;
	const uint8_t *data = (const uint8_t *)nested + NLA_HDRLEN;
	size_t size = nested->nla_len - NLA_HDRLEN;
	if (!freq) {
		uint32_t ms;
		struct idle_entry row;
		if (!field(data, size, NL80211_STA_INFO_INACTIVE_TIME, &ms, sizeof(ms)))
			return count;
		if (count == MAX_PEERS || !field(attrs, len, NL80211_ATTR_MAC, row.mac, 6) ||
		    !valid_mac(row.mac))
			return -1;
		row.seconds = ms / 1000;
		((struct idle_entry *)rows)[count] = row;
		return count + 1;
	}
	uint32_t mhz;
	const struct nlattr *used = attribute(data, size, NL80211_SURVEY_INFO_IN_USE);
	if (!field(data, size, NL80211_SURVEY_INFO_FREQUENCY, &mhz, sizeof(mhz)) ||
	    mhz != freq || !used || used->nla_len != NLA_HDRLEN)
		return count;
	if (count)
		return -1;
	struct channel_sample *s = rows;
	const unsigned keys[] = {NL80211_SURVEY_INFO_TIME, NL80211_SURVEY_INFO_TIME_BUSY,
	                         NL80211_SURVEY_INFO_TIME_TX, NL80211_SURVEY_INFO_TIME_BSS_RX};
	*s = (struct channel_sample){.cu = {-1, -1, -1}};
	for (unsigned i = 0; i < 4; i++) {
		uint64_t ms;
		if (field(data, size, keys[i], &ms, sizeof(ms))) {
			s->ms[i] = ms;
			s->mask |= 1u << i;
		}
	}
	field(data, size, NL80211_SURVEY_INFO_NOISE, &s->noise, 1);
	return 1;
}

static void channel_delta(struct channel_sample *s, const struct channel_sample *old)
{
	if (!old || !(s->mask & old->mask & 1) || s->ms[0] <= old->ms[0])
		return;
	uint64_t span = s->ms[0] - old->ms[0];
	for (unsigned i = 1; i <= 3; i++) {
		if (!(s->mask & old->mask & (1u << i)) || s->ms[i] < old->ms[i])
			continue;
		uint64_t delta = s->ms[i] - old->ms[i];
		if (delta > span)
			continue;
		if (delta <= UINT64_MAX / 100)
			s->cu[i - 1] = 100 * delta / span;
		else {
			/* Compare to ceil(pct * span / 100) without overflow. */
			int pct = 100;
			while (delta < span / 100 * pct + (span % 100 * pct + 99) / 100)
				pct--;
			s->cu[i - 1] = pct;
		}
	}
	if ((s->cu[1] < 0 ? 0 : s->cu[1]) + (s->cu[2] < 0 ? 0 : s->cu[2]) >
	    (s->cu[0] < 0 ? 100 : s->cu[0]))
		s->cu[1] = s->cu[2] = -1;
}

static int64_t monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return -1;
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Only the fields used by the identity and observation readers. Neighbour
 * records are for the LAN assistant only: MLO needs a different set of
 * flags, ages and negative evidence from other interfaces. */
struct lan_entry {
	uint32_t index;
	uint8_t family, prefix, scope, peer;
	uint8_t address[16], mac[6];
	uint16_t state;
	uint32_t flags, preferred, valid;
};
_Static_assert(sizeof(struct lan_entry) == 44, "LAN observation layout");

static int lan_entry(const struct nlmsghdr *h, unsigned index, bool neigh, struct lan_entry *r)
{
	size_t header = neigh ? sizeof(struct ndmsg) : sizeof(struct ifaddrmsg);
	if (h->nlmsg_len < NLMSG_LENGTH(header))
		return -1;
	const struct ndmsg *nd = NLMSG_DATA(h);
	const struct ifaddrmsg *ifa = NLMSG_DATA(h);
	r->index = neigh ? (unsigned)nd->ndm_ifindex : ifa->ifa_index;
	if (index && r->index != index)
		return 0;
	r->family = neigh ? nd->ndm_family : ifa->ifa_family;
	if (r->family != AF_INET && r->family != AF_INET6)
		return 0;
	size_t size = r->family == AF_INET ? 4 : 16;
	unsigned left = h->nlmsg_len - NLMSG_LENGTH(header);
	const struct rtattr *a = (const void *)((const uint8_t *)NLMSG_DATA(h) + header);
	const struct rtattr *attr[IFA_MAX + NDA_MAX + 1] = {0};
	for (; RTA_OK(a, left); a = RTA_NEXT(a, left)) {
		if ((unsigned)RTA_ALIGN(a->rta_len) > left)
			return -1;
		unsigned type = a->rta_type & NLA_TYPE_MASK;
		if (type <= (unsigned)(neigh ? NDA_MAX : IFA_MAX)) {
			if (attr[type] || type != a->rta_type)
				return -1;
			attr[type] = a;
		}
	}
	if (left || !r->index)
		return -1;
	if (neigh) {
		r->state = nd->ndm_state;
		if (!(r->state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT)) ||
		    !attr[NDA_LLADDR])
			return 0;
		if ((r->state & (r->state - 1)) || !attr[NDA_DST] ||
		    RTA_PAYLOAD(attr[NDA_DST]) != size || RTA_PAYLOAD(attr[NDA_LLADDR]) != 6)
			return -1;
		memcpy(r->address, RTA_DATA(attr[NDA_DST]), size);
		memcpy(r->mac, RTA_DATA(attr[NDA_LLADDR]), 6);
		return valid_mac(r->mac);
	}
	const struct rtattr *addr = attr[IFA_ADDRESS], *local = attr[IFA_LOCAL];
	if (!local)
		local = addr;
	if (!local || RTA_PAYLOAD(local) != size || (addr && RTA_PAYLOAD(addr) != size) ||
	    ifa->ifa_prefixlen > size * 8)
		return -1;
	r->scope = ifa->ifa_scope;
	r->prefix = ifa->ifa_prefixlen;
	memcpy(r->address, RTA_DATA(local), size);
	r->peer = addr && memcmp(r->address, RTA_DATA(addr), size);
	r->flags = ifa->ifa_flags;
	if (attr[IFA_FLAGS]) {
		if (RTA_PAYLOAD(attr[IFA_FLAGS]) != sizeof(r->flags))
			return -1;
		memcpy(&r->flags, RTA_DATA(attr[IFA_FLAGS]), sizeof(r->flags));
	}
	r->preferred = r->valid = UINT32_MAX;
	if (attr[IFA_CACHEINFO]) {
		struct ifa_cacheinfo cache;
		if (RTA_PAYLOAD(attr[IFA_CACHEINFO]) != sizeof(cache))
			return -1;
		memcpy(&cache, RTA_DATA(attr[IFA_CACHEINFO]), sizeof(cache));
		r->preferred = cache.ifa_prefered;
		r->valid = cache.ifa_valid;
	}
	return 1;
}

/* One socket per fence. A partial or interrupted dump must never be used
 * to infer that a conflicting address or neighbour disappeared. */
int be14_lan_table(unsigned index, int neigh, struct lan_entry **rows)
{
	struct {
		struct nlmsghdr h;
		union { struct ifaddrmsg ifa; struct ndmsg nd; } body;
	} req = { .h = { .nlmsg_seq = 1, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP } };
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	int64_t start = monotonic_ms();
	int result = -1;
	unsigned count = 0, capacity = 0, scanned = 0;
	*rows = NULL;
	if (start < 0 || (neigh && !index))
		return -1;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
	if (fd < 0)
		return -1;
	req.h.nlmsg_type = neigh ? RTM_GETNEIGH : RTM_GETADDR;
	req.h.nlmsg_len = NLMSG_LENGTH(neigh ? sizeof(req.body.nd) : sizeof(req.body.ifa));
	if (sendto(fd, &req, req.h.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) !=
	    (ssize_t)req.h.nlmsg_len)
		goto done;
	for (;;) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int64_t now = monotonic_ms();
		if (now < start || now - start >= 1000 || poll(&pfd, 1, 1000 - (now - start)) <= 0)
			break;
		uint32_t buffer[8192];
		struct sockaddr_nl from = {0};
		socklen_t len = sizeof(from);
		ssize_t n = recvfrom(fd, buffer, sizeof(buffer), MSG_TRUNC, (void *)&from, &len);
		if (n <= 0 || (size_t)n > sizeof(buffer) || len != sizeof(from) ||
		    from.nl_family != AF_NETLINK || from.nl_pid)
			break;
		unsigned left = n;
		for (struct nlmsghdr *h = (void *)buffer; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
			if (NLMSG_ALIGN(h->nlmsg_len) > left || h->nlmsg_seq != 1 ||
			    (h->nlmsg_flags & NLM_F_DUMP_INTR))
				goto done;
			if (h->nlmsg_type == NLMSG_DONE) {
				int status;
				if (NLMSG_ALIGN(h->nlmsg_len) != left || h->nlmsg_len < NLMSG_LENGTH(sizeof(status)))
					goto done;
				memcpy(&status, NLMSG_DATA(h), sizeof(status));
				if (!status)
					result = count;
				goto done;
			}
			if (h->nlmsg_type != (neigh ? RTM_NEWNEIGH : RTM_NEWADDR))
				goto done;
			struct lan_entry row = {0};
			int keep = lan_entry(h, index, neigh, &row);
			if (keep < 0 || ((row.index == index || !index) && ++scanned > 4096))
				goto done;
			if (!keep)
				continue;
			if (count == capacity) {
				capacity = capacity ? capacity * 2 : 16;
				struct lan_entry *more = realloc(*rows, capacity * sizeof(row));
				if (!more)
					goto done;
				*rows = more;
			}
			(*rows)[count++] = row;
		}
		if (left)
			break;
	}
done:
	close(fd);
	return result;
}

void be14_free_lan(struct lan_entry *rows)
{
	free(rows);
}

static int dump_radio(int fd, uint32_t index, uint32_t freq, void *rows)
{
	uint16_t family = GENL_ID_CTRL;
	int count = 0;
	int64_t deadline = monotonic_ms() + 1000;
	for (uint32_t seq = 1; seq <= 2; seq++) {
		bool dump = seq == 2;
		struct {
			struct nlmsghdr header;
			struct genlmsghdr gen;
			struct nlattr attr;
			char value[8];
		} req = {0};
		req.header.nlmsg_type = family;
		req.header.nlmsg_flags = NLM_F_REQUEST | (dump ? NLM_F_DUMP : 0);
		req.header.nlmsg_seq = seq;
		req.gen.cmd = dump ? (freq ? NL80211_CMD_GET_SURVEY : NL80211_CMD_GET_STATION) :
		                     CTRL_CMD_GETFAMILY;
		req.gen.version = 1;
		req.attr.nla_type = dump ? NL80211_ATTR_IFINDEX : CTRL_ATTR_FAMILY_NAME;
		req.attr.nla_len = NLA_HDRLEN + (dump ? sizeof(index) : sizeof("nl80211"));
		if (dump)
			memcpy(req.value, &index, sizeof(index));
		else
			memcpy(req.value, "nl80211", sizeof("nl80211"));
		size_t size = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(req.attr.nla_len);
		req.header.nlmsg_len = size;
		struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
		if (sendto(fd, &req, size, MSG_DONTWAIT, (void *)&kernel, sizeof(kernel)) != (ssize_t)size)
			return -1;
		for (;;) {
			struct pollfd pfd = {.fd = fd, .events = POLLIN};
			int64_t now = monotonic_ms();
			if (now < 0 || now >= deadline || poll(&pfd, 1, deadline - now) <= 0)
				return -2;
			uint32_t buffer[8192];
			struct iovec iov = {.iov_base = buffer, .iov_len = sizeof(buffer)};
			struct sockaddr_nl sender = {0};
			struct msghdr msg = {.msg_name = &sender, .msg_namelen = sizeof(sender),
			                     .msg_iov = &iov, .msg_iovlen = 1};
			ssize_t left = recvmsg(fd, &msg, MSG_DONTWAIT);
			if (left <= 0 || (msg.msg_flags & MSG_TRUNC) || sender.nl_pid ||
			    sender.nl_family != AF_NETLINK || msg.msg_namelen != sizeof(sender))
				return -2;
			struct nlmsghdr *h = (void *)buffer;
			for (; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
				if ((size_t)NLMSG_ALIGN(h->nlmsg_len) > (size_t)left ||
				    h->nlmsg_seq != seq || (h->nlmsg_flags & NLM_F_DUMP_INTR))
					return -2;
				if (h->nlmsg_type == NLMSG_ERROR)
					return dump ? -2 : -1;
				if (h->nlmsg_type == NLMSG_DONE && dump) {
					int status = 0;
					if ((size_t)left != NLMSG_ALIGN(h->nlmsg_len) ||
					    (h->nlmsg_len != NLMSG_HDRLEN && h->nlmsg_len < NLMSG_LENGTH(sizeof(status))))
						return -2;
					if (h->nlmsg_len >= NLMSG_LENGTH(sizeof(status)))
						memcpy(&status, NLMSG_DATA(h), sizeof(status));
					return status ? -2 : count;
				}
				if (h->nlmsg_type != family || h->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
					return -2;
				struct genlmsghdr *gen = NLMSG_DATA(h);
				void *attrs = (uint8_t *)gen + GENL_HDRLEN;
				size_t len = h->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
				if (!dump) {
					if (gen->cmd != CTRL_CMD_NEWFAMILY ||
					    !field(attrs, len, CTRL_ATTR_FAMILY_ID, &family, sizeof(family)) ||
					    family < GENL_MIN_ID)
						return -1;
					break;
				}
				if (gen->cmd != (freq ? NL80211_CMD_NEW_SURVEY_RESULTS : NL80211_CMD_NEW_STATION))
					return -2;
				count = radio_row(attrs, len, index, freq, rows, count);
				if (count < 0)
					return -2;
			}
			if (!dump && family == GENL_ID_CTRL)
				return -1;
			if (!dump)
				break;
			if (left)
				return -2;
		}
	}
	return -2;
}

int be14_nl80211(uint32_t index, uint32_t freq, void *rows, size_t capacity,
                 const struct channel_sample *previous)
{
	if (!index || capacity < (freq ? sizeof(struct channel_sample) : MAX_PEERS * sizeof(struct idle_entry)))
		return -2;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	if (fd < 0)
		return -1;
	int n = dump_radio(fd, index, freq, rows);
	close(fd);
	if (freq && n == 1)
		channel_delta(rows, previous);
	return n;
}

/* Adjacent rows belong to one verified owner. No identifiers, driver reads
 * or retained baselines here. Reuse the caller's input space for results.
 * Keep counters integral until after subtraction, including above 2^53. */
struct activity_input {
	uint64_t links;
	double seconds;
	uint64_t old_rx, old_tx, first_rx, first_tx, rx, tx;
	uint64_t old_clean, old_retry, first_clean, first_retry, clean, retry;
};

struct activity_totals {
	uint64_t rx, tx, up, down, raw_up, raw_down;
};

struct activity_result {
	uint64_t up, down;
	int32_t raw_up, raw_down, clean, retry;
	struct activity_totals totals;
};

union activity_row {
	struct activity_input in;
	struct activity_result out;
};

_Static_assert(sizeof(union activity_row) == 112 && sizeof(struct activity_result) == 80,
               "activity ABI");

/* 0 invalidates just this window. -1 asks the caller for wider arithmetic
 * or signals an inconsistent buffer, so discard the whole scratch batch. */
static int activity_group(union activity_row *rows, size_t links, double dt)
{
	struct activity_totals totals = {0};
	if (!(dt >= 0.25 && dt <= 75))
		return 0;
	for (size_t i = 0; i < links; ++i) {
		const struct activity_input *s = &rows[i].in;
		if (s->links != links || s->seconds != dt ||
		    UINT64_MAX - totals.rx < s->rx || UINT64_MAX - totals.tx < s->tx)
			return -1;
		if (s->old_rx > s->first_rx || s->first_rx > s->rx ||
		    s->old_tx > s->first_tx || s->first_tx > s->tx)
			return 0;
		uint64_t up = s->rx - s->old_rx, down = s->tx - s->old_tx;
		/* Reject before summing or narrowing. Even MAX_PEERS such
		 * deltas fit in uint64_t for the longest allowed interval. */
		double raw_up = up / dt, raw_down = down / dt;
		if (raw_up > INT32_MAX || raw_down > INT32_MAX)
			return 0;
		struct activity_result r = {
			.up = up, .down = down, .raw_up = raw_up, .raw_down = raw_down,
			.clean = -1, .retry = -1
		};
		if (s->old_clean <= s->first_clean && s->first_clean <= s->clean &&
		    s->old_retry <= s->first_retry && s->first_retry <= s->retry &&
		    s->clean <= INT64_MAX && s->retry <= INT64_MAX) {
			uint64_t clean = s->clean - s->old_clean, retry = s->retry - s->old_retry;
			if (clean + retry <= INT32_MAX) {
				r.clean = clean;
				r.retry = retry;
			}
		}
		totals.rx += s->rx;
		totals.tx += s->tx;
		totals.up += up;
		totals.down += down;
		totals.raw_up += r.raw_up;
		totals.raw_down += r.raw_down;
		rows[i].out = r;
	}
	if ((totals.up + totals.down) / dt > INT32_MAX)
		return 0;
	rows[0].out.totals = totals;
	return 1;
}

int be14_activity_batch(union activity_row *rows, size_t bytes)
{
	if (!rows || !bytes || bytes % sizeof(*rows) || bytes / sizeof(*rows) > MAX_PEERS)
		return -1;
	size_t count = bytes / sizeof(*rows);
	for (size_t pos = 0; pos < count; ) {
		uint64_t links = rows[pos].in.links;
		if (!links || links > count - pos)
			return -1;
		int status = activity_group(rows + pos, links, rows[pos].in.seconds);
		if (status < 0)
			return -1;
		if (!status)
			rows[pos].out.raw_up = -1;
		pos += links;
	}
	return (int)count;
}

struct radio_delta {
	uint32_t packets, clean, retry;
};

struct radio_totals {
	uint32_t packets, retries;
	double percent;
};

_Static_assert(sizeof(struct radio_delta) == 12 && sizeof(struct radio_totals) == 16,
               "radio totals ABI");

int be14_radio_totals(const struct radio_delta *rows, size_t bytes, struct radio_totals *out)
{
	if (!rows || !out || !bytes || bytes % sizeof(*rows) || bytes / sizeof(*rows) > MAX_PEERS)
		return -1;
	/* UINT32_MAX marks an absent counter. A missing MSDU count must not
	 * invalidate the independent MPDU denominator, or vice versa. */
	uint64_t packets = 0, clean = 0, retry = 0;
	for (size_t i = 0; i < bytes / sizeof(*rows); ++i) {
		packets += rows[i].packets;
		clean += rows[i].clean;
		retry += rows[i].retry;
	}
	uint64_t total = clean + retry;
	out->packets = packets <= INT32_MAX ? packets : UINT32_MAX;
	out->retries = UINT32_MAX;
	out->percent = 0;
	if (total && total <= INT32_MAX) {
		out->retries = retry;
		out->percent = 100.0 * retry / total;
	}
	return 0;
}
