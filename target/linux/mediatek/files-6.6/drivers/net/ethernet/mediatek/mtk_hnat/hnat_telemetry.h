/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_HNAT_TELEMETRY_H
#define MTK_HNAT_TELEMETRY_H

#include <linux/capability.h>
#include <linux/jhash.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/overflow.h>
#include <linux/random.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <net/netfilter/nf_conntrack.h>

/* One delayed worker consumes copies of verified PPE deltas. This view
 * owns no CT or device references and never reads or clears a hardware
 * counter. All three dimensions describe the same bytes, independently.
 */
enum hnat_tm_dimension {
	HNAT_TM_SRC, HNAT_TM_DST, HNAT_TM_SERVICE, HNAT_TM_DIMS
};

#define HNAT_TM_BUCKETS	32
#define HNAT_TM_WAYS	4
#define HNAT_TM_OTHER	(HNAT_TM_BUCKETS * HNAT_TM_WAYS)
#define HNAT_TM_MAX_NS	(3ULL * NSEC_PER_SEC)

struct hnat_tm_key {
	__be32 addr[4];
	__be16 port;
	u8 family, proto;
};

struct hnat_tm_value {
	u64 bytes, packets;
};

struct hnat_tm_pair {
	struct hnat_tm_value dir[IP_CT_DIR_MAX];
};

struct hnat_tm_counts {
	struct hnat_tm_value both;
	struct hnat_tm_pair total, ppe[MAX_PPE_NUM];
	struct hnat_tm_pair group[HNAT_TM_DIMS][HNAT_TM_OTHER + 1];
	u64 lost;
	bool overflow;
};

struct hnat_tm_snapshot {
	u64 epoch_ns, seq, start_ns, end_ns;
	struct hnat_tm_key key[HNAT_TM_DIMS][HNAT_TM_OTHER];
	struct hnat_tm_counts cumulative, interval;
};

struct hnat_telemetry {
	/* The outer session mutex protects publication and formatting.
	 * The GC worker only tries that lock. No reader delays a MIB read.
	 */
	u32 seed;
	struct hnat_tm_snapshot work, published;
};

static struct hnat_telemetry *hnat_telemetry_alloc(void)
{
	struct hnat_telemetry *t = kvzalloc(sizeof(*t), GFP_KERNEL | __GFP_NOWARN);

	if (t) {
		t->seed = get_random_u32();
		t->work.epoch_ns = ktime_get_boottime_ns();
	}
	return t;
}

/* Caller has stopped the worker and excluded all debugfs callbacks. */
static void hnat_telemetry_free(struct hnat_telemetry *t)
{
	kvfree(t);
}

/* Never reassign a cumulative counter to a different key. Spill an
 * overfull set to the explicit 'other' row of this dimension only.
 */
static u32 hnat_tm_slot(struct hnat_telemetry *t, enum hnat_tm_dimension dim,
			const struct hnat_tm_key *key)
{
	u32 hash = jhash(key, sizeof(*key), t->seed);
	u32 base = (hash % HNAT_TM_BUCKETS) * HNAT_TM_WAYS;
	u32 i;

	for (i = base; i < base + HNAT_TM_WAYS; i++) {
		struct hnat_tm_key *k = &t->work.key[dim][i];

		if (!k->family && !k->proto) {
			*k = *key;
			return i;
		}
		if (!memcmp(k, key, sizeof(*key)))
			return i;
	}
	return HNAT_TM_OTHER;
}

static void hnat_tm_add(struct hnat_tm_counts *c, u64 *value, u64 add)
{
	if (check_add_overflow(*value, add, value)) {
		*value = U64_MAX;
		c->overflow = true;
	}
}

static void hnat_tm_credit(struct hnat_tm_counts *c, struct hnat_tm_value *v,
			   u64 bytes, u64 packets)
{
	hnat_tm_add(c, &v->bytes, bytes);
	hnat_tm_add(c, &v->packets, packets);
}

static void hnat_tm_count(struct hnat_tm_counts *c, u32 ppe, u8 dir,
			  const u32 *slot, u64 bytes, u64 packets)
{
	unsigned int i;

	hnat_tm_credit(c, &c->both, bytes, packets);
	hnat_tm_credit(c, &c->total.dir[dir], bytes, packets);
	hnat_tm_credit(c, &c->ppe[ppe].dir[dir], bytes, packets);
	for (i = 0; i < HNAT_TM_DIMS; i++)
		hnat_tm_credit(c, &c->group[i][slot[i]].dir[dir], bytes, packets);
}

static void hnat_tm_missed(struct hnat_tm_snapshot *s, u64 lost)
{
	hnat_tm_add(&s->interval, &s->interval.lost, lost);
	hnat_tm_add(&s->cumulative, &s->cumulative.lost, lost);
}

/* The caller filters init_net, default zone and routed traffic. Both
 * directions retain the original tuple's endpoints and service port.
 */
static void hnat_telemetry_update(struct hnat_telemetry *t, u32 ppe,
				  const struct nf_conntrack_tuple *tuple,
				  u8 dir, u64 bytes, u64 packets)
{
	struct hnat_tm_key addr = {}, service = {};
	u32 slot[HNAT_TM_DIMS];
	unsigned int len;

	if (!t || !(bytes | packets))
		return;
	if (!tuple || ppe >= MAX_PPE_NUM || dir >= IP_CT_DIR_MAX ||
	    tuple->dst.dir != IP_CT_DIR_ORIGINAL ||
	    (tuple->src.l3num != AF_INET && tuple->src.l3num != AF_INET6) ||
	    (tuple->dst.protonum != IPPROTO_TCP && tuple->dst.protonum != IPPROTO_UDP)) {
		hnat_tm_missed(&t->work, 1);
		return;
	}
	addr.family = tuple->src.l3num;
	len = addr.family == AF_INET ? sizeof(__be32) : sizeof(addr.addr);
	memcpy(addr.addr, tuple->src.u3.all, len);
	slot[HNAT_TM_SRC] = hnat_tm_slot(t, HNAT_TM_SRC, &addr);
	memcpy(addr.addr, tuple->dst.u3.all, len);
	slot[HNAT_TM_DST] = hnat_tm_slot(t, HNAT_TM_DST, &addr);
	service.proto = tuple->dst.protonum;
	service.port = tuple->dst.u.all;
	slot[HNAT_TM_SERVICE] = hnat_tm_slot(t, HNAT_TM_SERVICE, &service);
	hnat_tm_count(&t->work.cumulative, ppe, dir, slot, bytes, packets);
	hnat_tm_count(&t->work.interval, ppe, dir, slot, bytes, packets);
}

/* 'lost' counts missing input events in this batch, not an estimate of
 * missing bytes. A slow reader can delay publication, never accounting.
 */
static void hnat_telemetry_publish(struct hnat_telemetry *t, u64 lost)
{
	struct hnat_tm_snapshot *s;

	if (!t)
		return;
	s = &t->work;
	hnat_tm_missed(s, lost);
	s->start_ns = s->seq ? s->end_ns : s->epoch_ns;
	s->end_ns = ktime_get_boottime_ns();
	s->seq++;
	memcpy(&t->published, s, sizeof(*s));
	memset(&s->interval, 0, sizeof(s->interval));
}

/* Exact floor(value * 1e9 / interval_ns) without overflowing the product.
 * The age limit bounds remainder * 1e9 to less than 3e18.
 */
static bool hnat_tm_rate(u64 value, u64 ns, u64 *rate)
{
	u64 whole, rem;

	if (!ns || ns > HNAT_TM_MAX_NS)
		return false;
	whole = div64_u64_rem(value, ns, &rem);
	if (check_mul_overflow(whole, (u64)NSEC_PER_SEC, &whole))
		return false;
	return !check_add_overflow(whole, div64_u64(rem * NSEC_PER_SEC, ns), rate);
}

static void hnat_tm_print(struct seq_file *m, const char *dir,
			  const struct hnat_tm_value *total,
			  const struct hnat_tm_value *delta, u64 ns)
{
	u64 bytes_sec, packets_sec;

	seq_printf(m, " dir=%s bytes=%llu packets=%llu delta_bytes=%llu delta_packets=%llu",
		   dir, total->bytes, total->packets, delta->bytes, delta->packets);
	if ((delta->bytes || delta->packets) &&
	    hnat_tm_rate(delta->bytes, ns, &bytes_sec) &&
	    hnat_tm_rate(delta->packets, ns, &packets_sec))
		seq_printf(m, " Bps=%llu pps=%llu\n", bytes_sec, packets_sec);
	else
		seq_puts(m, " Bps=unknown pps=unknown\n");
}

static void hnat_tm_print_key(struct seq_file *m, const struct hnat_tm_snapshot *s,
			      unsigned int dim, unsigned int i)
{
	static const char * const name[] = { "src", "dst", "service" };
	const struct hnat_tm_key *k;

	seq_printf(m, "group=%s key=", name[dim]);
	if (i == HNAT_TM_OTHER) {
		seq_puts(m, "other");
		return;
	}
	k = &s->key[dim][i];
	if (dim == HNAT_TM_SERVICE)
		seq_printf(m, "%s/%u", k->proto == IPPROTO_TCP ? "tcp" : "udp", ntohs(k->port));
	else if (k->family == AF_INET)
		seq_printf(m, "%pI4", k->addr);
	else
		seq_printf(m, "%pI6c", k->addr);
}

static void hnat_tm_show_bank(struct seq_file *m, const struct hnat_tm_snapshot *s)
{
	const struct hnat_tm_counts *c = &s->cumulative, *d = &s->interval;
	u64 now = ktime_get_boottime_ns(), ns, age, rate;
	const char *reason = NULL;
	unsigned int dir, i, dim;

	seq_puts(m, "version=1 source=host_ppe_deltas scope=init_net_zone0_routed_tcp_udp "
		 "key_tuple=original comparison_only=1 clock=boottime\n");
	if (!s->seq) {
		seq_puts(m, "ready=0 seq=0 rates=unknown\n");
		return;
	}
	age = now >= s->end_ns ? now - s->end_ns : U64_MAX;
	ns = s->start_ns && s->end_ns > s->start_ns ? s->end_ns - s->start_ns : 0;
	if (age > HNAT_TM_MAX_NS)
		reason = "stale";
	else if (s->seq == 1)
		reason = "baseline";
	else if (!ns || ns > HNAT_TM_MAX_NS)
		reason = "gap";
	else if (d->lost)
		reason = "missing_input";
	else if (!d->both.bytes && !d->both.packets)
		reason = "no_sample";
	else if (d->overflow || !hnat_tm_rate(d->both.bytes, ns, &rate) ||
		 !hnat_tm_rate(d->both.packets, ns, &rate))
		reason = "overflow";

	seq_printf(m, "ready=1 seq=%llu epoch_ns=%llu start_ns=%llu end_ns=%llu "
		   "interval_ns=%llu age_ns=%llu max_age_ns=%llu rates=%s reason=%s\n",
		   s->seq, s->epoch_ns, s->start_ns, s->end_ns, ns, age, HNAT_TM_MAX_NS,
		   reason ? "unknown" : "observed", reason ? reason : "ok");
	seq_printf(m, "lost_events=%llu delta_lost_events=%llu overflow=%u "
		   "delta_overflow=%u keys_per_group=%u ways=%u\n",
		   c->lost, d->lost, c->overflow, d->overflow,
		   HNAT_TM_OTHER, HNAT_TM_WAYS);
	seq_puts(m, "totals=observed_since_epoch deltas=observed_since_previous_snapshot "
		 "rate_units=bytes_packets_per_second rounding=floor "
		 "no_sample=unknown groups=independent other=bucket_full rate_basis=read_clear_deltas\n");

	if (reason)
		ns = 0;
	seq_puts(m, "group=total key=all");
	hnat_tm_print(m, "both", &c->both, &d->both, ns);
	for (dir = 0; dir < IP_CT_DIR_MAX; dir++) {
		const char *label = dir == IP_CT_DIR_ORIGINAL ? "original" : "reply";

		seq_puts(m, "group=total key=all");
		hnat_tm_print(m, label, &c->total.dir[dir], &d->total.dir[dir], ns);
		for (i = 0; i < MAX_PPE_NUM; i++) {
			seq_printf(m, "group=ppe key=%u", i);
			hnat_tm_print(m, label, &c->ppe[i].dir[dir], &d->ppe[i].dir[dir], ns);
		}
		for (dim = 0; dim < HNAT_TM_DIMS; dim++) {
			for (i = 0; i <= HNAT_TM_OTHER; i++) {
				const struct hnat_tm_value *v = &c->group[dim][i].dir[dir];

				if (!v->bytes && !v->packets)
					continue;
				if (seq_has_overflowed(m))
					return;
				hnat_tm_print_key(m, s, dim, i);
				hnat_tm_print(m, label, v, &d->group[dim][i].dir[dir], ns);
			}
		}
	}
}

static int hnat_telemetry_show(struct seq_file *m, struct hnat_telemetry *t)
{
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (!t)
		return -ENODATA;
	hnat_tm_show_bank(m, &t->published);
	return 0;
}

#endif /* MTK_HNAT_TELEMETRY_H */
