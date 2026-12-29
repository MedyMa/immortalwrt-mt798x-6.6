/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _NET_NF_HNAT_ARBITER_H
#define _NET_NF_HNAT_ARBITER_H

#include <linux/jiffies.h>
#include <linux/hash.h>
#include <linux/rcupdate.h>
#include <linux/cache.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <net/netfilter/nf_conntrack_acct.h>

#ifdef CONFIG_NF_HNAT_CT_SOURCES
#define NF_HNAT_ENGINES 4
#define NF_HNAT_MAX_LEASES 4096
enum nf_hnat_owner { HNAT_LEARN, HNAT_PINNED, HNAT_LEASED };
enum nf_hnat_reason {
	HNAT_CLEAR, HNAT_PRESSURE, HNAT_COLLISION, HNAT_BUSY,
	HNAT_UNSUPPORTED, HNAT_PATH_LOST, HNAT_REASON_COUNT
};

struct nf_hnat_pool {
	atomic64_t candidates, attempts, binds, waited, wait_ms, shared;
	atomic64_t reason[HNAT_REASON_COUNT];
	atomic64_t admitted, rejected, migrated, rebound;
	atomic_t active, heavy, regular;
	unsigned long updated;
	u32 level, occupancy, samples, cps, failed, conflicts, retired, wait_avg;
	u64 prev_new, prev_attempts, prev_fail, prev_conflict, prev_retire;
	u64 prev_waited, prev_wait_ms;
} ____cacheline_aligned_in_smp;

/* No driver pointer in a flow or CT. The provider can be unloaded while a
 * flow is draining. Writers publish the guard last and revoke it first.
 */
struct nf_hnat_provider {
	bool (*allow)(struct sk_buff *skb);
	void (*mlo_change)(const u8 *addr);
	bool (*bss_policy)(struct net_device *port, bool enable);
};
struct nf_hnat_arbiter {
	const struct nf_hnat_provider __rcu *provider;
	atomic_t epoch;
	u32 ruleset;
	unsigned long expires;
	struct nf_hnat_pool pool[NF_HNAT_ENGINES];
};
extern struct nf_hnat_arbiter nf_hnat_arb;
void nf_hnat_mlo_change(const u8 *addr);
bool nf_hnat_bss_policy(struct net_device *port, bool enable);

static inline struct nf_ct_acct_totals *nf_hnat_totals(const struct nf_conn *ct)
{
	struct nf_conn_acct *acct;

	if (!ct || nf_ct_is_template(ct))
		return NULL;
	acct = nf_conn_acct_find(ct);
	return acct ? acct->total : NULL;
}

static inline void nf_hnat_defer_locked(struct nf_ct_acct_totals *t,
				       struct nf_hnat_pool *p, enum nf_hnat_reason reason)
{
	unsigned long delay;
	bool offer = false;

	if (t->arb.reason != reason)
		t->arb.failures = 0;
	WRITE_ONCE(t->arb.reason, reason);
	t->arb.failures = min_t(unsigned int, t->arb.failures + 1, 8);
	switch (reason) {
	case HNAT_PRESSURE:
		delay = HZ * 2;
		offer = true;
		break;
	case HNAT_COLLISION:
		offer = t->arb.failures >= 3;
		delay = offer ? 4 * HZ : msecs_to_jiffies(50U << t->arb.failures);
		break;
	case HNAT_UNSUPPORTED:
		delay = 5 * HZ;
		/* Only an independently resolved, unencapsulated nft route
		 * can use this offer. Never retry the unsupported HW path
		 * while the software lease and device epoch remain valid. */
		offer = true;
		break;
	case HNAT_BUSY:
		offer = t->arb.failures >= 3;
		delay = offer ? HZ : msecs_to_jiffies(40);
		break;
	default:
		delay = HZ;
		break;
	}
	if (READ_ONCE(p->level))
		delay *= 2;
	WRITE_ONCE(t->arb.until, jiffies + delay);
	WRITE_ONCE(t->arb.offered, offer);
	atomic64_inc(&p->reason[reason]);
}

static inline void nf_hnat_failure(struct nf_conn *ct, u32 id, u8 dir, int out,
				   enum nf_hnat_reason reason)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);

	if (!t || id >= NF_HNAT_ENGINES || !READ_ONCE(t->arb.counted))
		return;
	write_seqlock_bh(&t->lock);
	if (t->arb.owner == HNAT_LEARN && t->arb.ppe == id &&
	    t->arb.dir == dir && t->arb.out == out &&
	    t->arb.epoch == (u32)atomic_read(&nf_hnat_arb.epoch) &&
	    time_after_eq(jiffies, t->arb.until))
		nf_hnat_defer_locked(t, &nf_hnat_arb.pool[id], reason);
	write_sequnlock_bh(&t->lock);
}

static inline bool nf_hnat_policy_clear(const struct nf_conn *ct)
{
#ifdef CONFIG_NF_CONNTRACK_MARK
	if (READ_ONCE(ct->mark))
		return false;
#endif
	return !nf_ct_is_dying(ct) && !(READ_ONCE(ct->status) &
		(IPS_DST_NAT | IPS_SEQ_ADJUST | IPS_NAT_CLASH | IPS_HW_OFFLOAD)) &&
		nf_ct_is_confirmed(ct) && (READ_ONCE(ct->status) & IPS_SEEN_REPLY) &&
		(nf_ct_protonum(ct) == IPPROTO_TCP || nf_ct_protonum(ct) == IPPROTO_UDP) &&
		ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.u.all != htons(53) &&
		ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u.all != htons(53);
}

/* Arm only after validating the live rules. A dead supervisor loses
 * its permit even if no flowtable GC iteration has run. */
static inline bool nf_hnat_armed(void)
{
#if IS_ENABLED(CONFIG_NF_TABLES)
	u32 gen = smp_load_acquire(&nf_hnat_arb.ruleset);

	return gen && gen == READ_ONCE(init_net.nft.hnat_generation) &&
	       time_before(jiffies, READ_ONCE(nf_hnat_arb.expires));
#else
	return false;
#endif
}

static inline bool nf_hnat_ready(const struct nf_ct_acct_totals *t)
{
	const struct nf_hnat_pool *p;
	u8 id = READ_ONCE(t->arb.ppe);

	if (!nf_hnat_armed() || id >= NF_HNAT_ENGINES ||
	    READ_ONCE(t->arb.epoch) != (u32)atomic_read(&nf_hnat_arb.epoch))
		return false;
	p = &nf_hnat_arb.pool[id];
	return READ_ONCE(p->samples) && time_before(jiffies, READ_ONCE(p->updated) + 4 * HZ);
}

static inline bool nf_hnat_allowed(struct sk_buff *skb)
{
	const struct nf_hnat_provider *provider;
	bool ok;

	rcu_read_lock();
	provider = rcu_dereference(nf_hnat_arb.provider);
	ok = provider && provider->allow(skb);
	rcu_read_unlock();
	return ok;
}

/* Called after setting IPS_OFFLOAD. Pair with hnat_pin_owner under
 * the same sequence lock. Do not let an ordinary nft table supersede
 * a published hardware owner or a still-draining software lease. */
static inline bool nf_hnat_other_owner(const struct nf_conn *ct)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);
	unsigned int seq;
	u8 owner;

	if (!t)
		return !!rcu_access_pointer(nf_hnat_arb.provider);
	do {
		seq = read_seqbegin(&t->lock);
		owner = t->arb.owner;
	} while (read_seqretry(&t->lock, seq));
	return owner == HNAT_LEASED || owner == HNAT_PINNED;
}

static inline bool nf_hnat_offered(const struct nf_ct_acct_totals *t,
				  unsigned int dir, int out)
{
	return t && !READ_ONCE(t->sources.invalid) &&
	       READ_ONCE(t->arb.offered) && READ_ONCE(t->arb.owner) == HNAT_LEARN &&
	       READ_ONCE(t->arb.dir) == dir && READ_ONCE(t->arb.out) == out &&
	       time_before(jiffies, READ_ONCE(t->arb.until)) && nf_hnat_ready(t);
}

/* Read under the totals lock. Use the lifetime software partition so a
 * concurrent GET_CTRZERO cannot turn a counter reset into a hot flow. */
static inline u32 nf_hnat_kib(const struct nf_ct_acct_totals *t)
{
	return (u32)((t->sources.sw[0] + t->sources.sw[1]) >> 10);
}

/* IPS_OFFLOAD alone is not a lease: teardown clears it before unlink.
 * Serialize both directions with driver publication and hold through RCU.
 */
static inline struct nf_hnat_pool *nf_hnat_take(struct nf_conn *ct, unsigned int dir, int out)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);
	struct nf_hnat_pool *pool = NULL;

	if (!t)
		return NULL;
	write_seqlock_bh(&t->lock);
	if (nf_hnat_offered(t, dir, out) && nf_hnat_policy_clear(ct) &&
	    test_bit(IPS_OFFLOAD_BIT, &ct->status) &&
	    atomic_add_unless(&nf_hnat_arb.pool[t->arb.ppe].active, 1, NF_HNAT_MAX_LEASES)) {
		pool = &nf_hnat_arb.pool[t->arb.ppe];
		WRITE_ONCE(t->arb.returning, 0);
		WRITE_ONCE(t->arb.serial, t->arb.serial + 1);
		WRITE_ONCE(t->arb.owner, HNAT_LEASED);
		WRITE_ONCE(t->arb.offered, 0);
		t->arb.sample = nf_hnat_kib(t);
		t->arb.first = jiffies;
		WRITE_ONCE(t->arb.until, jiffies + 4 * HZ);
	}
	write_sequnlock_bh(&t->lock);
	return pool;
}

/* Route/resolution/allocation failure consumes one offer. Do not hammer
 * the route lookup again on every packet during the same hold-down. */
static inline void nf_hnat_decline(struct nf_conn *ct)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);

	if (!t)
		return;
	write_seqlock_bh(&t->lock);
	if (t->arb.owner == HNAT_LEARN && t->arb.offered) {
		WRITE_ONCE(t->arb.offered, 0);
		/* A rejected pressure offer has no actual hardware failure.
		 * Resume learning instead of waiting out a software lease. */
		if (t->arb.reason == HNAT_PRESSURE)
			WRITE_ONCE(t->arb.until, jiffies);
		atomic64_inc(&nf_hnat_arb.pool[t->arb.ppe].rejected);
	}
	write_sequnlock_bh(&t->lock);
}

static inline void nf_hnat_release(struct nf_conn *ct)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);

	if (!t)
		return;
	write_seqlock_bh(&t->lock);
	if (t->arb.owner == HNAT_LEASED) {
		atomic_dec(&nf_hnat_arb.pool[t->arb.ppe].active);
		WRITE_ONCE(t->arb.reason, HNAT_CLEAR);
		t->arb.failures = 0;
		t->arb.first = jiffies;
		WRITE_ONCE(t->arb.until, jiffies);
		WRITE_ONCE(t->arb.owner, HNAT_LEARN);
	}
	write_sequnlock_bh(&t->lock);
}

/* Fence late wireless TX confirmations across nft ruleset changes. */
static inline u32 nf_hnat_vlan_generation(void)
{
#if IS_ENABLED(CONFIG_NF_TABLES)
	return smp_load_acquire(&init_net.nft.hnat_generation);
#else
	return 0;
#endif
}

/* A VLAN retry deadline only vetoes a hardware attempt. It never grants
 * offload, owns a CT or skips any bridge / firewall processing. Direction
 * and engine must match. A stale or torn read can at most defer a probe
 * for one bounded interval. Limit the delta across 32-bit jiffies wrap.
 */
static inline bool nf_hnat_vlan_wait(const struct nf_ct_acct_totals *t,
				      u32 id, u8 dir, u32 now)
{
	u32 left;

	if (!t || dir >= IP_CT_DIR_MAX || id >= NF_HNAT_ENGINES ||
	    !READ_ONCE(t->arb.vlan_failures[dir]) ||
	    READ_ONCE(t->arb.vlan_ppe[dir]) != id ||
	    READ_ONCE(t->arb.vlan_epoch) != (u32)atomic_read(&nf_hnat_arb.epoch))
		return false;

	left = READ_ONCE(t->arb.vlan_until[dir]) - now;
	return left && left <= 5 * HZ;
}

/* Only validated failures reach here. Do not touch the routed offer,
 * IPS_OFFLOAD, the opposite direction's deadline or a published owner.
 * A flow with one working PPE direction may still need retries on the other.
 */
static inline void nf_hnat_vlan_failure(struct nf_conn *ct, u32 id, u8 dir,
					enum nf_hnat_reason reason)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);
	const struct nf_hnat_pool *p;
	unsigned long now;
	u32 delay, epoch, shift;
	u8 failures;

	if (!t || dir >= IP_CT_DIR_MAX || id >= NF_HNAT_ENGINES ||
	    READ_ONCE(t->arb.owner) == HNAT_LEASED ||
	    !nf_hnat_policy_clear(ct) ||
	    (READ_ONCE(ct->status) & (IPS_NAT_MASK | IPS_OFFLOAD)) ||
	    nf_hnat_vlan_wait(t, id, dir, (u32)jiffies))
		return;

	switch (reason) {
	case HNAT_BUSY:
		delay = msecs_to_jiffies(40);
		break;
	case HNAT_COLLISION:
		delay = msecs_to_jiffies(100);
		break;
	case HNAT_PRESSURE:
		delay = msecs_to_jiffies(250);
		break;
	case HNAT_UNSUPPORTED:
		delay = 4 * HZ;
		break;
	default:
		return;
	}

	/* Read pressure only. Failed bridge probes must not steer routed
	 * LAN flows into software or consume their recovery budget.
	 */
	p = &nf_hnat_arb.pool[id];
	write_seqlock_bh(&t->lock);
	now = jiffies;
	epoch = atomic_read(&nf_hnat_arb.epoch);
	if (t->arb.owner == HNAT_LEASED ||
	    nf_hnat_vlan_wait(t, id, dir, (u32)now))
		goto out;
	if (t->arb.vlan_epoch != epoch) {
		WRITE_ONCE(t->arb.vlan_failures[IP_CT_DIR_ORIGINAL], 0);
		WRITE_ONCE(t->arb.vlan_failures[IP_CT_DIR_REPLY], 0);
		WRITE_ONCE(t->arb.vlan_epoch, epoch);
	}
	failures = t->arb.vlan_failures[dir];
	if (t->arb.vlan_ppe[dir] != id ||
	    (u32)now - t->arb.vlan_until[dir] > 4 * HZ)
		failures = 0;
	shift = min_t(u32, failures, 7);
	if (READ_ONCE(p->samples) && time_before(now, READ_ONCE(p->updated) + 4 * HZ) &&
	    READ_ONCE(p->level) >= 2)
		shift++;
	/* Spread retries without a timer. Wait at most five seconds before
	 * the next threshold hit can try the normal policy checks again.
	 */
	delay = min_t(u32, delay << shift, 4 * HZ);
	delay += (delay * hash_32((u32)t->id ^ dir, 8)) >> 10;
	WRITE_ONCE(t->arb.vlan_ppe[dir], id);
	WRITE_ONCE(t->arb.vlan_until[dir], (u32)now + delay);
	WRITE_ONCE(t->arb.vlan_failures[dir], min_t(u8, failures + 1, 8));
out:
	write_sequnlock_bh(&t->lock);
}

/* Only the existing flowtable GC spends tokens. A heavy transfer can also
 * use the regular pool. Never force migration of cold flows or evict PPE.
 */
static inline bool nf_hnat_reclaim(struct nf_conn *ct)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);
	struct nf_hnat_pool *p;
	u32 kib, delta, progress;
	unsigned long elapsed;
	bool reclaim = true;

	if (!t || !nf_hnat_allowed(NULL))
		return true;
	write_seqlock_bh(&t->lock);
	if (t->arb.owner != HNAT_LEASED || t->arb.returning ||
	    t->sources.invalid || !nf_hnat_policy_clear(ct) || !nf_hnat_ready(t) ||
	    !test_bit(IPS_OFFLOAD_BIT, &ct->status))
		goto out;
	reclaim = false;
	if (t->arb.reason == HNAT_UNSUPPORTED || time_before(jiffies, t->arb.until))
		goto out;
	p = &nf_hnat_arb.pool[t->arb.ppe];
	kib = nf_hnat_kib(t);
	elapsed = max_t(unsigned long, 1, (jiffies - t->arb.first) / HZ);
	t->arb.first = jiffies;
	progress = kib - t->arb.sample;
	delta = progress / elapsed;
	t->arb.sample = kib;
	WRITE_ONCE(t->arb.until, jiffies + HZ);
	if (READ_ONCE(p->samples) < 3 || READ_ONCE(p->level) >= 2 ||
	    READ_ONCE(p->occupancy) >= 75 || delta < 16 ||
	    ((delta < 256 || atomic_dec_if_positive(&p->heavy) < 0) &&
	     atomic_dec_if_positive(&p->regular) < 0))
		goto out;
	/* Stop forwarding before teardown. Only the RCU free callback
	 * can release the CT back to hardware learning. */
	WRITE_ONCE(t->arb.returning, 1);
	atomic64_inc(&p->migrated);
	reclaim = true;
out:
	write_sequnlock_bh(&t->lock);
	return reclaim;
}

static inline bool nf_hnat_forward(struct nf_conn *ct, struct sk_buff *skb)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);

	/* In particular, a reused tuple must still run the SYN MSS rules.
	 * The lease covers unencapsulated IP without extension headers. */
	if (nf_ct_protonum(ct) == IPPROTO_TCP) {
		struct tcphdr buf, *th;
		unsigned int off = skb_network_offset(skb);

		if (skb->protocol == htons(ETH_P_IP))
			off += sizeof(struct iphdr);
		else if (skb->protocol == htons(ETH_P_IPV6))
			off += sizeof(struct ipv6hdr);
		else
			return false;
		th = skb_header_pointer(skb, off, sizeof(buf), &buf);
		if (!th || th->syn || th->fin || th->rst)
			return false;
	}
	return t && READ_ONCE(t->arb.owner) == HNAT_LEASED &&
	       !READ_ONCE(t->arb.returning) && !READ_ONCE(t->sources.invalid) &&
	       test_bit(IPS_OFFLOAD_BIT, &ct->status) && nf_hnat_ready(t) &&
	       !skb->mark && !skb->encapsulation && !skb->sk &&
	       nf_hnat_policy_clear(ct) && nf_hnat_allowed(skb);
}
#endif
#endif
