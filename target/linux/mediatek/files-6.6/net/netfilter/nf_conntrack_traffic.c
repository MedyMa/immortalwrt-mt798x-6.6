// SPDX-License-Identifier: GPL-2.0
/* Bounded final CT snapshots for a passive traffic collector in init_net.
 * No packet hook, counter reset or hardware register access is added here.
 */
#include <linux/atomic.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/vmalloc.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/nf_hnat_arbiter.h>

#ifdef CONFIG_NF_HNAT_CT_SOURCES
#include <linux/moduleparam.h>
struct nf_hnat_arbiter nf_hnat_arb;
EXPORT_SYMBOL_GPL(nf_hnat_arb);

/* Wi-Fi owns the address only for the duration of this call. */
void nf_hnat_mlo_change(const u8 *addr)
{
	const struct nf_hnat_provider *provider;

	rcu_read_lock();
	provider = rcu_dereference(nf_hnat_arb.provider);
	if (provider && provider->mlo_change)
		provider->mlo_change(addr);
	rcu_read_unlock();
}
EXPORT_SYMBOL(nf_hnat_mlo_change);

bool nf_hnat_bss_policy(struct net_device *port, bool enable)
{
	const struct nf_hnat_provider *provider;
	bool ok = false;

	rcu_read_lock();
	provider = rcu_dereference(nf_hnat_arb.provider);
	if (port && provider && provider->bss_policy)
		ok = provider->bss_policy(port, enable);
	rcu_read_unlock();
	return ok;
}
EXPORT_SYMBOL(nf_hnat_bss_policy);

#if IS_ENABLED(CONFIG_NF_TABLES)
static int hnat_rules_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%u\n", smp_load_acquire(&init_net.nft.hnat_generation));
}

static int hnat_rules_set(const char *val, const struct kernel_param *kp)
{
	u32 gen;

	if (kstrtou32(val, 10, &gen))
		return -EINVAL;
	if (!gen || !nf_hnat_armed() || gen != READ_ONCE(nf_hnat_arb.ruleset)) {
		WRITE_ONCE(nf_hnat_arb.ruleset, 0);
		atomic_inc(&nf_hnat_arb.epoch);
	}
	if (!gen)
		return 0;
	if (gen != smp_load_acquire(&init_net.nft.hnat_generation))
		return -EAGAIN;
	WRITE_ONCE(nf_hnat_arb.expires, jiffies + 30 * HZ);
	smp_store_release(&nf_hnat_arb.ruleset, gen);
	return 0;
}

static const struct kernel_param_ops hnat_rules_ops = {
	.set = hnat_rules_set,
	.get = hnat_rules_get,
};
module_param_cb(hnat_sw_generation, &hnat_rules_ops, NULL, 0600);
#endif
#endif

#ifdef CONFIG_NF_CONNTRACK_PROCFS
#define CT_CLOSED_CAPACITY 2048
#define CT_CLOSED_WATCH (30 * HZ)

struct ct_closed_entry {
	struct nf_conntrack_tuple tuple[IP_CT_DIR_MAX];
	u64 packets[IP_CT_DIR_MAX];
	u64 bytes[IP_CT_DIR_MAX];
	u64 id, sequence, monotonic_ms;
	u32 status;
	u16 zone;
#ifdef CONFIG_NF_HNAT_CT_SOURCES
	struct nf_ct_sources src;
#endif
};

struct ct_closed_snapshot {
	u64 sequence, gaps;
	struct ct_closed_entry entries[CT_CLOSED_CAPACITY];
};

static DEFINE_SPINLOCK(ct_closed_lock);
static struct ct_closed_snapshot ct_closed;
/* One reusable buffer, never shared by live readers. Its sequence tracks
 * the copied slots only. Each collector still owns its own commit cursor.
 */
static struct ct_closed_snapshot *ct_closed_spare;
static unsigned long ct_closed_watch_until;

void nf_ct_acct_record_destroy(const struct nf_conn *ct)
{
	const struct nf_conn_acct *acct;
	struct ct_closed_entry record = {};
	unsigned long until = READ_ONCE(ct_closed_watch_until);
	unsigned int dir;

	/* The final reference is gone. Accounting owners have released their
	 * references, so their last verified increments are already in this CT.
	 */
	if (!until || time_after(jiffies, until) || nf_ct_net(ct) != &init_net ||
	    !nf_ct_is_confirmed(ct))
		return;
	acct = nf_conn_acct_find(ct);
	if (!acct || !acct->total)
		return;
	if (nf_ct_l3num(ct) != NFPROTO_IPV4 && nf_ct_l3num(ct) != NFPROTO_IPV6)
		return;
	for (dir = 0; dir < IP_CT_DIR_MAX; dir++) {
		record.tuple[dir] = ct->tuplehash[dir].tuple;
#ifndef CONFIG_NF_HNAT_CT_SOURCES
		nf_ct_acct_read_totals(acct, dir, &record.packets[dir], &record.bytes[dir]);
#endif
	}
#ifdef CONFIG_NF_HNAT_CT_SOURCES
	nf_ct_source_snapshot(acct, record.packets, record.bytes, &record.src);
#endif
	record.id = acct->total->id;
	record.zone = nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_ORIGINAL);
	record.status = ct->status;
	record.monotonic_ms = div_u64(ktime_get_boottime_ns(), NSEC_PER_MSEC);
	spin_lock_bh(&ct_closed_lock);
	record.sequence = ++ct_closed.sequence;
	ct_closed.entries[(record.sequence - 1) % CT_CLOSED_CAPACITY] = record;
	spin_unlock_bh(&ct_closed_lock);
}

static void ct_closed_tuple_show(struct seq_file *s,
				 const struct nf_conntrack_tuple *tuple)
{
	if (tuple->src.l3num == NFPROTO_IPV4)
		seq_printf(s, "src=%pI4 dst=%pI4 ", &tuple->src.u3.ip, &tuple->dst.u3.ip);
	else
		seq_printf(s, "src=%pI6 dst=%pI6 ", tuple->src.u3.ip6, tuple->dst.u3.ip6);
	if (tuple->dst.protonum == IPPROTO_TCP || tuple->dst.protonum == IPPROTO_UDP)
		seq_printf(s, "sport=%u dport=%u ", ntohs(tuple->src.u.all),
			   ntohs(tuple->dst.u.all));
}

/* Both views use the same immutable per-open snapshot. Emit one record
 * per iteration so a short read does not format the entire ring or retry
 * it as a single growing seq_file record. The normal ABI stays oldest first.
 */
static void *ct_closed_start(struct seq_file *s, loff_t *pos)
{
	struct ct_closed_snapshot *snap = s->private;
	u64 count = min_t(u64, snap->sequence, CT_CLOSED_CAPACITY);
	u64 seq;

	if (!*pos)
		return SEQ_START_TOKEN;
	if ((u64)*pos > count)
		return NULL;
	if (pde_data(file_inode(s->file)))
		seq = snap->sequence - *pos + 1;
	else
		seq = snap->sequence - count + *pos;
	return &snap->entries[(seq - 1) % CT_CLOSED_CAPACITY];
}

static void *ct_closed_next(struct seq_file *s, void *v, loff_t *pos)
{
	++*pos;
	return ct_closed_start(s, pos);
}

static void ct_closed_stop(struct seq_file *s, void *v)
{
}

static int ct_closed_show(struct seq_file *s, void *v)
{
	const struct ct_closed_snapshot *snap = s->private;
	const struct ct_closed_entry *r = v;
	const char *name;
	u8 proto;

	if (v == SEQ_START_TOKEN) {
		seq_printf(s, "schema=1 sequence=%llu capacity=%u scope=init_net unit=ct_lifetime gaps=%llu%s\n",
			   snap->sequence, CT_CLOSED_CAPACITY, snap->gaps,
			   pde_data(file_inode(s->file)) ? " order=desc" : "");
		return 0;
	}
	proto = r->tuple[0].dst.protonum;
	name = proto == IPPROTO_TCP ? "tcp" :
	       proto == IPPROTO_UDP ? "udp" : "unknown";

	seq_printf(s, "%s %u %s %u 0 CLOSED ",
		   r->tuple[0].src.l3num == NFPROTO_IPV4 ? "ipv4" : "ipv6",
		   r->tuple[0].src.l3num, name, proto);
	ct_closed_tuple_show(s, &r->tuple[0]);
	ct_closed_tuple_show(s, &r->tuple[1]);
#ifdef CONFIG_NF_HNAT_CT_SOURCES
	nf_ct_source_print(s, &r->src);
#endif
	seq_printf(s, "traffic_id=%llu packets_total=%llu bytes_total=%llu "
		   "packets_total=%llu bytes_total=%llu zone=%u "
		   "closed_seq=%llu closed_mono_ms=%llu\n",
		   r->id, r->packets[0], r->bytes[0], r->packets[1], r->bytes[1],
		   r->zone, r->sequence, r->monotonic_ms);
	return 0;
}

static const struct seq_operations ct_closed_seq_ops = {
	.start = ct_closed_start,
	.next = ct_closed_next,
	.stop = ct_closed_stop,
	.show = ct_closed_show,
};

/* Each close replaces exactly one slot. A previously returned snapshot
 * already has all unchanged slots, even if the last reader stopped early.
 * A cold reader or a full wrap can still require the whole ring.
 */
static void ct_closed_refresh(struct ct_closed_snapshot *snap)
{
	unsigned int changed, start, first;

	lockdep_assert_held(&ct_closed_lock);
	changed = min_t(u64, ct_closed.sequence - snap->sequence, CT_CLOSED_CAPACITY);
	if (changed) {
		start = changed == CT_CLOSED_CAPACITY ? 0 :
			snap->sequence % CT_CLOSED_CAPACITY;
		first = min(changed, CT_CLOSED_CAPACITY - start);
		memcpy(&snap->entries[start], &ct_closed.entries[start],
		       first * sizeof(snap->entries[0]));
		if (changed > first)
			memcpy(snap->entries, ct_closed.entries,
			       (changed - first) * sizeof(snap->entries[0]));
	}
	snap->sequence = ct_closed.sequence;
	snap->gaps = ct_closed.gaps;
}

static int ct_closed_open(struct inode *inode, struct file *file)
{
	struct ct_closed_snapshot *snap;
	int err;

	snap = xchg(&ct_closed_spare, NULL);
	if (!snap) {
		snap = kvmalloc(sizeof(*snap), GFP_KERNEL);
		if (!snap)
			return -ENOMEM;
		snap->sequence = 0;
	}
	spin_lock_bh(&ct_closed_lock);
	if (ct_closed_watch_until && time_after(jiffies, ct_closed_watch_until))
		ct_closed.gaps++;
	WRITE_ONCE(ct_closed_watch_until, jiffies + CT_CLOSED_WATCH);
	ct_closed_refresh(snap);
	spin_unlock_bh(&ct_closed_lock);
	err = seq_open(file, &ct_closed_seq_ops);
	if (err)
		kvfree(snap);
	else
		((struct seq_file *)file->private_data)->private = snap;
	return err;
}

static int ct_closed_release(struct inode *inode, struct file *file)
{
	struct seq_file *seq = file->private_data;
	struct ct_closed_snapshot *snap = seq->private;

	/* Only a completed read handle can return its private copy. A second
	 * reader may finish out of order, so always refresh by sequence.
	 */
	seq->private = NULL;
	kvfree(xchg(&ct_closed_spare, snap));
	return seq_release(inode, file);
}

static const struct proc_ops ct_closed_ops = {
	.proc_open = ct_closed_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = ct_closed_release,
};

void nf_ct_acct_closed_init(struct net *net)
{
	if (net != &init_net)
		return;
	if (!proc_create("nf_conntrack_closed", 0400, net->proc_net, &ct_closed_ops))
		pr_warn("conntrack: final traffic snapshot unavailable\n");
	/* Non-NULL data selects newest first. No reader owns a shared cursor. */
	if (!proc_create_data("nf_conntrack_closed_recent", 0400, net->proc_net,
			      &ct_closed_ops, &ct_closed))
		pr_warn("conntrack: recent traffic snapshot unavailable\n");
}

void nf_ct_acct_closed_fini(struct net *net)
{
	if (net == &init_net) {
		WRITE_ONCE(ct_closed_watch_until, 0);
		remove_proc_entry("nf_conntrack_closed_recent", net->proc_net);
		remove_proc_entry("nf_conntrack_closed", net->proc_net);
		kvfree(xchg(&ct_closed_spare, NULL));
	}
}
#endif
