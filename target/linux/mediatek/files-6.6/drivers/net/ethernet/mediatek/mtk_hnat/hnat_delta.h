// SPDX-License-Identifier: GPL-2.0-only
/* Included by hnat_account.c after the private owner definitions. Collect
 * only actual MIB drains, including the final drain before slot retirement.
 * A window owns no conntrack references and never drives the MIB itself. */
#include <linux/hash.h>
#include <linux/capability.h>

#define DELTA_BUCKETS 256
#define DELTA_WAYS 4
struct flow_delta {
	struct nf_conntrack_tuple tuple;
	u64 bytes, packets;
	u32 id;
	u8 dir;
};

struct delta_window {
	unsigned long expires;
	u64 start, ms, bytes, packets, skipped, missed, reads, skipped_packets;
	bool sealed;
	struct flow_delta row[DELTA_BUCKETS][DELTA_WAYS];
};

static DEFINE_SPINLOCK(delta_lock);
static struct delta_window *observing;

/* Already under the PPE lock. No allocation, device access or messaging. */
static void delta_note(const struct hnat_owner *o, const struct hnat_accounting *d)
{
	const struct nf_conntrack_tuple *t;
	struct delta_window *w;
	struct flow_delta *r;
	unsigned int j;
	u32 id;

	if (!READ_ONCE(observing))
		return;
	spin_lock_bh(&delta_lock);
	w = observing;
	if (!w || time_after_eq(jiffies, w->expires))
		goto out;
	w->reads++;
	if (!d->bytes && !d->packets)
		goto out;
	w->bytes += d->bytes;
	w->packets += d->packets;
	if (!o || o->prefill || !o->ct || o->net != &init_net || o->zone.id ||
	    o->dir >= IP_CT_DIR_MAX)
		goto skip;
	t = &o->ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	if ((t->src.l3num != AF_INET && t->src.l3num != AF_INET6) ||
	    (t->dst.protonum != IPPROTO_TCP && t->dst.protonum != IPPROTO_UDP))
		goto skip;
	id = nf_ct_get_id(o->ct);
	r = w->row[hash_32(id ^ o->dir, 8)];
	for (j = 0; j < DELTA_WAYS; j++, r++) {
		if (!r->tuple.src.l3num) {
			r->tuple = *t;
			r->dir = o->dir;
			r->id = id;
		} else if (r->id != id || r->dir != o->dir ||
			   !nf_ct_tuple_equal(&r->tuple, t)) {
			continue;
		}
		r->bytes += d->bytes;
		r->packets += d->packets;
		goto out;
	}
	w->missed++;
skip:
	w->skipped += d->bytes;
	w->skipped_packets += d->packets;
out:
	spin_unlock_bh(&delta_lock);
}

static void delta_detach(struct delta_window *w)
{
	if (observing == w)
		WRITE_ONCE(observing, NULL);
}

static int delta_show(struct seq_file *s, void *unused)
{
	struct delta_window *w = s->private;
	unsigned int i, j;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	spin_lock_bh(&delta_lock);
	if (!w->sealed) {
		if (observing != w || time_after_eq(jiffies, w->expires)) {
			spin_unlock_bh(&delta_lock);
			return -ESTALE;
		}
		delta_detach(w);
		w->ms = ktime_to_ms(ktime_get()) - w->start;
		w->sealed = true;
	}
	spin_unlock_bh(&delta_lock);

	if (!w->reads)
		return -ENODATA;
	/* seq_file can repeat show() on buffer growth. The view is immutable. */
	seq_printf(s, "ppe-delta-v1 %llu %llu %llu %llu %llu %llu %llu\n",
		   w->ms, w->bytes, w->packets, w->skipped, w->missed,
		   w->reads, w->skipped_packets);
	for (i = 0; i < DELTA_BUCKETS; i++) {
		for (j = 0; j < DELTA_WAYS; j++) {
			struct flow_delta *r = &w->row[i][j];
			const struct nf_conntrack_tuple *t = &r->tuple;

			if (!t->src.l3num)
				continue;
			if (t->src.l3num == AF_INET)
				seq_printf(s, "%pI4 %pI4 ", &t->src.u3.ip, &t->dst.u3.ip);
			else
				seq_printf(s, "%pI6c %pI6c ", &t->src.u3.in6, &t->dst.u3.in6);
			seq_printf(s, "%u %u %u %u %llu %llu\n", ntohs(t->src.u.all),
				   ntohs(t->dst.u.all), t->dst.protonum, r->dir,
				   r->bytes, r->packets);
		}
	}
	return 0;
}

static int delta_open(struct inode *inode, struct file *file)
{
	struct delta_window *w;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (!hnat_account_enabled(inode->i_private))
		return -EOPNOTSUPP;
	w = kvzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return -ENOMEM;
	ret = single_open(file, delta_show, w);
	if (ret)
		goto free;
	spin_lock_bh(&delta_lock);
	if (observing && time_before(jiffies, observing->expires)) {
		spin_unlock_bh(&delta_lock);
		single_release(inode, file);
		ret = -EBUSY;
		goto free;
	}
	w->expires = jiffies + 5 * HZ;
	w->start = ktime_to_ms(ktime_get());
	WRITE_ONCE(observing, w);
	spin_unlock_bh(&delta_lock);
	return 0;
free:
	kvfree(w);
	return ret;
}

static int delta_release(struct inode *inode, struct file *file)
{
	struct seq_file *s = file->private_data;
	struct delta_window *w = s->private;

	spin_lock_bh(&delta_lock);
	delta_detach(w);
	spin_unlock_bh(&delta_lock);
	kvfree(w);
	return single_release(inode, file);
}

const struct file_operations hnat_delta_fops = {
	.owner = THIS_MODULE,
	.open = delta_open,
	.read = seq_read,
	.release = delta_release,
};
