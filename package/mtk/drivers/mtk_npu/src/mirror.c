// SPDX-License-Identifier: GPL-2.0-only
/* Opt-in TOPS header classifier. No PCE, forwarding or DMA changes. */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/ktime.h>
#include <linux/in.h>
#include <linux/math64.h>
#include <linux/seq_file.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "npu/internal.h"
#include "npu/mbox.h"
#include "npu/mcu.h"
#include "npu/mirror.h"
#include "npu/procfs.h"
#include "npu/mirror-abi.h"

#define MIRROR_PAGE 0xd000U
#define MIRROR_OFFSET (CLUST_L2SRAM_COM + MIRROR_PAGE)
#define MIRROR_COOKIE 0x52345031U
#define FLOW_TAG 0x35464c57U
#define MIRROR_MAGIC 0x52344d31U

static DEFINE_MUTEX(mirror_lock);
static struct proc_dir_entry *endpoint;
static struct proc_dir_entry *load_endpoint;
static bool running, fault, negotiated;
static u64 next_ns;
static u32 sequence;
static struct mailbox_dev mirror_core = MBOX_SEND_OFFLOAD_DEV(0, NET);

/* CX0 CCOUNT advances at the offload clock. Keep a rolling window
 * independent of proc reader frequency and longer than a slow sample gap.
 * Slots are dated, so stopping the sampler needs no timer or cleanup work.
 */
#define SLOT_NS (NSEC_PER_SEC / 4)
#define LOAD_SLOTS 24
struct cycle_slot {
	u64 slot;
	u64 cycles;
};

struct mirror_load {
	u64 cycles;
	u64 busy_ns;
	u64 window_ns;
	u32 milli;
};

static struct cycle_slot slots[LOAD_SLOTS];
static u64 started_ns;
static u32 clock_hz;

static void record_cycles(u32 elapsed)
{
	u64 slot = div_u64(ktime_get_ns(), SLOT_NS);
	struct cycle_slot *s = &slots[slot % LOAD_SLOTS];

	if (s->slot != slot) {
		s->slot = slot;
		s->cycles = 0;
	}
	s->cycles += elapsed;
}

static struct mirror_load recent_load(void)
{
	struct mirror_load load = {};
	u64 now = ktime_get_ns(), slot = div_u64(now, SLOT_NS);
	u64 first = slot >= LOAD_SLOTS ? slot - LOAD_SLOTS + 1 : 0;
	u64 start = max_t(u64, started_ns, first * SLOT_NS);
	unsigned int i;

	lockdep_assert_held(&mirror_lock);
	if (!running || fault || now <= start)
		return load;
	load.window_ns = now - start;
	for (i = 0; i < LOAD_SLOTS; i++)
		if (slots[i].slot >= first && slots[i].slot <= slot)
			load.cycles += slots[i].cycles;

	if (load.cycles && clock_hz) {
		load.busy_ns = mul_u64_u32_div(load.cycles, NSEC_PER_SEC, clock_hz);
		load.milli = clamp_t(u64, div64_u64(load.busy_ns * 100000,
						    load.window_ns), 1, 100000);
	}
	return load;
}

int mtk_npu_mirror_milli(void)
{
	struct mirror_load load;
	int milli;

	mutex_lock(&mirror_lock);
	load = recent_load();
	/* An unclocked batch is missing data until it ages out. Stock
	 * firmware has no batches and continues to use raw TRM alone.
	 */
	milli = load.cycles && !clock_hz ? -ENODATA : (int)load.milli;
	mutex_unlock(&mirror_lock);
	return milli;
}

static int load_show(struct seq_file *s, void *unused)
{
	struct mirror_load load;
	u32 hz;

	mutex_lock(&mirror_lock);
	load = recent_load();
	hz = clock_hz;
	mutex_unlock(&mirror_lock);
	if (!hz || !load.window_ns)
		return -ENODATA;
	seq_printf(s, "clock_hz=%u cycles=%llu busy_ns=%llu window_ns=%llu core0_milli=%u\n",
		   hz, load.cycles, load.busy_ns, load.window_ns, load.milli);
	return 0;
}

/* Only firmware explicitly reserving this page and command may opt in.
 * A timeout quarantines the page until a full firmware reload.
 */
void mtk_npu_mirror_online(bool reload, unsigned long hz)
{
	mutex_lock(&mirror_lock);
	/* Only a successful boot self-test can lift quarantine. */
	if (reload)
		negotiated = false;
	memset(slots, 0, sizeof(slots));
	started_ns = ktime_get_ns();
	clock_hz = mtk_npu_fw_mirror_capable() && hz <= U32_MAX ? hz : 0;
	running = true;
	mutex_unlock(&mirror_lock);
}

void mtk_npu_mirror_offline(void)
{
	mutex_lock(&mirror_lock);
	running = false;
	negotiated = false;
	mutex_unlock(&mirror_lock);
}

static bool available(void)
{
	return running && !fault && mtk_npu_is_ready() && mtk_npu_mcu_alive() &&
	       mtk_npu_fw_mirror_capable() && npu.size >= MIRROR_OFFSET + 4096;
}

static int mirror_open(struct inode *inode, struct file *file)
{
	bool ready;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	mutex_lock(&mirror_lock);
	ready = available();
	mutex_unlock(&mirror_lock);
	return ready ? nonseekable_open(inode, file) : -EOPNOTSUPP;
}

static void reply(void *priv, struct mailbox_msg *msg)
{
	*(struct mailbox_msg *)priv = *msg;
}

/* Never write a frame before checking both the loaded page and live CX0.
 * A count-zero probe only uses mailbox registers, even on an ABI mismatch.
 */
static int negotiate(void)
{
	struct mailbox_msg ack = {};
	struct mailbox_msg req = {
		.msg1 = MIRROR_MAGIC, .msg3 = ++sequence, .msg4 = MIRROR_COOKIE,
	};
	int ret;

	ret = mbox_send_msg(&mirror_core, &req, &ack, reply);
	if (ret)
		return ret;
	if (ack.msg1 != ~MIRROR_MAGIC || ack.msg2 || ack.msg3 != sequence ||
	    ack.msg4 != (0x00050000U | MIRROR_PAGE))
		return -EPROTO;
	negotiated = true;
	return 0;
}

static int exchange(const void *frames, u32 count, u32 *result, bool flow)
{
	struct mailbox_msg ack = {};
	struct mailbox_msg req = { .msg1 = MIRROR_MAGIC, .msg2 = count };
	const u8 *bytes = frames;
	u32 size = flow ? sizeof_field(struct dpdk_flow_batch, rule) +
			  count * sizeof(struct dpdk_tuple) :
			  count * sizeof(struct dpdk_header);
	u32 check, elapsed;
	unsigned int i;
	int ret;

	lockdep_assert_held(&mirror_lock);
	if (readl(npu.base + MIRROR_OFFSET + 4092) != MIRROR_COOKIE)
		return -EPROTO;
	if (!negotiated) {
		ret = negotiate();
		if (ret)
			return ret;
		if (readl(npu.base + MIRROR_OFFSET + 4092) != MIRROR_COOKIE)
			return -EPROTO;
	}
	req.msg3 = ++sequence;
	/* v5: the mailbox sequence alone cannot detect cached SRAM data.
	 * Match CX0's FNV-1a over the exact slots, including unused bytes.
	 * Compute outside the IRQ-disabled mailbox transaction.
	 */
	req.msg4 = flow ? FLOW_TAG : 0;
	check = 2166136261U ^ sequence ^ count ^ req.msg4;
	for (i = 0; i < size; i++)
		check = (check ^ bytes[i]) * 16777619U;

	/* Use the same 32-bit SRAM accesses as the TOPS image loader. */
	for (i = 0; i < size; i += sizeof(u32)) {
		u32 word;

		memcpy(&word, bytes + i, sizeof(word));
		writel(word, npu.base + MIRROR_OFFSET + i);
	}
	wmb();
	ret = mbox_send_msg(&mirror_core, &req, &ack, reply);
	if (ret)
		return ret;
	/* The sequence and FNV receipt cover both the result and the
	 * CCOUNT delta. Reject zero and durations beyond the 2 ms mailbox
	 * timeout (allow one extra millisecond for clock granularity).
	 */
	elapsed = ack.msg1 ^ ~MIRROR_MAGIC;
	if (!elapsed || (clock_hz && elapsed > 3 * (clock_hz / 1000)) ||
	    ack.msg3 != sequence ||
	    ack.msg2 != (((check ^ elapsed) * 16777619U) ^ ack.msg4) ||
	    readl(npu.base + MIRROR_OFFSET + 4092) != MIRROR_COOKIE)
		return -EPROTO;
	if (running)
		record_cycles(elapsed);
	*result = ack.msg4;
	return 0;
}

/* Run after all INIT replies, before publishing success or enabling traffic.
 * Distinct counters verify byte order, VLAN traversal and short-frame handling.
 */
int mtk_npu_mirror_selftest(void)
{
	static const struct dpdk_header frames[] = {
		{ 14, { [12] = 0x08, 0x00 } },
		{ 14, { [12] = 0x86, 0xdd } },
		{ 14, { [12] = 0x08, 0x06 } },
		{ 18, { [12] = 0x81, 0x00, [16] = 0x08, 0x06 } },
		{ 18, { [12] = 0x81, 0x00, [16] = 0x08, 0x06 } },
		{ 22, { [12] = 0x88, 0xa8, [16] = 0x81, 0x00, [20] = 0x86, 0xdd } },
		{ 14, { [12] = 0x81, 0x00 } },
		{ 13, { [12] = 0x08 } },
	};
	/* Reuse the same slots with different contents to detect stale lines. */
	static const struct dpdk_header replacement[ARRAY_SIZE(frames)] = {
		[0 ... ARRAY_SIZE(frames) - 1] = { 14, { [12] = 0x86, 0xdd } },
	};
	static const struct dpdk_flow_batch probe = {
		.rule = {
			{ .family = 4, .bits = 9, .dst = { 10, 128 }, .proto = 6,
			  .first = { 1, 187 }, .last = { 1, 187 } },
			{ .family = 6, .bits = 64, .dst = { 0x20, 1 }, .proto = 17,
			  .first = { 0, 53 }, .last = { 0, 53 } },
		},
		.tuple = {
			{ .family = 4, .proto = 6, .dst = { 10, 129 }, .dport = { 1, 187 } },
			{ .family = 6, .proto = 17, .dst = { 0x20, 1 }, .dport = { 0, 53 } },
			{ .family = 4, .proto = 6, .dst = { 10, 127 }, .dport = { 1, 187 } },
		},
	};
	u32 result;
	int ret = -EPROTO;

	mutex_lock(&mirror_lock);
	if (running || !mtk_npu_fw_mirror_capable() || npu.size < MIRROR_OFFSET + 4096)
		goto out;
	negotiated = false;
	ret = exchange(frames, ARRAY_SIZE(frames), &result, false);
	if (!ret && result != 0x04030201)
		ret = -EPROTO;
	if (!ret) {
		ret = exchange(replacement, ARRAY_SIZE(replacement), &result, false);
		if (!ret && result != (ARRAY_SIZE(replacement) << 8))
			ret = -EPROTO;
	}
	if (!ret) {
		ret = exchange((const u8 *)&probe + offsetof(struct dpdk_flow_batch, rule), 3, &result, true);
		if (!ret && result != 0x021)
			ret = -EPROTO;
	}
	negotiated = false;
	fault = !!ret;
out:
	mutex_unlock(&mirror_lock);
	return ret;
}

static int classify(struct dpdk_batch *b, struct dpdk_flow_batch *f)
{
	u32 result;
	u64 now;
	int ret;

	if (!mutex_trylock(&mirror_lock))
		return -EAGAIN;
	if (!available()) {
		ret = -EHOSTDOWN;
		goto out;
	}
	now = ktime_get_ns();
	if (now < next_ns) {
		ret = -EAGAIN;
		goto out;
	}
	/* Bound mailbox traffic even if several clients sample concurrently. */
	next_ns = now + 4 * NSEC_PER_MSEC;
	if (f) {
		unsigned int i;

		ret = exchange((const u8 *)f + offsetof(struct dpdk_flow_batch, rule),
			       f->count, &result, true);
		if (ret)
			goto quarantine;
		for (i = 0; i < DPDK_FLOWS; i++) {
			u32 id = (result >> (4 * i)) & 15;

			if (id > DPDK_RULES || (id && (i >= f->count || !f->rule[id-1].family))) {
				ret = -EPROTO;
				goto quarantine;
			}
		}
		f->result = result;
		goto out;
	}
	ret = exchange(b->frame, b->count, &result, false);
	if (ret)
		goto quarantine;
	b->ipv4 = result;
	b->ipv6 = result >> 8;
	b->arp = result >> 16;
	b->tagged = result >> 24;
	if (b->ipv4 + b->ipv6 + b->arp > b->count || b->tagged > b->count) {
		ret = -EPROTO;
		goto quarantine;
	}
	goto out;
quarantine:
	fault = true;
	negotiated = false;
	pr_warn("mtk-npu: mirror disabled until firmware reload (%d)\n", ret);
out:
	mutex_unlock(&mirror_lock);
	return ret;
}

static long flow_ioctl(void __user *ptr)
{
	struct dpdk_flow_batch f;
	unsigned int i;
	int ret;

	if (copy_from_user(&f, ptr, sizeof(f)))
		return -EFAULT;
	if (!f.count || f.count > DPDK_FLOWS)
		return -EINVAL;
	for (i = 0; i < DPDK_RULES; i++) {
		const struct dpdk_rule *r = &f.rule[i];

		if ((r->family && r->family != 4 && r->family != 6) ||
		    r->bits > (r->family == 4 ? 32 : 128) || r->pad ||
		    (r->proto && r->proto != IPPROTO_TCP && r->proto != IPPROTO_UDP) ||
		    memcmp(r->first, r->last, 2) > 0)
			return -EINVAL;
	}
	for (i = 0; i < f.count; i++) {
		const struct dpdk_tuple *t = &f.tuple[i];

		if ((t->family != 4 && t->family != 6) ||
		    (t->proto != IPPROTO_TCP && t->proto != IPPROTO_UDP) ||
		    t->pad[0] || t->pad[1])
			return -EINVAL;
	}
	ret = classify(NULL, &f);
	if (!ret && copy_to_user(ptr, &f, offsetof(struct dpdk_flow_batch, rule)))
		ret = -EFAULT;
	return ret;
}

static long mirror_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *ptr = (void __user *)arg;
	struct dpdk_batch *b;
	unsigned int i;
	int ret = -EINVAL;

	if (cmd != DPDK_CLASSIFY && cmd != DPDK_CLASSIFY_VERIFIED && cmd != DPDK_FLOW_CLASSIFY)
		return -ENOTTY;
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (cmd == DPDK_FLOW_CLASSIFY)
		return flow_ioctl(ptr);
	b = memdup_user(ptr, sizeof(*b));
	if (IS_ERR(b))
		return PTR_ERR(b);
	if (!b->count || b->count > DPDK_BATCH)
		goto out;
	for (i = 0; i < b->count; i++)
		if (b->frame[i].len > sizeof(b->frame[i].data) || b->frame[i].reserved)
			goto out;
	ret = classify(b, NULL);
	if (!ret && copy_to_user(ptr, b, offsetof(struct dpdk_batch, frame)))
		ret = -EFAULT;
out:
	kfree_sensitive(b);
	return ret;
}

static const struct proc_ops mirror_ops = {
	.proc_open = mirror_open,
	.proc_ioctl = mirror_ioctl,
#ifdef CONFIG_COMPAT
	.proc_compat_ioctl = compat_ptr_ioctl,
#endif
};

void mtk_npu_mirror_init(void)
{
	BUILD_BUG_ON(MIRROR_PAGE + 4096 > L2SRAM_COM_LEN);
	BUILD_BUG_ON(sizeof(struct dpdk_rule) != 24 || sizeof(struct dpdk_tuple) != 40);
	BUILD_BUG_ON(offsetof(struct dpdk_tuple, dst) != 22);
	BUILD_BUG_ON(sizeof(struct dpdk_flow_batch) != 520);
	BUILD_BUG_ON(offsetof(struct dpdk_flow_batch, tuple) != 8 + 8 * 24);
	/* CX0 scratch starts at offset 3072 and never shares the cookie line. */
	BUILD_BUG_ON(sizeof_field(struct dpdk_batch, frame) != 3072);
	BUILD_BUG_ON(3072 + 8 * 24 + 40 > 4096 - 128);
	BUILD_BUG_ON(sizeof(struct dpdk_header) != 24);
	BUILD_BUG_ON(DPDK_BATCH != 128);
	BUILD_BUG_ON(sizeof(struct dpdk_batch) != 3080);
	endpoint = proc_create("mirror", 0600, npu_proc_root, &mirror_ops);
	load_endpoint = proc_create_single("mirror-load", 0444, npu_proc_root, load_show);
}

void mtk_npu_mirror_exit(void)
{
	proc_remove(load_endpoint);
	load_endpoint = NULL;
	proc_remove(endpoint);
	endpoint = NULL;
}
