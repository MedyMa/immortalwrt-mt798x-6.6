// SPDX-License-Identifier: GPL-2.0-only
/* Opt-in TOPS header classifier. No PCE, forwarding or DMA changes. */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/ktime.h>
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
#define MIRROR_MAGIC 0x52344d31U

static DEFINE_MUTEX(mirror_lock);
static struct proc_dir_entry *endpoint;
static bool running, fault, negotiated;
static u64 next_ns;
static u32 sequence;
static struct mailbox_dev mirror_core = MBOX_SEND_OFFLOAD_DEV(0, NET);

/* Only firmware explicitly reserving this page and command may opt in.
 * A timeout quarantines the page until a full firmware reload.
 */
void mtk_npu_mirror_online(bool reload)
{
	mutex_lock(&mirror_lock);
	/* Only a successful boot self-test can lift quarantine. */
	if (reload)
		negotiated = false;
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
	    ack.msg4 != (0x00030000U | MIRROR_PAGE))
		return -EPROTO;
	negotiated = true;
	return 0;
}

static int exchange(const struct dpdk_header *frames, u32 count, u32 *result)
{
	struct mailbox_msg ack = {};
	struct mailbox_msg req = { .msg1 = MIRROR_MAGIC, .msg2 = count };
	const u8 *bytes = (const u8 *)frames;
	u32 check;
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
	/* v3: the mailbox sequence alone cannot detect cached SRAM data.
	 * Match CX0's FNV-1a over the exact slots, including unused bytes.
	 * Compute outside the IRQ-disabled mailbox transaction.
	 */
	check = 2166136261U ^ sequence ^ count;
	for (i = 0; i < count * sizeof(*frames); i++)
		check = (check ^ bytes[i]) * 16777619U;

	/* Use the same 32-bit SRAM accesses as the TOPS image loader. */
	for (i = 0; i < count * sizeof(*frames); i += sizeof(u32)) {
		u32 word;

		memcpy(&word, bytes + i, sizeof(word));
		writel(word, npu.base + MIRROR_OFFSET + i);
	}
	wmb();
	ret = mbox_send_msg(&mirror_core, &req, &ack, reply);
	if (ret)
		return ret;
	if (ack.msg1 != ~MIRROR_MAGIC || ack.msg3 != sequence ||
	    ack.msg2 != (check ^ ack.msg4) ||
	    readl(npu.base + MIRROR_OFFSET + 4092) != MIRROR_COOKIE)
		return -EPROTO;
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
	u32 result;
	int ret = -EPROTO;

	mutex_lock(&mirror_lock);
	if (running || !mtk_npu_fw_mirror_capable() || npu.size < MIRROR_OFFSET + 4096)
		goto out;
	negotiated = false;
	ret = exchange(frames, ARRAY_SIZE(frames), &result);
	if (!ret && result != 0x04030201)
		ret = -EPROTO;
	if (!ret) {
		ret = exchange(replacement, ARRAY_SIZE(replacement), &result);
		if (!ret && result != (ARRAY_SIZE(replacement) << 8))
			ret = -EPROTO;
	}
	negotiated = false;
	fault = !!ret;
out:
	mutex_unlock(&mirror_lock);
	return ret;
}

static int classify(struct dpdk_batch *b)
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
	ret = exchange(b->frame, b->count, &result);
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

static long mirror_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *ptr = (void __user *)arg;
	struct dpdk_batch *b;
	unsigned int i;
	int ret = -EINVAL;

	if (cmd != DPDK_CLASSIFY && cmd != DPDK_CLASSIFY_VERIFIED)
		return -ENOTTY;
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	b = memdup_user(ptr, sizeof(*b));
	if (IS_ERR(b))
		return PTR_ERR(b);
	if (!b->count || b->count > DPDK_BATCH)
		goto out;
	for (i = 0; i < b->count; i++)
		if (b->frame[i].len > sizeof(b->frame[i].data) || b->frame[i].reserved)
			goto out;
	ret = classify(b);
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
	BUILD_BUG_ON(sizeof(struct dpdk_header) != 24);
	BUILD_BUG_ON(DPDK_BATCH != 128);
	BUILD_BUG_ON(sizeof(struct dpdk_batch) != 3080);
	endpoint = proc_create("mirror", 0600, npu_proc_root, &mirror_ops);
}

void mtk_npu_mirror_exit(void)
{
	proc_remove(endpoint);
	endpoint = NULL;
}
