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
	if (reload) {
		fault = false;
		negotiated = false;
	}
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
	    ack.msg4 != MIRROR_PAGE)
		return -EPROTO;
	negotiated = true;
	return 0;
}

static int classify(struct dpdk_batch *b)
{
	struct mailbox_msg ack = {};
	struct mailbox_msg req = { .msg1 = MIRROR_MAGIC, .msg2 = b->count };
	unsigned int i;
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
	if (readl(npu.base + MIRROR_OFFSET + 4092) != MIRROR_COOKIE) {
		ret = -EPROTO;
		goto quarantine;
	}
	if (!negotiated) {
		ret = negotiate();
		if (ret)
			goto quarantine;
	}
	req.msg3 = ++sequence;
	/* Use the same 32-bit SRAM accesses as the TOPS image loader. */
	for (i = 0; i < b->count * sizeof(b->frame[0]); i += sizeof(u32)) {
		u32 word;

		memcpy(&word, (const u8 *)b->frame + i, sizeof(word));
		writel(word, npu.base + MIRROR_OFFSET + i);
	}
	wmb();
	ret = mbox_send_msg(&mirror_core, &req, &ack, reply);
	if (ret || ack.msg1 != ~MIRROR_MAGIC || ack.msg2 != b->count ||
	    ack.msg3 != sequence) {
		ret = ret ?: -EPROTO;
		goto quarantine;
	}
	b->ipv4 = ack.msg4;
	b->ipv6 = ack.msg4 >> 8;
	b->arp = ack.msg4 >> 16;
	b->tagged = ack.msg4 >> 24;
	if (b->ipv4 + b->ipv6 + b->arp > b->count || b->tagged > b->count) {
		ret = -EPROTO;
		goto quarantine;
	}
	goto out;
quarantine:
	fault = true;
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

	if (cmd != DPDK_CLASSIFY)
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
	BUILD_BUG_ON(sizeof(struct dpdk_batch) != 3080);
	endpoint = proc_create("mirror", 0600, npu_proc_root, &mirror_ops);
}

void mtk_npu_mirror_exit(void)
{
	proc_remove(endpoint);
	endpoint = NULL;
}
