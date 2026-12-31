// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2025 MediaTek Inc. All Rights Reserved.
 *
 * Author: Ren-Ting Wang <ren-ting.wang@mediatek.com>
 */

#include <linux/io.h>
#include <linux/of.h>
#include <linux/err.h>
#include <linux/ktime.h>
#include <linux/device.h>
#include <linux/delay.h>
#include <linux/spinlock.h>
#include <linux/interrupt.h>
#include <linux/of_address.h>
#include <linux/platform_device.h>
#include <linux/version.h>
#include <linux/seq_file.h>
#include <linux/math64.h>

#include "npu/mcu.h"
#include "npu/mbox.h"
#include "npu/internal.h"

#define MBOX_SEND_TIMEOUT		(2000)

struct mailbox_reg {
	u32 cmd_set_reg;
	u32 cmd_clr_reg;
	u32 msg_reg;
};

struct mailbox_core {
	struct list_head mdev_list;
	u32 registered_cmd;
	spinlock_t lock;
};

struct mailbox_hw {
	int irq;
	bool irq_enabled;
	struct mailbox_core core[MBOX_ACT_MAX][CORE_MAX];
};

static struct mailbox_hw mbox;

static inline void mbox_write(u32 reg, u32 val)
{
	writel(val, npu.base + reg);
}

static inline void mbox_set(u32 reg, u32 mask)
{
	setbits(npu.base + reg, mask);
}

static inline void mbox_clr(u32 reg, u32 mask)
{
	clrbits(npu.base + reg, mask);
}

static inline void mbox_rmw(u32 reg, u32 mask, u32 val)
{
	clrsetbits(npu.base + reg, mask, val);
}

static inline u32 mbox_read(u32 reg)
{
	return readl(npu.base + reg);
}

static inline void mbox_fill_msg(enum mbox_msg_cnt cnt, struct mailbox_msg *msg,
				 struct mailbox_reg *mbox_reg)
{
	if (cnt == MBOX_RET_MSG4)
		goto send_msg4;
	else if (cnt == MBOX_RET_MSG3)
		goto send_msg3;
	else if (cnt == MBOX_RET_MSG2)
		goto send_msg2;
	else if (cnt == MBOX_RET_MSG1)
		goto send_msg1;
	else
		return;

send_msg4:
	mbox_write(mbox_reg->msg_reg + 0x10, msg->msg4);
send_msg3:
	mbox_write(mbox_reg->msg_reg + 0xC, msg->msg3);
send_msg2:
	mbox_write(mbox_reg->msg_reg + 0x8, msg->msg2);
send_msg1:
	mbox_write(mbox_reg->msg_reg + 0x4, msg->msg1);
}

static inline void mbox_clear_msg(enum mbox_msg_cnt cnt,
				  struct mailbox_reg *mbox_reg)
{
	if (cnt == MBOX_NO_RET_MSG)
		goto clear_msg4;
	else if (cnt == MBOX_RET_MSG1)
		goto clear_msg3;
	else if (cnt == MBOX_RET_MSG2)
		goto clear_msg2;
	else if (cnt == MBOX_RET_MSG3)
		goto clear_msg1;
	else
		return;

clear_msg4:
	mbox_write(mbox_reg->msg_reg + 0x4, 0);
clear_msg3:
	mbox_write(mbox_reg->msg_reg + 0x8, 0);
clear_msg2:
	mbox_write(mbox_reg->msg_reg + 0xC, 0);
clear_msg1:
	mbox_write(mbox_reg->msg_reg + 0x10, 0);
}

static void exec_mbox_handler(enum core_id core, struct mailbox_reg *mbox_reg)
{
	struct mailbox_core *mcore = &mbox.core[MBOX_RECV][core];
	struct mailbox_dev *mdev = NULL;
	struct mailbox_msg msg = {0};
	enum mbox_msg_cnt ret = 0;
	u32 cmd_id = 0;
	unsigned long flags;

	spin_lock_irqsave(&mcore->lock, flags);
	cmd_id = mbox_read(mbox_reg->msg_reg);

	list_for_each_entry(mdev, &mcore->mdev_list, list) {
		if (mdev->cmd_id == cmd_id) {
			if (!mdev->mbox_handler)
				goto out;

			/* setup msg for handler */
			msg.msg1 = mbox_read(mbox_reg->msg_reg + 0x4);
			msg.msg2 = mbox_read(mbox_reg->msg_reg + 0x8);
			msg.msg3 = mbox_read(mbox_reg->msg_reg + 0xC);
			msg.msg4 = mbox_read(mbox_reg->msg_reg + 0x10);

			ret = mdev->mbox_handler(mdev, &msg);

			mbox_fill_msg(ret, &msg, mbox_reg);

			break;
		}
	}
out:
	mbox_write(mbox_reg->msg_reg, 0);
	mbox_clear_msg(ret, mbox_reg);

	/* clear cmd */
	mbox_write(mbox_reg->cmd_clr_reg, 0xFFFFFFFF);
	spin_unlock_irqrestore(&mcore->lock, flags);
}

static irqreturn_t mtk_npu_mbox_handler(int irq, void *dev_id)
{
	struct mailbox_reg mreg = {0};
	u32 cluster_reg = 0;
	u32 top_reg = 0;

	top_reg = mbox_read(NPU_TOP_AP_SLOT);
	cluster_reg = mbox_read(NPU_CLUST0_AP_SLOT);

	if (top_reg & MBOX_TOP_MBOX_FROM_CM) {
		mreg.cmd_set_reg = NPU_TOP_CM_TO_AP_CMD_SET;
		mreg.cmd_clr_reg = NPU_TOP_CM_TO_AP_CMD_CLR;
		mreg.msg_reg = NPU_TOP_CM_TO_AP_MSG_N(0);
		exec_mbox_handler(CORE_MGMT, &mreg);
	}
	if (cluster_reg & MBOX_CLUST0_MBOX_FROM_C0) {
		mreg.cmd_set_reg = NPU_CLUST0_CX_TO_AP_CMD_SET(0);
		mreg.cmd_clr_reg = NPU_CLUST0_CX_TO_AP_CMD_CLR(0);
		mreg.msg_reg = NPU_CLUST0_CX_TO_AP_MSG_N(0, 0);
		exec_mbox_handler(CORE_OFFLOAD_0, &mreg);
	}
	if (cluster_reg & MBOX_CLUST0_MBOX_FROM_C1) {
		mreg.cmd_set_reg = NPU_CLUST0_CX_TO_AP_CMD_SET(1);
		mreg.cmd_clr_reg = NPU_CLUST0_CX_TO_AP_CMD_CLR(1);
		mreg.msg_reg = NPU_CLUST0_CX_TO_AP_MSG_N(1, 0);
		exec_mbox_handler(CORE_OFFLOAD_1, &mreg);
	}
	if (cluster_reg & MBOX_CLUST0_MBOX_FROM_C2) {
		mreg.cmd_set_reg = NPU_CLUST0_CX_TO_AP_CMD_SET(2);
		mreg.cmd_clr_reg = NPU_CLUST0_CX_TO_AP_CMD_CLR(2);
		mreg.msg_reg = NPU_CLUST0_CX_TO_AP_MSG_N(2, 0);
		exec_mbox_handler(CORE_OFFLOAD_2, &mreg);
	}
	if (cluster_reg & MBOX_CLUST0_MBOX_FROM_C3) {
		mreg.cmd_set_reg = NPU_CLUST0_CX_TO_AP_CMD_SET(3);
		mreg.cmd_clr_reg = NPU_CLUST0_CX_TO_AP_CMD_CLR(3);
		mreg.msg_reg = NPU_CLUST0_CX_TO_AP_MSG_N(3, 0);
		exec_mbox_handler(CORE_OFFLOAD_3, &mreg);
	}

	return IRQ_HANDLED;
}

static int mbox_get_send_reg(struct mailbox_dev *mdev,
			     struct mailbox_reg *mbox_reg)
{
	if (!mdev || mdev->cmd_id >= 32) {
		NPU_NOTICE("invalid mailbox device or command\n");
		return -EINVAL;
	}

	if (mdev->core == CORE_MGMT) {
		mbox_reg->cmd_set_reg = NPU_TOP_AP_TO_CM_CMD_SET;
		mbox_reg->cmd_clr_reg = NPU_TOP_AP_TO_CM_CMD_CLR;
		mbox_reg->msg_reg = NPU_TOP_AP_TO_CM_MSG_N(0);
	} else if (mdev->core == CORE_OFFLOAD_0) {
		mbox_reg->cmd_set_reg = NPU_CLUST0_AP_TO_CX_CMD_SET(0);
		mbox_reg->cmd_clr_reg = NPU_CLUST0_AP_TO_CX_CMD_CLR(0);
		mbox_reg->msg_reg = NPU_CLUST0_AP_TO_CX_MSG_N(0, 0);
	} else if (mdev->core == CORE_OFFLOAD_1) {
		mbox_reg->cmd_set_reg = NPU_CLUST0_AP_TO_CX_CMD_SET(1);
		mbox_reg->cmd_clr_reg = NPU_CLUST0_AP_TO_CX_CMD_CLR(1);
		mbox_reg->msg_reg = NPU_CLUST0_AP_TO_CX_MSG_N(1, 0);
	} else if (mdev->core == CORE_OFFLOAD_2) {
		mbox_reg->cmd_set_reg = NPU_CLUST0_AP_TO_CX_CMD_SET(2);
		mbox_reg->cmd_clr_reg = NPU_CLUST0_AP_TO_CX_CMD_CLR(2);
		mbox_reg->msg_reg = NPU_CLUST0_AP_TO_CX_MSG_N(2, 0);
	} else if (mdev->core == CORE_OFFLOAD_3) {
		mbox_reg->cmd_set_reg = NPU_CLUST0_AP_TO_CX_CMD_SET(3);
		mbox_reg->cmd_clr_reg = NPU_CLUST0_AP_TO_CX_CMD_CLR(3);
		mbox_reg->msg_reg = NPU_CLUST0_AP_TO_CX_MSG_N(3, 0);
	} else {
		NPU_NOTICE("invalid mdev->core: %u\n", mdev->core);
		return -EINVAL;
	}

	return 0;
}

static void mbox_post_send(u32 msg_reg, struct mailbox_msg *msg,
			   void *priv,
			   mbox_ret_func_t ret_handler)
{
	if (!ret_handler)
		goto out;

	msg->msg1 = mbox_read(msg_reg + 0x4);
	msg->msg2 = mbox_read(msg_reg + 0x8);
	msg->msg3 = mbox_read(msg_reg + 0xC);
	msg->msg4 = mbox_read(msg_reg + 0x10);

	ret_handler(priv, msg);

out:
	mbox_write(msg_reg, 0);
	mbox_write(msg_reg + 0x4, 0);
	mbox_write(msg_reg + 0x8, 0);
	mbox_write(msg_reg + 0xC, 0);
	mbox_write(msg_reg + 0x10, 0);
}


/* Passive transport history. Command clearing is an ACK, never a heartbeat. */
struct npu_mail_health {
	u64 attempts, submitted, acknowledged, timeouts, errors;
	u64 last_send_ms, last_ack_ms, last_timeout_ms, last_finish_ns;
	u32 last_command, last_argument;
	int last_error;
};
static DEFINE_SPINLOCK(mail_health_lock);
static struct npu_mail_health mail_health[CORE_NPU_NUM];

static void mbox_health_record(struct mailbox_dev *dev, u32 argument,
			       u64 started_ms, u64 finished_ns, int error, bool wait)
{
	struct npu_mail_health *h;
	unsigned long flags;
	u64 now = div_u64(finished_ns, NSEC_PER_MSEC);

	if (!dev || (unsigned int)dev->core >= CORE_NPU_NUM)
		return;
	spin_lock_irqsave(&mail_health_lock, flags);
	h = &mail_health[dev->core];
	h->attempts++;
	if (!error) {
		h->submitted++;
		if (wait) {
			h->acknowledged++;
			h->last_ack_ms = max(h->last_ack_ms, now);
		}
	} else {
		h->errors++;
		if (error == -ETIMEDOUT) {
			h->timeouts++;
			h->last_timeout_ms = max(h->last_timeout_ms, now);
		}
	}
	if (finished_ns >= h->last_finish_ns) {
		h->last_finish_ns = finished_ns;
		h->last_send_ms = started_ms;
		h->last_command = dev->cmd_id;
		h->last_argument = argument;
		h->last_error = error;
	}
	spin_unlock_irqrestore(&mail_health_lock, flags);
}

void mtk_npu_mbox_health_show(struct seq_file *s)
{
	struct npu_mail_health h;
	unsigned long flags;
	u32 core;

	seq_printf(s, "{\"schema\":1,\"source\":\"host_mailbox_transport\","
		   "\"heartbeat_available\":false,\"sampled_ms\":\"%llu\",\"cores\":[",
		   (u64)ktime_to_ms(ktime_get()));
	for (core = 0; core < CORE_NPU_NUM; core++) {
		spin_lock_irqsave(&mail_health_lock, flags);
		h = mail_health[core];
		spin_unlock_irqrestore(&mail_health_lock, flags);
		seq_printf(s, "%s{\"core\":%u,\"attempts\":\"%llu\",\"submitted\":\"%llu\","
			   "\"acknowledged\":\"%llu\",\"timeouts\":\"%llu\",\"errors\":\"%llu\","
			   "\"last_send_ms\":\"%llu\",\"last_ack_ms\":\"%llu\","
			   "\"last_timeout_ms\":\"%llu\",\"last_command\":%u,"
			   "\"last_argument\":%u,\"last_error\":%d}",
			   core ? "," : "", core, h.attempts, h.submitted, h.acknowledged,
			   h.timeouts, h.errors, h.last_send_ms, h.last_ack_ms,
			   h.last_timeout_ms, h.last_command, h.last_argument, h.last_error);
	}
	seq_puts(s, "]}\n");
}

static inline bool mbox_send_msg_chk_timeout(ktime_t start)
{
	return ktime_to_us(ktime_sub(ktime_get(), start)) > MBOX_SEND_TIMEOUT;
}

static inline int __mbox_send_msg_no_wait_irq(struct mailbox_dev *mdev,
					      struct mailbox_msg *msg,
					      struct mailbox_reg *mbox_reg)
{
	ktime_t start;

	if (!mdev || !msg || !mbox_reg) {
		NPU_NOTICE("missing some necessary parameters!\n");
		return -EPERM;
	}

	if (!READ_ONCE(mbox.irq_enabled))
		return -EHOSTDOWN;
	start = ktime_get();

	/* wait for all cmd cleared */
	while (mbox_read(mbox_reg->cmd_set_reg)) {
		/* A stuck firmware command must not spin forever with IRQs off.
		 * Leave the pending command and response untouched on timeout.
		 */
		if (mbox_send_msg_chk_timeout(start))
			return -ETIMEDOUT;
		cpu_relax();
	}

	/* write msg */
	mbox_write(mbox_reg->msg_reg, mdev->cmd_id);
	mbox_write(mbox_reg->msg_reg + 0x4, msg->msg1);
	mbox_write(mbox_reg->msg_reg + 0x8, msg->msg2);
	mbox_write(mbox_reg->msg_reg + 0xC, msg->msg3);
	mbox_write(mbox_reg->msg_reg + 0x10, msg->msg4);

	/* write cmd */
	mbox_write(mbox_reg->cmd_set_reg, BIT(mdev->cmd_id));

	return 0;
}

int mbox_send_msg_no_wait_irq(struct mailbox_dev *mdev, struct mailbox_msg *msg)
{
	/* The send lock is private to this file. IRQ callers also need it to
	 * serialize shared registers and participate in power-off rundown.
	 */
	return mbox_send_msg_no_wait(mdev, msg);
}

EXPORT_SYMBOL(mbox_send_msg_no_wait_irq);

int mbox_send_msg_no_wait(struct mailbox_dev *mdev, struct mailbox_msg *msg)
{
	struct mailbox_reg mbox_reg = {0};
	unsigned long flag = 0;
	int ret = 0;
	u64 started_ms = ktime_to_ms(ktime_get());
	u64 finished_ns = 0;
	u32 argument = msg ? msg->msg1 : 0;

	ret = mbox_get_send_reg(mdev, &mbox_reg);
	if (ret)
		goto record;

	spin_lock_irqsave(&mbox.core[MBOX_SEND][mdev->core].lock, flag);

	/* send cmd + msg */
	ret = __mbox_send_msg_no_wait_irq(mdev, msg, &mbox_reg);

	finished_ns = ktime_get_ns();
	spin_unlock_irqrestore(&mbox.core[MBOX_SEND][mdev->core].lock, flag);

record:
	if (!finished_ns)
		finished_ns = ktime_get_ns();
	mbox_health_record(mdev, argument, started_ms, finished_ns, ret, false);

	return ret;
}
EXPORT_SYMBOL(mbox_send_msg_no_wait);

/* Sleepable transport fence for an already submitted broadcast. A later
 * sender must observe an empty slot before reusing it. A busy bit from
 * a newer command can only delay completion of this check.
 * All cores share one deadline. Never acknowledge or erase a command.
 */
int mtk_npu_mbox_wait_sent(struct mailbox_dev * const *sent, u32 count)
{
	ktime_t deadline = ktime_add_us(ktime_get(), MBOX_SEND_TIMEOUT);
	u32 i;

	if (!sent || count > CORE_NPU_NUM)
		return -EINVAL;

	might_sleep();
	for (i = 0; i < count; i++) {
		struct mailbox_dev *mdev = sent[i];
		struct mailbox_reg reg;
		struct mailbox_core *core;
		unsigned long flags;
		int ret;

		ret = mbox_get_send_reg(mdev, &reg);
		if (ret)
			return ret;
		core = &mbox.core[MBOX_SEND][mdev->core];
		for (;;) {
			/* Share the power-off rundown lock for one read only.
			 * Do not spin behind a synchronous mailbox transaction.
			 */
			if (spin_trylock_irqsave(&core->lock, flags)) {
				if (!READ_ONCE(mbox.irq_enabled))
					ret = -EHOSTDOWN;
				else if (mbox_read(reg.cmd_set_reg) & BIT(mdev->cmd_id))
					ret = -EAGAIN;
				else
					ret = 0;
				spin_unlock_irqrestore(&core->lock, flags);
				if (!ret)
					break;
				if (ret != -EAGAIN)
					return ret;
			}
			/* Sample once after a delayed wakeup before declaring
			 * timeout. Never sleep again past the shared deadline.
			 */
			if (ktime_compare(ktime_get(), deadline) >= 0)
				return -ETIMEDOUT;
			usleep_range(10, 30);
		}
	}
	return 0;
}

int mbox_send_msg(struct mailbox_dev *mdev, struct mailbox_msg *msg, void *priv,
		  mbox_ret_func_t ret_handler)
{
	struct mailbox_reg mbox_reg = {0};
	unsigned long flag = 0;
	ktime_t start;
	int ret = 0;
	u64 started_ms = ktime_to_ms(ktime_get());
	u64 finished_ns = 0;
	u32 argument = msg ? msg->msg1 : 0;

	ret = mbox_get_send_reg(mdev, &mbox_reg);
	if (ret)
		goto record;

	spin_lock_irqsave(&mbox.core[MBOX_SEND][mdev->core].lock, flag);

	/* send cmd + msg */
	ret = __mbox_send_msg_no_wait_irq(mdev, msg, &mbox_reg);
	if (ret)
		goto out;

	start = ktime_get();

	/* wait for cmd clear */
	while (mbox_read(mbox_reg.cmd_set_reg) & BIT(mdev->cmd_id)) {
		if (mbox_send_msg_chk_timeout(start)) {
			ret = -ETIMEDOUT;
			goto out;
		}
		cpu_relax();
	}

	/* execute return handler and clear message */
	mbox_post_send(mbox_reg.msg_reg, msg, priv, ret_handler);

out:
	finished_ns = ktime_get_ns();
	spin_unlock_irqrestore(&mbox.core[MBOX_SEND][mdev->core].lock, flag);

record:
	if (!finished_ns)
		finished_ns = ktime_get_ns();
	mbox_health_record(mdev, argument, started_ms, finished_ns, ret, true);

	return ret;
}
EXPORT_SYMBOL(mbox_send_msg);

static inline int mbox_ctrl_sanity_check(enum core_id core, enum mbox_act act)
{
	/* sanity check */
	if ((unsigned int)core >= CORE_MAX || (unsigned int)act >= MBOX_ACT_MAX)
		return -EINVAL;

	/* mbox handler should not be register to core itself */
	if (core == CORE_AP)
		return -EINVAL;

	return 0;
}

static void __register_mbox_dev(struct mailbox_core *mcore,
				struct mailbox_dev *mdev)
{
	struct mailbox_dev *cur = NULL;

	INIT_LIST_HEAD(&mdev->list);

	/* insert the mailbox_dev in order */
	list_for_each_entry(cur, &mcore->mdev_list, list)
		if (cur->cmd_id > mdev->cmd_id)
			break;

	list_add_tail(&mdev->list, &cur->list);

	mcore->registered_cmd |= BIT(mdev->cmd_id);
}

static bool __unregister_mbox_dev(struct mailbox_core *mcore,
				  struct mailbox_dev *mdev)
{
	struct mailbox_dev *cur;

	list_for_each_entry(cur, &mcore->mdev_list, list) {
		if (cur->cmd_id == mdev->cmd_id && cur == mdev) {
			list_del_init(&mdev->list);
			mcore->registered_cmd &= ~BIT(mdev->cmd_id);
			return true;
		}
	}
	return false;
}

int register_mbox_dev(enum mbox_act act, struct mailbox_dev *mdev)
{
	struct mailbox_core *mcore;
	unsigned long flags;
	int ret;

	if (!mdev || mdev->cmd_id >= 32)
		return -EINVAL;
	ret = mbox_ctrl_sanity_check(mdev->core, act);
	if (ret)
		return ret;
	mcore = &mbox.core[act][mdev->core];
	spin_lock_irqsave(&mcore->lock, flags);
	if (mcore->registered_cmd & BIT(mdev->cmd_id))
		ret = -EBUSY;
	else
		__register_mbox_dev(mcore, mdev);
	spin_unlock_irqrestore(&mcore->lock, flags);
	return ret;
}
EXPORT_SYMBOL(register_mbox_dev);

int unregister_mbox_dev(enum mbox_act act, struct mailbox_dev *mdev)
{
	struct mailbox_core *mcore;
	unsigned long flags;
	int ret;

	if (!mdev || mdev->cmd_id >= 32)
		return -EINVAL;
	ret = mbox_ctrl_sanity_check(mdev->core, act);
	if (ret)
		return ret;
	mcore = &mbox.core[act][mdev->core];
	/* Also waits for a receive callback which may queue follow-up work. */
	spin_lock_irqsave(&mcore->lock, flags);
	if ((mcore->registered_cmd & BIT(mdev->cmd_id)) &&
	    !__unregister_mbox_dev(mcore, mdev))
		ret = -ENOENT;
	spin_unlock_irqrestore(&mcore->lock, flags);
	return ret;
}
EXPORT_SYMBOL(unregister_mbox_dev);

void mtk_npu_mbox_clear_all_cmd(void)
{
	u32 i, j;

	mbox_write(NPU_TOP_AP_TO_CM_CMD_CLR, 0xFFFFFFFF);
	mbox_write(NPU_TOP_CM_TO_AP_CMD_CLR, 0xFFFFFFFF);

	for (i = 0; i < CORE_OFFLOAD_NUM; i++) {
		mbox_write(NPU_CLUST0_CX_TO_CM_CMD_CLR(i), 0xFFFFFFFF);
		mbox_write(NPU_CLUST0_CM_TO_CX_CMD_CLR(i), 0xFFFFFFFF);
		mbox_write(NPU_CLUST0_CX_TO_AP_CMD_CLR(i), 0xFFFFFFFF);
		mbox_write(NPU_CLUST0_AP_TO_CX_CMD_CLR(i), 0xFFFFFFFF);

		for (j = 0; j < CORE_OFFLOAD_NUM; j++) {
			if (i == j)
				continue;

			mbox_write(NPU_CLUST0_CX_TO_CY_CMD_CLR(i, j), 0xFFFFFFFF);
		}
	}
}

void mtk_npu_mbox_irq_enable(void)
{
	if (!mbox.irq_enabled) {
		mtk_npu_mbox_clear_all_cmd();
		enable_irq(mbox.irq);
		mbox.irq_enabled = true;
	}
}

void mtk_npu_mbox_irq_disable(void)
{
	unsigned long flags;
	u32 core;

	if (mbox.irq_enabled) {
		/* New senders recheck under the same per-core send lock. Drain
		 * any accepted transaction and receive IRQ before gating clocks.
		 */
		WRITE_ONCE(mbox.irq_enabled, false);
		disable_irq(mbox.irq);
		for (core = 0; core < CORE_MAX; core++) {
			spin_lock_irqsave(&mbox.core[MBOX_SEND][core].lock, flags);
			spin_unlock_irqrestore(&mbox.core[MBOX_SEND][core].lock, flags);
		}
	}
}

int mtk_npu_mbox_init(struct platform_device *pdev)
{
	uint32_t i;
	int ret;
	int irq;

	irq = platform_get_irq_byname(pdev, "mbox");
	if (irq < 0) {
		NPU_NOTICE("get mailbox irq handle failed\n");
		return irq;
	}

	for (i = 0; i < CORE_MAX; i++) {
		mbox.core[MBOX_SEND][i].registered_cmd = 0;
		mbox.core[MBOX_RECV][i].registered_cmd = 0;
		INIT_LIST_HEAD(&mbox.core[MBOX_SEND][i].mdev_list);
		INIT_LIST_HEAD(&mbox.core[MBOX_RECV][i].mdev_list);
		spin_lock_init(&mbox.core[MBOX_SEND][i].lock);
		spin_lock_init(&mbox.core[MBOX_RECV][i].lock);
	}


	mbox.irq = irq;
	mbox.irq_enabled = false;
	ret = devm_request_irq(npu.dev, irq,
			       mtk_npu_mbox_handler,
			       IRQF_ONESHOT | IRQF_NO_AUTOEN,
			       pdev->name, NULL);
	if (ret) {
		NPU_NOTICE("request mailbox irq failed\n");
		return ret;
	}



	return ret;
}
