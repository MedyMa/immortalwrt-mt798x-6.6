/*
 ***************************************************************************
 * MediaTek Inc.
 *
 * All rights reserved. source code is an unpublished work and the
 * use of a copyright notice does not imply otherwise. This source code
 * contains confidential trade secret material of MediaTek. Any attempt
 * or participation in deciphering, decoding, reverse engineering or in any
 * way altering the source code is stricitly prohibited, unless the prior
 * written consent of MediaTek, Inc. is obtained.
 ***************************************************************************

    Module Name: wifi_offload
    warp_msg.c
*/
#include "warp.h"
#include "warp_wo.h"
#include "warp_msg.h"
#include "warp_meminfo_list.h"


char* thread_name[MAX_MODULE_ID] = {
    "warp",
    "wo"
};

struct warp_msg_ctrl *get_warp_msg_ctrl(u8 id, u8 wed_idx)
{
	struct warp_entry *entry = NULL;

	if (id >= MAX_MODULE_ID)
		return NULL;

	entry = warp_entry_get_by_idx(wed_idx);

	if (entry == NULL)
		return NULL;

	return &entry->msg_ctrl[id];
}

static struct msg_element *warp_msg_ins_init(unsigned char *msg, u32 msg_len)
{
	struct msg_element *msg_ins = NULL;

	warp_os_alloc_mem((unsigned char **)&msg_ins, sizeof(struct msg_element), GFP_ATOMIC);
	if(msg_ins == NULL) {
		return NULL;
	}
	memset(msg_ins, 0, sizeof(struct msg_element));

	warp_os_alloc_mem((unsigned char **)&msg_ins->msg, msg_len, GFP_ATOMIC);
	if(msg_ins->msg == NULL) {
		warp_os_free_mem(msg_ins);
		return NULL;
	}
	memset(msg_ins->msg, 0, msg_len);
	memcpy(msg_ins->msg, msg, msg_len);

	msg_ins->msg_len = msg_len;

	return msg_ins;
}

/* Serialize publication and shutdown with the FIFO itself. */
static bool warp_msg_enq(struct warp_msg_ctrl *ctrl, struct msg_element *msg)
{
	struct msg_queue *q = &ctrl->msg_q;
	unsigned long flags;

	spin_lock_irqsave(&q->msg_lock, flags);
	if (q->state != MSG_Q_INITED) {
		spin_unlock_irqrestore(&q->msg_lock, flags);
		return false;
	}
	if (!q->head)
		WRITE_ONCE(q->head, msg);
	else
		q->tail->next = msg;
	q->tail = msg;
	q->size++;
	wake_up(&ctrl->kthread_q);
	spin_unlock_irqrestore(&q->msg_lock, flags);
	return true;
}

static struct msg_element *warp_msg_deq(struct msg_queue *q)
{
	struct msg_element *msg;
	unsigned long flags;

	spin_lock_irqsave(&q->msg_lock, flags);
	msg = q->head;
	if (msg) {
		WRITE_ONCE(q->head, msg->next);
		if (!--q->size)
			q->tail = NULL;
	}
	spin_unlock_irqrestore(&q->msg_lock, flags);
	return msg;
}

#if 0
static void warp_hex_dump(char *str, unsigned char *buf, unsigned int buf_len,
			  int dbglvl)
{
	unsigned char *pt;
	unsigned int x;

	pt = buf;
	warp_dbg(dbglvl, "%s: %p, len = %d\n", str,  buf, buf_len);

	for (x = 0; x < buf_len; x++) {
		if (x % 16 == 0)
			warp_dbg(dbglvl, "0x%04x : ", x);

		warp_dbg(dbglvl, "%02x ", (unsigned char)pt[x]);

		if (x % 16 == 15)
			warp_dbg(dbglvl, "\n");
	}

	warp_dbg(dbglvl, "\n");
}
#endif

static int warp_msg_process(void *data)
{
	struct warp_msg_ctrl *ctrl = data;
	struct msg_element *msg;

	for (;;) {
		/* A producer can enqueue just as the last message is removed.
		 * A second running flag would lose that wakeup.
		 */
		wait_event(ctrl->kthread_q, kthread_should_stop() ||
			   READ_ONCE(ctrl->msg_q.head));
		if (kthread_should_stop())
			break;

		msg = warp_msg_deq(&ctrl->msg_q);
		if (!msg)
			continue;
		ctrl->cmd_event_process(ctrl->wed_idx, msg->msg, msg->msg_len);
		warp_os_free_mem(msg->msg);
		warp_os_free_mem(msg);
	}
	return 0;
}

int warp_msg_send_by_msg_q(u8 to_id, u8 wed_idx, unsigned char *msg, u32 msg_len)
{
	struct warp_msg_ctrl *ctrl = get_warp_msg_ctrl(to_id, wed_idx);
	struct msg_element *item;

	if (!ctrl || !msg || msg_len < sizeof(struct warp_cmd_header) ||
	    msg_len > WARP_MSG_MAX_BUFFER_LEN)
		return -EINVAL;
	if (smp_load_acquire(&ctrl->msg_q.state) != MSG_Q_INITED)
		return -ESHUTDOWN;
	item = warp_msg_ins_init(msg, msg_len);
	if (!item)
		return -ENOMEM;
	if (!warp_msg_enq(ctrl, item)) {
		warp_os_free_mem(item->msg);
		warp_os_free_mem(item);
		return -ESHUTDOWN;
	}
	return 0;
}
EXPORT_SYMBOL(warp_msg_send_by_msg_q);


/* mcu mode */
static int warp_msg_send_by_ccif(u8 wed_idx, unsigned char *msg, u32 msg_len)
{
	warp_dbg(WARP_DBG_INF, "%s(): seng msg to %s, msg_len = %d\n", __func__,
		 thread_name[MODULE_ID_WO], msg_len);

	if (woif_bus_tx(wed_idx, msg, msg_len) < 0) {
		warp_dbg(WARP_DBG_LOU, "%s() fail!\n", __func__);
		return -1;
	}
	return 0;
}
static bool check_if_warp_msg_need_rsp(struct warp_msg_cmd *msg_cmd) {

	return (msg_cmd->param.rsp_hdlr != NULL ||
		msg_cmd->param.wait_type != WARP_MSG_WAIT_TYPE_NONE);
}

static bool check_if_warp_msg_need_wait(enum warp_msg_wait_type wait_type) {

	return (wait_type != WARP_MSG_WAIT_TYPE_NONE);
}


static struct warp_msg_wait_queue *get_warp_msg_wait_queue(u8 to_id, u8 wed_idx)
{
	struct warp_msg_ctrl *ctrl = get_warp_msg_ctrl(to_id, wed_idx);

	if (ctrl == NULL)
		return NULL;

	return &ctrl->msg_wait_q;
}

static struct warp_msg_wait_node *warp_msg_wait_node_init(struct warp_msg_cmd *msg_cmd)
{
	struct warp_msg_wait_node *node = NULL;

	u32 len = msg_cmd->param.wait_type == WARP_MSG_WAIT_TYPE_RSP_MSG ?
		  msg_cmd->rsp_msg_len : 0;

	/* RX and the waiter share this allocation. A late reply must never
	 * write through a pointer to the caller's expired buffer.
	 */
	warp_os_alloc_mem((unsigned char **)&node, sizeof(*node) + len, GFP_ATOMIC);

	if (node != NULL) {
		memset(node, 0, sizeof(struct warp_msg_wait_node));
		node->rsp_msg = len ? (unsigned char *)(node + 1) : NULL;
		node->rsp_msg_len = len;
		refcount_set(&node->refs, 1); /* sender */
		node->cmd_id = (u8)msg_cmd->param.cmd_id;
		node->wait_type = msg_cmd->param.wait_type;
		node->rsp_hdlr = msg_cmd->param.rsp_hdlr;
		node->user_data = msg_cmd->param.user_data;
		init_completion(&node->recv_done);
	} else {
		warp_dbg(WARP_DBG_ERR, "%s(), node is null !!\n", __func__);
	}

	return node;
}

static void warp_msg_wait_node_put(struct warp_msg_wait_node *node)
{
	if (refcount_dec_and_test(&node->refs))
		warp_os_free_mem(node);
}

static u16 warp_msg_wait_node_enq(struct warp_msg_wait_queue *q,
				  struct warp_msg_wait_node *node)
{
	struct warp_msg_wait_node *it;
	u16 id = 0;

	spin_lock_bh(&q->wait_lock);
	if (q->state != MSG_Q_INITED)
		goto out;

	/* Zero denotes a command without a response. Never alias a live
	 * transaction on wrap, even if an async reply has been lost.
	 */
	if (!++q->current_uni_id)
		q->current_uni_id++;
	for (it = q->head; it; it = it->next)
		if (it->uni_id == q->current_uni_id)
			goto out;

	id = q->current_uni_id;
	node->uni_id = id;
	refcount_inc(&node->refs); /* queue, transferred to the receiver */
	node->next = q->head;
	q->head = node;
	q->size++;
out:
	spin_unlock_bh(&q->wait_lock);
	return id;
}

/* Timeout and RX race for the queue reference. A sender may only cancel
 * its own node, even if a reply has already consumed its sequence number.
 */
static struct warp_msg_wait_node *
warp_msg_take_waiter(struct warp_msg_wait_queue *q, u16 id,
		     struct warp_msg_wait_node *owner)
{
	struct warp_msg_wait_node **link, *node = NULL;

	spin_lock_bh(&q->wait_lock);
	for (link = &q->head; *link; link = &(*link)->next) {
		if ((*link)->uni_id != id || (owner && *link != owner))
			continue;
		node = *link;
		*link = node->next;
		q->size--;
		break;
	}
	spin_unlock_bh(&q->wait_lock);
	return node;
}

static int warp_msg_send_cmd_with_header(
	u8 wed_idx, struct warp_msg_cmd *msg_cmd, u16 uni_id)
{

	u16 header_len = sizeof(struct warp_cmd_header);
	u32 sendmsg_len = header_len + msg_cmd->msg_len;
	int result;
	u8 *sendmsg_buf;
	struct warp_cmd_header *cmd_header;

	result = warp_os_alloc_mem(&sendmsg_buf, WARP_MSG_MAX_BUFFER_LEN, GFP_ATOMIC);
	if (result)
		return WARP_FAIL_STATUS;

	cmd_header = (struct warp_cmd_header *)sendmsg_buf;

	warp_dbg(WARP_DBG_INF, "%s(), uni_id:%d, msg_len:%d, header_len:%d, sendmsg_buf:%d\n",
		__func__, uni_id, msg_cmd->msg_len, header_len, (u32)sizeof(sendmsg_buf));

	if (msg_cmd->msg_len > WARP_MSG_MAX_BUFFER_LEN - header_len) {
		warp_dbg(WARP_DBG_ERR, "%s(), invaid length, msg_len:%d, header_len:%d, sendmsg_buf:%d\n",
			__func__, msg_cmd->msg_len, header_len, (u32)sizeof(sendmsg_buf));
		result = WARP_INVALID_LENGTH_STATUS;
		goto end;
	}

	/* header */
	memset(cmd_header, 0, header_len);
	cmd_header->cmd_id = msg_cmd->param.cmd_id;
	cmd_header->length = sendmsg_len;
	cmd_header->uni_id = uni_id;

	if (check_if_warp_msg_need_rsp(msg_cmd)) {
		WARP_CMD_FLAG_SET_NEED_RSP(cmd_header);
	}

	/* sendmsg_buf */
	if (msg_cmd->msg_len > 0) {
		memcpy(sendmsg_buf + header_len, msg_cmd->msg, msg_cmd->msg_len);
	}

	switch (msg_cmd->param.to_id) {

		case MODULE_ID_WARP:
			result = warp_msg_send_by_msg_q(
				MODULE_ID_WARP, wed_idx, sendmsg_buf, sendmsg_len);
			break;

		case MODULE_ID_WO:

			WARP_CMD_FLAG_SET_FROM_TO_WO(cmd_header);

		#if (WED_HWRRO_MODE == WED_HWRRO_MODE_WOCPU)

			result = warp_msg_send_by_ccif(wed_idx, sendmsg_buf, sendmsg_len);

		#else  /* WED_HWRRO_MODE_WOCPU */

			// KO mode
			result = warp_msg_send_by_msg_q(
				MODULE_ID_WO, wed_idx, sendmsg_buf, sendmsg_len);

		#endif /* WED_HWRRO_MODE_WOCPU */
			break;

		default:

			result = WARP_INVALID_PARA_STATUS;
			break;
	}
end:
	warp_os_free_mem(sendmsg_buf);
	return result;
}

static int warp_msg_wait_rsp(
	struct warp_msg_cmd *msg_cmd, struct warp_msg_wait_node *node) {

	int timeout, ret = WARP_OK_STATUS;

	if (node != NULL && check_if_warp_msg_need_wait(msg_cmd->param.wait_type)) {

		// wait
		timeout = (msg_cmd->param.timeout > 0) ?
			msg_cmd->param.timeout : WARP_MSG_TIMEOUT_DEFAULT;

		if (wait_for_completion_timeout(
			&node->recv_done, msecs_to_jiffies(timeout)) == 0) {

			warp_dbg(WARP_DBG_ERR, "%s(), uni_id:%d(cmd_id:%d), timeout\n", __func__, node->uni_id, node->cmd_id);
			return -1;
		}

		warp_dbg(WARP_DBG_INF, "%s(), rsp_status:%d\n", __func__, node->rsp_status);

		// handle output
		ret = node->rsp_status;

		if (!ret && msg_cmd->param.wait_type == WARP_MSG_WAIT_TYPE_RSP_MSG) {

			if (msg_cmd->rsp_msg_len == node->rsp_msg_len &&
				msg_cmd->rsp_msg != NULL && node->rsp_msg != NULL) {

				memcpy(msg_cmd->rsp_msg, node->rsp_msg, msg_cmd->rsp_msg_len);

			} else {
				warp_dbg(WARP_DBG_ERR, "%s(): msg_cmd->rsp_msg_len:%d, entity->rsp_msg_len:%d\n",
				__func__, msg_cmd->rsp_msg_len, node->rsp_msg_len);
				ret = WARP_INVALID_LENGTH_STATUS;
			}
		}
	}

	return ret;
}


void warp_msg_handle_rsp(u8 wed_idx, u8 from_id, unsigned char *msg, u32 msg_len) {


	struct warp_msg_wait_queue *wait_queue;
	struct warp_msg_wait_node *node;
	struct warp_cmd_header *hdr = (struct warp_cmd_header *)msg;

	u32 rsp_msg_len;
	unsigned char *rsp_msg;

	if (!msg || msg_len < sizeof(*hdr) || !hdr->uni_id)
		return;
	rsp_msg_len = msg_len - sizeof(*hdr);
	rsp_msg = rsp_msg_len ? msg + sizeof(*hdr) : NULL;

	wait_queue = get_warp_msg_wait_queue(from_id, wed_idx);
	if (wait_queue == NULL || smp_load_acquire(&wait_queue->state) != MSG_Q_INITED) {
		warp_dbg(WARP_DBG_ERR, "%s(): queue state isn't inited\n", __func__);
		return;
	}

	node = warp_msg_take_waiter(wait_queue, hdr->uni_id, NULL);

	if (node == NULL) {
		warp_dbg(WARP_DBG_ERR, "%s(): uni_id:%d, node is not found\n", __func__, hdr->uni_id);
		return;
	}

	// call response handler
	if (node->rsp_hdlr) {

		node->rsp_hdlr(rsp_msg, rsp_msg_len, node->user_data);
	}

	if (check_if_warp_msg_need_wait(node->wait_type)) {

		node->rsp_status = hdr->status;

		if (node->wait_type == WARP_MSG_WAIT_TYPE_RSP_MSG) {

			if (rsp_msg_len == node->rsp_msg_len && node->rsp_msg != NULL) {

				memcpy(node->rsp_msg, rsp_msg, rsp_msg_len);

			} else {
				warp_dbg(WARP_DBG_ERR, "%s(): rsp_msg_len:%d, entity->rsp_msg_len:%d\n",
					__func__, rsp_msg_len, node->rsp_msg_len);

				node->rsp_status = WARP_INVALID_LENGTH_STATUS;
			}
		}

		complete(&node->recv_done);
	}
	warp_msg_wait_node_put(node);
}

static void warp_msg_wait_queue_init(u8 wed_idx) {

	struct warp_msg_wait_queue *wait_queue = NULL;
	int to_id;

	warp_dbg(WARP_DBG_INF, "%s(), wed_idx: %d\n", __func__, wed_idx);

	for (to_id = 0; to_id < MAX_MODULE_ID; to_id ++){
		wait_queue = get_warp_msg_wait_queue(to_id, wed_idx);

		if (wait_queue == NULL) {
			warp_dbg(WARP_DBG_ERR, "%s(): wait_queue is NULL, return.\n", __func__);
			return;
		}

		/* Preserve the sequence across re-probes of this WED. */
		wait_queue->head = NULL;
		wait_queue->size = 0;
		spin_lock_init(&wait_queue->wait_lock);
		smp_store_release(&wait_queue->state, MSG_Q_INITED);
	}
}


static void warp_msg_wait_queue_deinit(u8 wed_idx) {

	struct warp_msg_wait_queue *wait_queue = NULL;
	int to_id;

	warp_dbg(WARP_DBG_INF, "%s(), wed_idx: %d\n", __func__, wed_idx);

	for (to_id = 0; to_id < MAX_MODULE_ID; to_id ++){
		wait_queue = get_warp_msg_wait_queue(to_id, wed_idx);

		if (wait_queue == NULL) {
			warp_dbg(WARP_DBG_ERR, "%s(), wait_queue is NULL\n", __func__);
		} else {
			struct warp_msg_wait_node *node, *next;

			spin_lock_bh(&wait_queue->wait_lock);
			WRITE_ONCE(wait_queue->state, MSG_Q_UNKNOWN);
			node = wait_queue->head;
			wait_queue->head = NULL;
			wait_queue->size = 0;
			spin_unlock_bh(&wait_queue->wait_lock);

			for (; node; node = next) {
				next = node->next;
				if (check_if_warp_msg_need_wait(node->wait_type)) {
					node->rsp_status = -ESHUTDOWN;
					complete(&node->recv_done);
				}
				warp_msg_wait_node_put(node);
			}
		}
	}
}

/* Reserve this WED slot while its thread is starting or draining. */
enum { WARP_MSG_Q_BUSY = MAX_MSG_Q_STATE };

int warp_msg_register(u8 id, u8 wed_idx, void *cmd_event_process)
{
	struct warp_msg_ctrl *ctrl = get_warp_msg_ctrl(id, wed_idx);
	struct task_struct *task;

	if (!ctrl || !cmd_event_process)
		return -EINVAL;
	if (cmpxchg(&ctrl->msg_q.state, MSG_Q_UNKNOWN, WARP_MSG_Q_BUSY) != MSG_Q_UNKNOWN)
		return -EBUSY;

	spin_lock_init(&ctrl->msg_q.msg_lock);
	ctrl->module_id = id;
	ctrl->wed_idx = wed_idx;
	init_waitqueue_head(&ctrl->kthread_q);
	ctrl->cmd_event_process = cmd_event_process;
	task = kthread_create(warp_msg_process, ctrl, "%s", thread_name[id]);
	if (IS_ERR(task)) {
		ctrl->cmd_event_process = NULL;
		smp_store_release(&ctrl->msg_q.state, MSG_Q_UNKNOWN);
		return PTR_ERR(task);
	}
	ctrl->kthread_task = task;
	wake_up_process(task);
	smp_store_release(&ctrl->msg_q.state, MSG_Q_INITED);
	return 0;
}
EXPORT_SYMBOL(warp_msg_register);

int warp_msg_unregister(u8 id, u8 wed_idx)
{
	struct warp_msg_ctrl *ctrl = get_warp_msg_ctrl(id, wed_idx);
	struct task_struct *task;
	struct msg_element *item;
	unsigned long flags;

	if (!ctrl)
		return -EINVAL;
	if (smp_load_acquire(&ctrl->msg_q.state) != MSG_Q_INITED)
		return 0;

	spin_lock_irqsave(&ctrl->msg_q.msg_lock, flags);
	if (ctrl->msg_q.state != MSG_Q_INITED) {
		spin_unlock_irqrestore(&ctrl->msg_q.msg_lock, flags);
		return 0;
	}
	task = ctrl->kthread_task;
	ctrl->kthread_task = NULL;
	WRITE_ONCE(ctrl->msg_q.state, WARP_MSG_Q_BUSY);
	spin_unlock_irqrestore(&ctrl->msg_q.msg_lock, flags);

	/* Never join the worker under the FIFO lock. */
	kthread_stop(task);
	while ((item = warp_msg_deq(&ctrl->msg_q))) {
		warp_os_free_mem(item->msg);
		warp_os_free_mem(item);
	}
	ctrl->cmd_event_process = NULL;
	smp_store_release(&ctrl->msg_q.state, MSG_Q_UNKNOWN);
	return 0;
}
EXPORT_SYMBOL(warp_msg_unregister);

int warp_msg_init(u8 wed_idx)
{
#ifdef WED_RX_D_SUPPORT
	int ret;
#endif

	warp_msg_wait_queue_init(wed_idx);
	warp_evt_hdlr_queue_init(wed_idx);
#ifdef WED_RX_D_SUPPORT
	ret = warp_msg_register(MODULE_ID_WARP, wed_idx, warp_cmd_process_msg);
	if (ret) {
		warp_msg_wait_queue_deinit(wed_idx);
		warp_evt_hdlr_queue_deinit(wed_idx);
		return ret;
	}
#endif
	return 0;
}
EXPORT_SYMBOL(warp_msg_init);

void warp_msg_deinit(u8 wed_idx) {

	warp_msg_unregister(MODULE_ID_WARP, wed_idx);

	warp_msg_wait_queue_deinit(wed_idx);

	warp_evt_hdlr_queue_deinit(wed_idx);

}
EXPORT_SYMBOL(warp_msg_deinit);


int warp_msg_send_cmd(u8 wed_idx, struct warp_msg_cmd *msg_cmd)
{
	struct warp_msg_wait_queue *wait_queue = NULL;
	struct warp_msg_wait_node *node = NULL;
	int ret = WARP_OK_STATUS;

	u16 uni_id = 0;

	if (!msg_cmd || msg_cmd->param.to_id >= MAX_MODULE_ID ||
	    (msg_cmd->msg_len && !msg_cmd->msg))
		return -EINVAL;
	if (msg_cmd->param.wait_type == WARP_MSG_WAIT_TYPE_RSP_MSG &&
	    (!msg_cmd->rsp_msg || !msg_cmd->rsp_msg_len ||
	     msg_cmd->rsp_msg_len > WARP_MSG_MAX_BUFFER_LEN - sizeof(struct warp_cmd_header)))
		return -EINVAL;

	warp_dbg(WARP_DBG_INF, "%s(), wed_idx:%d, to: %d, cmd_id: %d, wait_type: %d, timeout: %d, msg_len: %d, rsp_msg_len: %d, rsp_hdlr: %s\n",
		__func__,
		wed_idx,
		msg_cmd->param.to_id,
		msg_cmd->param.cmd_id,
		msg_cmd->param.wait_type,
		msg_cmd->param.timeout,
		msg_cmd->msg_len,
		msg_cmd->rsp_msg_len,
		msg_cmd->param.rsp_hdlr == NULL ? "null" : "not null");

	wait_queue = get_warp_msg_wait_queue(msg_cmd->param.to_id, wed_idx);

	if (wait_queue == NULL || smp_load_acquire(&wait_queue->state) != MSG_Q_INITED) {

		warp_dbg(WARP_DBG_OFF, "%s(): queue state isn't inited\n", __func__);
		return WARP_FAIL_STATUS;
	}

	// before-send: add to entity queue
	if (check_if_warp_msg_need_rsp(msg_cmd)) {

		node = warp_msg_wait_node_init(msg_cmd);
		if (!node) {
			ret = WARP_NULL_POINTER_STATUS;
			goto end;
		}
		uni_id = warp_msg_wait_node_enq(wait_queue, node);
		if (!uni_id) {
			ret = -EBUSY;
			goto end;
		}
	}

	ret = warp_msg_send_cmd_with_header(wed_idx, msg_cmd, uni_id);
	if (node && ret == WARP_OK_STATUS)
		ret = warp_msg_wait_rsp(msg_cmd, node);

	if (node && ret != WARP_OK_STATUS &&
	    warp_msg_take_waiter(wait_queue, uni_id, node))
		warp_msg_wait_node_put(node);
end:
	if (node)
		warp_msg_wait_node_put(node); /* sender */

	return ret;

}
EXPORT_SYMBOL(warp_msg_send_cmd);


