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
	warp_woctrl.c
*/

#include "warp.h"
#include "warp_hw.h"
#include "warp_woif.h"
#include <linux/device.h>
#include <linux/reset.h>
#include <linux/iopoll.h>

#define WOCPU_DLM_DEV_NODE "mediatek,wocpu_dlm"

static char *warp_woctrl_state_to_string(u8 state)
{
	switch (state) {
	case WO_STATE_DISABLE:
		return "DISABLE";

	case WO_STATE_ENABLE:
		return "ENABLE";

	case WO_STATE_GATING:
		return "GATING";

	case WO_STATE_HALT:
		return "HALT";

	case WO_STATE_SER_RESET:
		return "PAUSE";

	case WO_STATE_UNDEFINED:
		return "UNDEFINED";

	default:
		warp_dbg(WARP_DBG_OFF, "%s(), state: %d\n", __func__, state);
		return "UNKNOWN";
	}
}

static int warp_woctrl_get_trigger_cr_value(u8 state)
{
	switch (state) {
	case WO_STATE_ENABLE:
		return WOIF_TRIGGER_ENABLE;

	case WO_STATE_GATING:
		return WOIF_TRIGGER_GATING;

	case WO_STATE_HALT:
		return WOIF_TRIGGER_HALT;

	default:
		warp_dbg(WARP_DBG_OFF,
			"%s(), state: %d, %s, unfinded trigger value\n",
			__func__, state, warp_woctrl_state_to_string(state));

		return WOIF_UNDEFINED;
	}
}

static int warp_woctrl_get_done_cr_value(u8 state)
{
	switch (state) {
	case WO_STATE_ENABLE:
		return WOIF_ENABLE_DONE;

	case WO_STATE_DISABLE:
		return WOIF_DISABLE_DONE;

	case WO_STATE_GATING:
		return WOIF_GATING_DONE;

	case WO_STATE_HALT:
		return WOIF_HALT_DONE;

	default:
		warp_dbg(WARP_DBG_OFF,
			"%s(), wrong state: %d, %s, , unfinded done value\n",
			__func__, state, warp_woctrl_state_to_string(state));

		return WOIF_UNDEFINED;
	}
}


static int warp_woctrl_wait_cr(struct wed_entry *wed, u8 state)
{
	int done = warp_woctrl_get_done_cr_value(state);
	u32 value = 0;
	int rc, ret;

	if (done == WOIF_UNDEFINED)
		return WARP_FAIL_STATUS;
	/* Bound reset even when local timer ticks are unavailable. */
	ret = read_poll_timeout_atomic(warp_dummy_cr_get, rc, rc || value == done,
				       10, 1000000, false, wed, WED_DUMMY_CR_WO_STATUS, &value);
	if (ret || rc || value != done) {
		warp_dbg(WARP_DBG_ERR, "WO state %u not acknowledged, status %u\n", state, value);
		return WARP_FAIL_STATUS;
	}
	return WARP_OK_STATUS;
}

static int warp_woctrl_send_msg_and_wait_cr(struct warp_entry *warp, u8 state)
{
	struct warp_msg_cmd cmd = {0};

	cmd.param.cmd_id = WO_CMD_CHANGE_STATE;
	cmd.param.to_id = MODULE_ID_WO;
	cmd.param.wait_type = WARP_MSG_WAIT_TYPE_NONE;
	cmd.msg = &state;
	cmd.msg_len = sizeof(state);
	if (warp_msg_send_cmd(warp->idx, &cmd))
		return WARP_FAIL_STATUS;

	return warp_woctrl_wait_cr(&warp->wed, state);
}

static int warp_woctrl_kickout(struct warp_entry *warp, u8 state)
{
	struct woif_bus *bus = &warp->woif.bus;
	int trigger = warp_woctrl_get_trigger_cr_value(state);

	if (!smp_load_acquire(&bus->online))
		return WARP_FAIL_STATUS;
	spin_lock_bh(&bus->tx_ring.lock);
	if (!bus->online) {
		spin_unlock_bh(&bus->tx_ring.lock);
		return WARP_FAIL_STATUS;
	}
	if (trigger != WOIF_UNDEFINED)
		warp_dummy_cr_set(&warp->wed, WED_DUMMY_CR_WO_STATUS, trigger);
	bus->kickout(bus);
	spin_unlock_bh(&bus->tx_ring.lock);

	return warp_woctrl_wait_cr(&warp->wed, state);
}

static int warp_woctrl_send_msg_and_wait_rsp(struct warp_entry *warp, u8 state)
{
	struct warp_msg_cmd cmd = {0};
	u8 wo_state = state;

	warp_dbg(WARP_DBG_OFF, "%s(), idx: %d, state:%s\n",
		__func__, warp->idx, warp_woctrl_state_to_string(state));

	/* send wo ENABLED cmd */
	cmd.param.cmd_id = WO_CMD_CHANGE_STATE;
	cmd.param.to_id = MODULE_ID_WO;
	cmd.param.wait_type = WARP_MSG_WAIT_TYPE_RSP_STATUS;
	cmd.param.timeout = 3000;
#ifdef CONFIG_WARP_V3
	/* Both PCI functions share the L1 recovery window. Leave time for
	 * one local retry without changing power-management timeouts.
	 */
	if (state == WO_STATE_SER_RESET ||
	    (state == WO_STATE_ENABLE && warp->woif.wo_ctrl.cur_state == WO_STATE_SER_RESET))
		cmd.param.timeout = 750;
#endif
	cmd.msg = &wo_state;
	cmd.msg_len = sizeof(u8);

	return warp_msg_send_cmd(warp->idx, &cmd);
}

static int warp_woctrl_wakeup_wo(struct warp_entry *warp, u8 state)
{
#if (WED_HWRRO_MODE == WED_HWRRO_MODE_WOCPU)
	return warp_woctrl_kickout(warp, state);
#else /* (WED_HWRRO_MODE == WED_HWRRO_MODE_WOCPU) */
	return warp_woctrl_send_msg_and_wait_rsp(warp, state);
#endif /* (WED_HWRRO_MODE == WED_HWRRO_MODE_WOCPU) */
}

static int warp_woctrl_reset_wocpu(struct warp_entry *warp)
{
	struct device_node *node;
	struct reset_control *rst_warp;
	int ret, status, release;

	node = of_find_compatible_node(NULL, NULL, WOCPU_DLM_DEV_NODE);
	if (!node)
		return WARP_FAIL_STATUS;
	rst_warp = of_reset_control_get(node, "wocpu_rst");
	of_node_put(node);
	if (IS_ERR(rst_warp))
		return WARP_FAIL_STATUS;

	ret = reset_control_assert(rst_warp);
	if (!ret) {
		/* A controller without status support may return a negative errno. */
		ret = read_poll_timeout(reset_control_status, status, status != 0,
					100, 1000000, false, rst_warp);
		if (!ret && status < 0)
			ret = status;
		release = reset_control_deassert(rst_warp);
#ifndef CONFIG_WARP_V3
		/* MT7988 keeps the heartbeat mapping until local reset is verified. */
		warp_fwdl_clear(warp);
#endif
		if (!ret)
			ret = release;
	}
	reset_control_put(rst_warp);
	if (ret)
		warp_dbg(WARP_DBG_ERR, "WO reset failed: %d\n", ret);
	return ret ? WARP_FAIL_STATUS : WARP_OK_STATUS;
}

static int warp_woctrl_enter_disable_state(struct warp_entry *warp)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;
	int ret = WARP_FAIL_STATUS;

	if (wo_ctrl->cur_state == WO_STATE_ENABLE || wo_ctrl->cur_state == WO_STATE_WF_RESET)
		/* enable -> disable */
		ret = warp_woctrl_send_msg_and_wait_cr(warp, WO_STATE_DISABLE);
	else if (wo_ctrl->cur_state == WO_STATE_GATING) {
		if (wo_ctrl->prev_state == WO_STATE_DISABLE)
			ret = warp_woctrl_wakeup_wo(warp, WO_STATE_DISABLE);
		else if (wo_ctrl->prev_state == WO_STATE_ENABLE) {
			warp_dbg(WARP_DBG_OFF,
				"%s(), warning! it will leave gating\n", __func__);

			/* gating -> enable -> disable */
			if (warp_woctrl_send_msg_and_wait_rsp(warp, WO_STATE_ENABLE))
				return WARP_FAIL_STATUS;
			ret = warp_woctrl_send_msg_and_wait_cr(warp, WO_STATE_DISABLE);
		}
	} else {
		warp_dbg(WARP_DBG_OFF, "%s(), wrong state:%s\n", __func__,
			warp_woctrl_state_to_string(wo_ctrl->cur_state));
		return WARP_FAIL_STATUS;
	}

	return ret;
}

static int warp_woctrl_enter_enable_state(struct warp_entry *warp)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;
	int ret = WARP_FAIL_STATUS;

	if (wo_ctrl->cur_state == WO_STATE_DISABLE)
		ret = warp_woctrl_wakeup_wo(warp, WO_STATE_ENABLE);
	else if (wo_ctrl->cur_state == WO_STATE_GATING) {
		if (wo_ctrl->prev_state == WO_STATE_ENABLE)
			ret = warp_woctrl_send_msg_and_wait_rsp(warp, WO_STATE_ENABLE);
		else
			/* gating -> enable */
			ret = warp_woctrl_wakeup_wo(warp, WO_STATE_ENABLE);
	} else if (wo_ctrl->cur_state == WO_STATE_SER_RESET)
		ret = warp_woctrl_send_msg_and_wait_rsp(warp, WO_STATE_ENABLE);
	else {
		warp_dbg(WARP_DBG_OFF, "%s(), wrong state:%s\n", __func__,
			warp_woctrl_state_to_string(wo_ctrl->cur_state));
		return WARP_FAIL_STATUS;
	}

	return ret;
}

static int warp_woctrl_enter_halt_state(struct warp_entry *warp)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;
	int ret = WARP_FAIL_STATUS;

	if (wo_ctrl->cur_state == WO_STATE_WF_RESET)
		return warp_woctrl_reset_wocpu(warp);
	if (wo_ctrl->cur_state == WO_STATE_DISABLE)
		ret = warp_woctrl_wakeup_wo(warp, WO_STATE_HALT);
	else if (wo_ctrl->cur_state == WO_STATE_ENABLE)
		ret = warp_woctrl_send_msg_and_wait_cr(warp, WO_STATE_HALT);
	else if (wo_ctrl->cur_state == WO_STATE_GATING) {
		if (wo_ctrl->prev_state == WO_STATE_ENABLE) {
			/* gating -> enable -> halt */
			if (!warp_woctrl_send_msg_and_wait_rsp(warp, WO_STATE_ENABLE))
				ret = warp_woctrl_send_msg_and_wait_cr(warp, WO_STATE_HALT);
		} else
			/* gating -> halt */
			ret = warp_woctrl_wakeup_wo(warp, WO_STATE_HALT);
	} else {
		warp_dbg(WARP_DBG_OFF, "%s(), wrong state:%s\n", __func__,
			warp_woctrl_state_to_string(wo_ctrl->cur_state));
		return WARP_FAIL_STATUS;
	}

	/* The hardware reset must still run when firmware is unresponsive. */
	if (ret)
		warp_dbg(WARP_DBG_ERR, "forcing WO hardware reset after failed halt\n");
	return warp_woctrl_reset_wocpu(warp);
}

static int warp_woctrl_enter_gating_state(struct warp_entry *warp)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;
	int ret = WARP_FAIL_STATUS;

	if (wo_ctrl->cur_state == WO_STATE_ENABLE)
		ret = warp_woctrl_send_msg_and_wait_cr(warp, WO_STATE_GATING);
	else if (wo_ctrl->cur_state == WO_STATE_DISABLE)
		ret = warp_woctrl_wakeup_wo(warp, WO_STATE_GATING);
	else {
		warp_dbg(WARP_DBG_OFF, "%s(), wrong state:%s\n", __func__,
			warp_woctrl_state_to_string(wo_ctrl->cur_state));
		return WARP_FAIL_STATUS;
	}

	return ret;
}

static int warp_woctrl_enter_ser_reset_state(struct warp_entry *warp)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;
	int ret = WARP_FAIL_STATUS;

	if (wo_ctrl->cur_state == WO_STATE_ENABLE)
		ret = warp_woctrl_send_msg_and_wait_rsp(warp, WO_STATE_SER_RESET);
	else {
		warp_dbg(WARP_DBG_OFF, "%s(), wrong state:%s\n", __func__,
			warp_woctrl_state_to_string(wo_ctrl->cur_state));
		return WARP_FAIL_STATUS;
	}

	return ret;
}

static bool warp_woctrl_sanity_check(struct warp_entry *warp, u8 state)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;

	if (state == wo_ctrl->cur_state) {
		warp_dbg(WARP_DBG_OFF, "%s(), alreay in the state, state: %s\n",
			__func__, warp_woctrl_state_to_string(state));

		return false;
	}

#if (WED_HWRRO_MODE != WED_HWRRO_MODE_WOCPU)
	if (state == WO_STATE_GATING) {
		warp_dbg(WARP_DBG_OFF, "%s(), can't enter GATING in non-cpu mode\n", __func__);
		return false;
	}
#endif /* (WED_HWRRO_MODE != WED_HWRRO_MODE_WOCPU) */

	return true;
}

void warp_woctrl_enter_state(struct warp_entry *warp, u8 state)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;
	int ret;

#ifdef CONFIG_WARP_V3
	/* ENABLE may have reached WO even if its reply was lost. A fresh
	 * stop response is required before touching the RRO rings again.
	 */
	if (state == WO_STATE_SER_RESET && wo_ctrl->cur_state == state &&
	    wo_ctrl->prev_state == WO_STATE_UNDEFINED) {
		if (warp_woctrl_send_msg_and_wait_rsp(warp, state) == WARP_OK_STATUS)
			wo_ctrl->prev_state = WO_STATE_ENABLE;
		return;
	}
#endif
	if (!warp_woctrl_sanity_check(warp, state))
		return;

	warp_dbg(WARP_DBG_INF, "%s(), wo_state:%d, prev:%s, cur:%s, req: %s\n",
		__func__, state,
		warp_woctrl_state_to_string(wo_ctrl->prev_state),
		warp_woctrl_state_to_string(wo_ctrl->cur_state),
		warp_woctrl_state_to_string(state));

	switch (state) {
	case WO_STATE_DISABLE:
		ret = warp_woctrl_enter_disable_state(warp);
		break;

	case WO_STATE_ENABLE:
		ret = warp_woctrl_enter_enable_state(warp);
		break;

	case WO_STATE_GATING:
		ret = warp_woctrl_enter_gating_state(warp);
		break;

	case WO_STATE_SER_RESET:
		ret = warp_woctrl_enter_ser_reset_state(warp);
		break;

	case WO_STATE_HALT:
		ret = warp_woctrl_enter_halt_state(warp);
		break;

	default:
		warp_dbg(WARP_DBG_ERR, "%s(), wrong state:%s\n", __func__,
			warp_woctrl_state_to_string(wo_ctrl->cur_state));
		ret = WARP_FAIL_STATUS;
		break;
	}

	if (ret == WARP_OK_STATUS) {
		wo_ctrl->prev_state = wo_ctrl->cur_state;
		wo_ctrl->cur_state = state;
	}
#ifdef CONFIG_WARP_V3
	else if (state == WO_STATE_ENABLE && wo_ctrl->cur_state == WO_STATE_SER_RESET)
		wo_ctrl->prev_state = WO_STATE_UNDEFINED;
#endif
}

void warp_woctrl_init_state(struct warp_entry *warp)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;

	warp_dbg(WARP_DBG_OFF, "%s(), wo_state: WO_STATE_ENABLE\n", __func__);

	wo_ctrl->cur_state = WO_STATE_ENABLE;
	wo_ctrl->prev_state = WO_STATE_UNDEFINED;
}

void warp_woctrl_exit_state(struct warp_entry *warp, u8 state)
{
	struct warp_wo_ctrl *wo_ctrl = &warp->woif.wo_ctrl;

	warp_dbg(WARP_DBG_OFF, "%s(), wo_state:%d, prev:%s, cur:%s, req: %s\n",
		__func__, state,
		warp_woctrl_state_to_string(wo_ctrl->prev_state),
		warp_woctrl_state_to_string(wo_ctrl->cur_state),
		warp_woctrl_state_to_string(state));

	if (wo_ctrl->cur_state != state) {
		warp_dbg(WARP_DBG_OFF, "%s(), current state is wrong. prev:%s, cur:%s\n",
			__func__,
			warp_woctrl_state_to_string(wo_ctrl->prev_state),
			warp_woctrl_state_to_string(wo_ctrl->cur_state));

		return;
	}

	if (state == WO_STATE_HALT) {
		if (warp_fwdl(warp) < 0)
			return;
		warp_woctrl_init_state(warp);
		/* ToDo: set rro */
	} else
		warp_woctrl_enter_state(warp, wo_ctrl->prev_state);
}

