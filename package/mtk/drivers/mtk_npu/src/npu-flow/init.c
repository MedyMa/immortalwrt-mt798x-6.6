// SPDX-License-Identifier: GPL-2.0-or-later
/* Native flowtable adapter shares the core's platform and power lifetime. */
#include <linux/platform_device.h>
#include <linux/moduleparam.h>
#include <linux/rtnetlink.h>
#include <mtk_eth_soc.h>
#include <mtk_ppe.h>
#include <linux/mutex.h>
#include "npu/mcu.h"
#include "npu/misc.h"
#include "npu/netsys.h"
#include "npu/flow.h"
#include "npu-flow/internal.h"
#include "npu-flow/net-event.h"
#include "npu-flow/tnl-offload.h"

struct npu_flow_dev npu_flow;
static bool flow_started;
static DEFINE_MUTEX(native_lock);
static bool native_online;

static void native_publish(bool online)
{
	mutex_lock(&native_lock);
	native_online = online;
	mutex_unlock(&native_lock);
}

/* For an isolated flowtable profile only. A plain route must stay on
 * native PPE: no fake tunnel index or firmware opcode. Advertise only
 * independent untagged GMACs. Keep adapter and device lifetimes separate. */
static int native_ports_get(char *buf, const struct kernel_param *kp)
{
	struct mtk_eth *eth;
	int i, used = 0;

	if (!rtnl_trylock())
		return -EAGAIN;
	mutex_lock(&native_lock);
	if (!native_online || !mtk_npu_is_ready() || !mtk_npu_mcu_alive())
		goto out;
	eth = mtk_npu_netsys_get_eth();
	if (!eth)
		goto out;
	for (i = 1; i <= 2; i++) {
		struct net_device *dev = eth->netdev[i];

		if (!dev || dev_net(dev) != &init_net || !netif_running(dev) ||
		    !netif_carrier_ok(dev) || netdev_master_upper_dev_get(dev) ||
		    netdev_has_any_upper_dev(dev))
			continue;
		used += scnprintf(buf + used, PAGE_SIZE - used, "%s%d:%s",
				  used ? " " : "", dev->ifindex, dev->name);
	}
out:
	mutex_unlock(&native_lock);
	rtnl_unlock();
	if (!used)
		return -EAGAIN;
	buf[used++] = '\n';
	return used;
}

static const struct kernel_param_ops native_ports_ops = {
	.get = native_ports_get,
};
module_param_cb(native_ports, &native_ports_ops, NULL, 0400);

int mtk_npu_flow_start(struct platform_device *pdev)
{
	int ret;

	npu_flow.dev = &pdev->dev;
	ret = mtk_npu_flow_tnl_offload_init();
	if (ret)
		return ret;
	ret = mtk_npu_flow_net_event_init();
	if (ret)
		goto finish;
	ret = mtk_npu_flow_tnl_start();
	if (ret)
		goto event_remove;
	flow_started = true;
	native_publish(true);
	return 0;
event_remove:
	mtk_npu_flow_net_event_deinit();
finish:
	mtk_npu_flow_tnl_offload_deinit();
	return ret;
}

void mtk_npu_flow_quiesce(void)
{
	if (!flow_started)
		return;
	native_publish(false);
	mtk_npu_flow_tnl_stop();
	mtk_npu_flow_net_event_deinit();
}

void mtk_npu_flow_finish(void)
{
	if (!flow_started)
		return;
	native_publish(false);
	mtk_npu_flow_tnl_offload_deinit();
	flow_started = false;
	npu_flow.dev = NULL;
}
