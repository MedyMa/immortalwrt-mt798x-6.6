/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_HNAT_BSS_H
#define MTK_HNAT_BSS_H
#include <linux/if_bridge.h>
#include <linux/etherdevice.h>
#include <linux/moduleparam.h>

/* One explicitly selected laboratory BSS. Never set bridge flags here.
 * Do not authorize by radio name or change the driver's isolation mode. */
static bool hnat_bss_lab;
module_param_named(bss_lab, hnat_bss_lab, bool, 0400);
MODULE_PARM_DESC(bss_lab, "Allow explicit per-AP WHNAT hairpin tests on an isolated bridge");

static atomic_t hnat_bss_index = ATOMIC_INIT(0);

static bool hnat_bss_port(const struct net_device *port)
{
	return port && dev_net(port) == &init_net && netif_running(port) &&
	       netif_is_bridge_port(port) && br_port_flag_is_set(port, BR_HAIRPIN_MODE) &&
	       !br_port_flag_is_set(port, BR_ISOLATED) &&
	       !br_port_flag_is_set(port, BR_PORT_LOCKED);
}

bool hnat_bss_policy(struct net_device *port, bool enable)
{
	struct net_device *br;
	int id = port->ifindex;

	if (!hnat_bss_lab || id <= 0 || dev_net(port) != &init_net)
		return false;
	if (!enable) {
		if (atomic_cmpxchg(&hnat_bss_index, id, -1) == id) {
			atomic_inc(&hnat_priv->whnat_epoch);
			foe_clear_all_bind_entries();
			atomic_set(&hnat_bss_index, 0);
		}
		return true;
	}
	if (!hnat_bss_port(port) || !IS_WHNAT(port) || READ_ONCE(hnat_priv->passwall_policy))
		return false;
	br = netdev_master_upper_dev_get_rcu(port);
	if (!br || !netif_is_bridge_master(br) || br_vlan_enabled(br))
		return false;
	return atomic_cmpxchg(&hnat_bss_index, 0, id) == 0;
}

static bool hnat_bss_pair(const struct net_device *port, const struct ethhdr *eth)
{
	struct net_device *master;

	if (!hnat_bss_lab || !port || atomic_read(&hnat_bss_index) != port->ifindex)
		return false;
	master = netdev_master_upper_dev_get_rcu((struct net_device *)port);
	return master && netif_is_bridge_master(master) && !br_vlan_enabled(master) &&
	       !READ_ONCE(hnat_priv->passwall_policy) && hnat_bss_port(port) &&
	       is_valid_ether_addr(eth->h_source) &&
	       is_valid_ether_addr(eth->h_dest) &&
	       !ether_addr_equal(eth->h_source, eth->h_dest) &&
	       (eth->h_proto == htons(ETH_P_IP) || eth->h_proto == htons(ETH_P_IPV6));
}
#endif
