/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _NET_MTK_VLAN_BRIDGE_H
#define _NET_MTK_VLAN_BRIDGE_H

#include <linux/netdevice.h>
#include <net/net_namespace.h>

/* Canonical VID suffix only. Both names and aliases are NUL terminated. */
static inline u16 mtk_vlan_vid_suffix(const char *p)
{
	unsigned int vid = 0;

	if (*p == '0')
		return 0;
	for (; *p; p++) {
		if (*p < '0' || *p > '9')
			return 0;
		vid = vid * 10 + (*p - '0');
		if (vid > 4094)
			return 0;
	}
	return vid >= 2 ? vid : 0;
}

/* Same per-bridge opt-in as vlan-bridge. The caller holds RCU. */
static inline u16 mtk_vlan_alias_vid(const struct net_device *dev,
				     const char *prefix, size_t len)
{
	const struct dev_ifalias *alias;

	if (!dev || !netif_is_bridge_master(dev) || !net_eq(dev_net(dev), &init_net))
		return 0;
	alias = rcu_dereference(dev->ifalias);
	if (!alias || strncmp(alias->ifalias, prefix, len))
		return 0;
	return mtk_vlan_vid_suffix(alias->ifalias + len);
}

/* Only the full bridge alias opts into PPE learning. The independent
 * software alias authorizes socket retention, never hardware binding.
 */
static inline u16 mtk_vlan_bridge_vid(const struct net_device *dev)
{
	return mtk_vlan_alias_vid(dev, "vlan-bridge:", sizeof("vlan-bridge:") - 1);
}

static inline bool mtk_vlan_proxy_bridge(const struct net_device *dev)
{
	return mtk_vlan_bridge_vid(dev) ||
	       mtk_vlan_alias_vid(dev, "vlan-proxy:", sizeof("vlan-proxy:") - 1);
}

#endif
