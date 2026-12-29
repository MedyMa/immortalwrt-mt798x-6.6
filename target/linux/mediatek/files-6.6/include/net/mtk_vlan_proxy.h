/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _NET_MTK_VLAN_PROXY_H
#define _NET_MTK_VLAN_PROXY_H

#include <net/mtk_vlan_bridge.h>
#include <linux/netfilter_bridge.h>
#include <net/tcp.h>

/* br_netfilter already executed INET/PRE_ROUTING. Its ip_sabotage_in
 * skips that hook on local reinjection, so dropping the TPROXY socket
 * here would lose the only assignment. Keep its original ref/destructor.
 * Neither a mark nor a bridge alias by itself grants local access.
 */
static inline bool mtk_vlan_proxy_socket(const struct sk_buff *skb)
{
#if IS_ENABLED(CONFIG_BRIDGE_NETFILTER)
	const struct nf_bridge_info *nf;
	struct net_device *port;
	const struct sock *sk = skb->sk;
	bool keep;

	if (likely(!sk) || skb->destructor != sock_edemux || !skb->mark ||
	    skb->pkt_type != PACKET_HOST || !skb->dev)
		return false;
	nf = nf_bridge_info_get(skb);
	if (!nf || nf->in_prerouting || nf->physoutdev || nf->bridged_dnat ||
	    nf->sabotage_in_done || !net_eq(sock_net(sk), &init_net) ||
	    (sk->sk_family != AF_INET && sk->sk_family != AF_INET6) ||
	    !inet_sk_transparent(sk))
		return false;
	rcu_read_lock();
	port = nf_bridge_get_physindev(skb, &init_net);
	keep = port && mtk_vlan_proxy_bridge(skb->dev) &&
	       netdev_master_upper_dev_get_rcu(port) == skb->dev &&
	       (!strcmp(port->name, "ra0") || !strcmp(port->name, "rai0") ||
		!strcmp(port->name, "rax0"));
	rcu_read_unlock();
	return keep;
#else
	return false;
#endif
}
#endif
