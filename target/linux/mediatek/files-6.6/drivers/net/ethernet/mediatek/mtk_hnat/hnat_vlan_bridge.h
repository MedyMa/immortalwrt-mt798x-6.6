/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_HNAT_VLAN_BRIDGE_H
#define MTK_HNAT_VLAN_BRIDGE_H

/* The service opts in one upper bridge per VID. All callers hold RCU.
 * Only the VLAN device supplies the VID. Neither a name nor an alias
 * alone authorizes a hardware entry.
 */
static bool hnat_vlan_bridge_enabled(const struct net_device *upper,
				     const struct net_device *vlan)
{
	const struct dev_ifalias *alias = rcu_dereference(upper->ifalias);
	char marker[sizeof("vlan-bridge:4094")], name[IFNAMSIZ];
	u16 vid = vlan_dev_vlan_id(vlan);

	if (!alias || vid < 2 || vid >= VLAN_VID_MASK)
		return false;
	snprintf(marker, sizeof(marker), "vlan-bridge:%u", vid);
	snprintf(name, sizeof(name), "br-wan.%u", vid);
	return !strcmp(alias->ifalias, marker) && !strcmp(vlan->name, name);
}

/* A tagged frame on the lower bridge can be a second traversal of the
 * same flow. Suppress learning for nested bridge VLANs even if the upper
 * has just lost its opt-in. Leave unrelated trunk VLANs alone.
 */
static bool hnat_vlan_bridge_lower_pass(const struct net_device *port,
					const struct flow_offload_vlan_stack *vlans)
{
	struct net_device *master, *vlan;

	if (!vlans->count)
		return false;
	master = netdev_master_upper_dev_get_rcu((struct net_device *)port);
	if (!master || strcmp(master->name, "br-wan"))
		return false;
	vlan = __vlan_find_dev_deep_rcu(master, vlans->tag[0].proto,
					vlans->tag[0].tci & VLAN_VID_MASK);
	return vlan && netif_is_bridge_port(vlan);
}

static bool hnat_vlan_bridge_stacked(const struct net_device *dev)
{
	return dev && is_vlan_dev(dev) && netif_is_bridge_master(vlan_dev_real_dev(dev));
}

/* The upper bridge sees Ethernet, not the tag on the wire. Prove the
 * specific one-tag topology in both directions under RCU. Never hold
 * device pointers across the pending WARP interval.
 */
static int hnat_vlan_bridge_lower(const struct net_device *vlan, const u8 *gateway)
{
	const struct flow_offload_vlan_stack none = {};
	struct net_device *lower, *wire, *upper, *other;

	if (!is_vlan_dev(vlan) || dev_net(vlan) != &init_net ||
	    !netif_running(vlan) || !netif_is_bridge_port(vlan) ||
	    vlan_dev_vlan_proto(vlan) != htons(ETH_P_8021Q) ||
	    !(vlan_dev_priv(vlan)->flags & VLAN_FLAG_REORDER_HDR))
		return 0;
	upper = netdev_master_upper_dev_get_rcu((struct net_device *)vlan);
	lower = vlan_dev_priv(vlan)->real_dev;
	if (!upper || !netif_is_bridge_master(upper) || !netif_running(upper) ||
	    br_vlan_enabled(upper) || !hnat_vlan_bridge_enabled(upper, vlan) ||
	    !lower || !netif_is_bridge_master(lower) || strcmp(lower->name, "br-wan") ||
	    !netif_running(lower) || br_vlan_enabled(lower) ||
	    !is_valid_ether_addr(gateway))
		return 0;
	wire = dev_get_by_name_rcu(&init_net, "eth2");
	if (!wire || !netif_running(wire) || !netif_carrier_ok(wire) ||
	    !netif_is_bridge_port(wire) || netdev_master_upper_dev_get_rcu(wire) != lower)
		return 0;
	other = dev_get_by_name_rcu(&init_net, "wan");
	if (other && netif_running(other) && netif_carrier_ok(other) &&
	    netdev_master_upper_dev_get_rcu(other) == lower)
		return 0;
	return hnat_bridge_egress(wire, gateway, &none) ? wire->ifindex : 0;
}

/* Capture identity only under the publication lock. Revalidate both
 * FDBs outside it at TX completion. The earlier path check validated VID.
 */
static bool hnat_vlan_bridge_pin(struct hnat_whnat_pin *pin, bool authorized)
{
	struct net_device *in = dev_get_by_index_rcu(&init_net, pin->ingress);
	struct net_device *wire;

	if (!in || is_vlan_dev(in) != authorized)
		return false;
	if (!authorized)
		return true;
	wire = dev_get_by_name_rcu(&init_net, "eth2");
	if (!wire)
		return false;
	pin->vlan_bridge_wire = wire->ifindex;
	pin->vlan_bridge_vid = vlan_dev_vlan_id(in);
	return true;
}

static bool hnat_vlan_bridge_pair(struct sk_buff *skb, struct net_device *in,
				  const struct net_device *out, const struct hnat_frame *frame)
{
	enum ip_conntrack_info info;
	struct nf_conn *ct = nf_ct_get(skb, &info);
	const struct ethhdr *eth = eth_hdr(skb);
	const struct net_device *vlan;
	const u8 *gateway;
#if IS_ENABLED(CONFIG_BRIDGE_NETFILTER)
	const struct nf_bridge_info *bridge = nf_bridge_info_get(skb);

	/* A CT alone could come from native bridge conntrack without ever
	 * traversing the inet prerouting policy. Require br_netfilter proof.
	 */
	if (!bridge || bridge->bridged_dnat || nf_bridge_get_physoutdev(skb) != out ||
	    nf_bridge_get_physindev(skb, &init_net) != in)
		return false;
#else
	return false;
#endif
#if defined(CONFIG_MEDIATEK_NETSYS_V3)
	if (skb_hnat_tops(skb) || skb_hnat_cdrt(skb) || skb_hnat_is_pppoe(skb) ||
	    skb_hnat_is_decap(skb) || skb_hnat_is_decrypt(skb) ||
	    mtk_npu_rx_meta_find(skb))
		return false;
#endif
	if (!in || skb->dev != out || !netif_running(in) || !netif_running(out) ||
	    eth->h_proto != frame->protocol || skb_sec_path(skb) ||
	    (skb_dst(skb) && dst_xfrm(skb_dst(skb))) ||
	    frame->vlans.count || frame->pppoe_sid || skb_vlan_tag_present(skb) ||
	    skb->encapsulation || skb->sk || skb->mark ||
	    !hnat_account_enabled(hnat_priv) || !ct || info == IP_CT_UNTRACKED ||
	    nf_ct_is_template(ct) || !nf_ct_is_confirmed(ct) || nf_ct_is_dying(ct) ||
	    (READ_ONCE(ct->status) & IPS_NAT_MASK) ||
	    !test_bit(IPS_SEEN_REPLY_BIT, &ct->status) ||
	    ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.u.all == htons(53) ||
	    ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u.all == htons(53) ||
#if IS_ENABLED(CONFIG_NF_CONNTRACK_MARK)
	    READ_ONCE(ct->mark) ||
#endif
	    (nf_ct_protonum(ct) != IPPROTO_TCP && nf_ct_protonum(ct) != IPPROTO_UDP) ||
	    hnat_passwall_skip(hnat_priv, skb))
		return false;
	if (is_vlan_dev(in) && IS_WHNAT(out) && !is_vlan_dev(out)) {
		vlan = in;
		gateway = eth->h_source;
	} else if (is_vlan_dev(out) && IS_WHNAT(in) && !is_vlan_dev(in)) {
		vlan = out;
		gateway = eth->h_dest;
	} else {
		return false;
	}
	return hnat_vlan_bridge_lower(vlan, gateway) != 0;
}

/* Check the real result of VLAN -> bridge -> GMAC resolution. Do not
 * construct a VID from an interface name or tag a Wi-Fi TX.
 */
static bool hnat_vlan_bridge_output(const struct flow_offload_hw_path *path,
				    const struct ethhdr *eth, const struct net_device *port)
{
	const struct net_device *vlan;

	if (!path->dev)
		return false;
	if (IS_WHNAT(path->dev))
		return path->dev == port && !path->vlans.count &&
		       !(path->flags & BIT(DEV_PATH_VLAN));
	vlan = path->vlan_dev[0];
	return vlan && vlan == port && is_vlan_dev(vlan) &&
	       path->vlans.count == 1 && (path->flags & BIT(DEV_PATH_VLAN)) &&
	       path->vlans.tag[0].proto == htons(ETH_P_8021Q) &&
	       (path->vlans.tag[0].tci & VLAN_VID_MASK) == vlan_dev_vlan_id(vlan) &&
	       hnat_vlan_bridge_lower(vlan, eth->h_dest) == path->dev->ifindex;
}
#endif
