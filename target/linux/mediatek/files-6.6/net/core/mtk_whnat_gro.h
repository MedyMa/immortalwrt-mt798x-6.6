/* SPDX-License-Identifier: GPL-2.0-only */
/* Included by gro.c after napi_gro_complete(), for built-in NETSYSv3 RX. */
#include <linux/if_vlan.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/ip.h>
#include <net/ipv6.h>

struct mtk_gro_key {
	const u8 *addresses;
	const u8 *ports;
	__be16 family;
	u8 transport;
};

/* Held Ethernet GRO heads still start at the network header. Check that
 * layout rather than assuming skb_network_header() is set before GRO.
 * Never pull data, compute a hash or modify the GRO control block here.
 */
static bool mtk_gro_key_read(const struct sk_buff *skb, struct mtk_gro_key *key)
{
	unsigned int offset;

	if (skb->encapsulation || skb_vlan_tag_present(skb) ||
	    !skb_mac_header_was_set(skb) || skb_headroom(skb) < ETH_HLEN ||
	    skb_mac_header(skb) != skb->data - ETH_HLEN ||
	    eth_hdr(skb)->h_proto != skb->protocol)
		return false;

	key->family = skb->protocol;
	if (key->family == htons(ETH_P_IP)) {
		const struct iphdr *ip = (const struct iphdr *)skb->data;

		offset = sizeof(*ip);
		if (skb_headlen(skb) < offset + sizeof(struct udphdr) || ip->version != 4 ||
		    ip->ihl != 5 || ip_is_fragment(ip))
			return false;
		key->transport = ip->protocol;
		key->addresses = skb->data + offsetof(struct iphdr, saddr);
	} else if (key->family == htons(ETH_P_IPV6)) {
		const struct ipv6hdr *ip6 = (const struct ipv6hdr *)skb->data;

		offset = sizeof(*ip6);
		if (skb_headlen(skb) < offset + sizeof(struct udphdr) || ip6->version != 6)
			return false;
		key->transport = ip6->nexthdr;
		key->addresses = skb->data + offsetof(struct ipv6hdr, saddr);
	} else {
		return false;
	}
	key->ports = skb->data + offset;
	if (key->transport == IPPROTO_TCP)
		return skb_headlen(skb) >= offset + sizeof(struct tcphdr);
	return key->transport == IPPROTO_UDP &&
	       skb_headlen(skb) >= offset + sizeof(struct udphdr);
}

/* Keep unrelated downloads coalesced when a PPE threshold packet needs
 * individual delivery. RX hashes can be absent or change during learning.
 * Plan the entire drain first so an ambiguous head always takes the old
 * full-flush path before any list has changed. Only the NAPI owner runs here.
 */
unsigned int mtk_whnat_gro_flush(struct napi_struct *napi, const struct sk_buff *skb)
{
	unsigned long active = napi->gro_bitmask, drain[GRO_HASH_BUCKETS] = {};
	struct mtk_gro_key key, other;
	struct sk_buff *p, *tmp;
	unsigned int kept = 0;
	unsigned long bucket;

	if (!active)
		return 0;
	if (!mtk_gro_key_read(skb, &key))
		goto full;

	for_each_set_bit(bucket, &active, GRO_HASH_BUCKETS) {
		struct list_head *head = &napi->gro_hash[bucket].list;
		unsigned int pos = 0;

		list_for_each_entry_reverse(p, head, list) {
			if (pos >= BITS_PER_LONG || !mtk_gro_key_read(p, &other))
				goto full;
			if (other.family == key.family && other.transport == key.transport &&
			    !memcmp(other.ports, key.ports, 4) &&
			    !memcmp(other.addresses, key.addresses,
				    key.family == htons(ETH_P_IP) ? 8 : 32))
				drain[bucket] |= BIT(pos);
			else
				kept++;
			pos++;
		}
	}

	for_each_set_bit(bucket, &active, GRO_HASH_BUCKETS) {
		struct gro_list *list = &napi->gro_hash[bucket];
		unsigned long mask = drain[bucket];

		if (!mask)
			continue;
		list_for_each_entry_safe_reverse(p, tmp, &list->list, list) {
			if (mask & 1) {
				skb_list_del_init(p);
				napi_gro_complete(napi, p);
				list->count--;
			}
			mask >>= 1;
			if (!mask)
				break;
		}
		if (!list->count)
			__clear_bit(bucket, &napi->gro_bitmask);
	}
	return kept;
full:
	napi_gro_flush(napi, false);
	return 0;
}
