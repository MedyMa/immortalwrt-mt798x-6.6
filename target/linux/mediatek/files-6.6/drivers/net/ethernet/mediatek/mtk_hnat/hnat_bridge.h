// SPDX-License-Identifier: GPL-2.0-only
/* A bridge with br_netfilter off has no CT. Keep a separate, optional
 * observation tied to the exact published descriptor. This is never an
 * owner for CT, policy, VIF accounting, or rule credit. All accesses hold
 * the PPE lock. Allocation failure must leave forwarding unchanged. */
struct bridge_sample {
	struct foe_entry identity;
	struct nf_conntrack_tuple tuple;
	u64 generation;
	bool observed;
};

static void bridge_forget(struct hnat_account_ppe *p, struct hnat_slot *s)
{
	if (!s->bridge)
		return;
	__clear_bit(s - p->slots, p->poll_active);
	kfree(s->bridge);
	s->bridge = NULL;
	p->bridge_active--;
}

static bool bridge_matches(struct mtk_hnat *h, u32 ppe, u32 slot)
{
	struct hnat_slot *s = &h->account->ppe[ppe].slots[slot];
	const struct foe_entry *f = &h->foe_table_cpu[ppe][slot];
	const struct bridge_sample *b = s->bridge;
	u32 info = READ_ONCE(f->ipv4_hnapt.info_blk1);

	if (!b || s->owner || s->prepared || b->generation != s->generation ||
	    ((info ^ b->identity.ipv4_hnapt.info_blk1) & GENMASK(31, 8)) ||
	    ((info >> 28) & 3) != BIND)
		return false;
	dma_rmb();
	if (!account_identity(&b->identity, f))
		return false;
	dma_rmb();
	return !((info ^ READ_ONCE(f->ipv4_hnapt.info_blk1)) & GENMASK(31, 8));
}

static void bridge_validate(struct mtk_hnat *h, u32 ppe, u32 slot)
{
	struct hnat_account_ppe *p = &h->account->ppe[ppe];
	struct hnat_slot *s = &p->slots[slot];

	if (s->bridge && !bridge_matches(h, ppe, slot)) {
		p->bridge_stale++;
		bridge_forget(p, s);
	}
}

static void bridge_install(struct mtk_hnat *h, u32 ppe, u32 slot,
			   const struct foe_entry *entry)
{
	struct hnat_account_ppe *p = &h->account->ppe[ppe];
	struct hnat_slot *s = &p->slots[slot];
	struct bridge_sample *b;
	struct nf_conntrack_tuple *t;

	if (s->owner || s->bridge || s->prepared || entry->bfib1.state != BIND ||
	    (!IS_IPV4_HNAPT(entry) && !IS_IPV6_5T_ROUTE(entry)))
		return;
	b = kzalloc(sizeof(*b), GFP_ATOMIC | __GFP_NOWARN);
	if (!b) {
		p->bridge_nomem++;
		return;
	}
	b->generation = s->generation;
	b->identity = *entry;
	t = &b->tuple;
	t->dst.protonum = entry->bfib1.udp ? IPPROTO_UDP : IPPROTO_TCP;
	if (IS_IPV4_HNAPT(entry)) {
		const struct hnat_ipv4_hnapt *v = &entry->ipv4_hnapt;

		t->src.l3num = NFPROTO_IPV4;
		t->src.u3.ip = htonl(v->sip);
		t->dst.u3.ip = htonl(v->dip);
		t->src.u.all = htons(v->sport);
		t->dst.u.all = htons(v->dport);
	} else {
		const struct hnat_ipv6_5t_route *v = &entry->ipv6_5t_route;

		t->src.l3num = NFPROTO_IPV6;
		t->src.u3.ip6[0] = htonl(v->ipv6_sip0);
		t->src.u3.ip6[1] = htonl(v->ipv6_sip1);
		t->src.u3.ip6[2] = htonl(v->ipv6_sip2);
		t->src.u3.ip6[3] = htonl(v->ipv6_sip3);
		t->dst.u3.ip6[0] = htonl(v->ipv6_dip0);
		t->dst.u3.ip6[1] = htonl(v->ipv6_dip1);
		t->dst.u3.ip6[2] = htonl(v->ipv6_dip2);
		t->dst.u3.ip6[3] = htonl(v->ipv6_dip3);
		t->src.u.all = htons(v->sport);
		t->dst.u.all = htons(v->dport);
	}
	s->bridge = b;
	p->bridge_active++;
	__set_bit(slot, p->poll_active);
	bridge_validate(h, ppe, slot);
}
