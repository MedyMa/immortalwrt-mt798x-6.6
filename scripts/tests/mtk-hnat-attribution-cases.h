/* SPDX-License-Identifier: GPL-2.0 */
/* Includes the real driver functions and the shared read-clear MMIO fixture. */
static void clear_slot(unsigned int slot)
{
	struct hnat_account_ppe *p = &ctx.ppe[0];

	spin_lock_bh(&p->lock);
	account_clear_locked(&h, 0, slot, false, false);
	spin_unlock_bh(&p->lock);
	flush_rcu();
}

int main(void)
{
	struct hnat_account_ppe *p = &ctx.ppe[0];
	struct foe_entry candidate = prepared(2);
	struct sk_buff other = { &ct[1], IP_CT_ESTABLISHED };
	struct hnat_accounting d;
	u64 gen;
	bool accepted;

	setup();
	bind(0, 0, false);
	gen = slots[0][0].generation;
	hardware[0][0] = (struct hnat_accounting){900, 7};
	assert(hnat_account_commit(&h, 0, 0, &other, &candidate, false, false, 0, &accepted));
	check(!accepted && slots[0][0].generation == gen && slots[0][0].owner &&
	      slots[0][0].owner->ct == &ct[0] && hardware[0][0].bytes == 900,
	      "stale publication retains the bound owner and unread MIB");
	check(!confirm(0, 1, gen) && slots[0][0].owner,
	      "duplicate confirmation cannot retire an active owner");
	clear_slot(0);
	check(ct[0].acct.counter[0].bytes.value == 900 && p->ct_written_packets == 7 &&
	      !ct[1].acct.counter[0].bytes.value, "final sample goes to the incumbent exactly once");

	bind(1, 0, true);
	gen = slots[0][1].generation;
	check(!confirm(1, 1, gen) && slots[0][1].prepared && slots[0][1].owner,
	      "foreign confirmation leaves the original prefill intact");
	hnat_account_abort_prefill(&h, 0, 1, gen - 1);
	hardware[0][1] = (struct hnat_accounting){70, 1};
	check(confirm(1, 0, gen), "the original prefill can still bind after a stale abort");
	hnat_account_abort_prefill(&h, 0, 1, gen);
	check(slots[0][1].owner && !slots[0][1].prepared, "late abort cannot touch confirmed binding");
	hardware[0][1] = (struct hnat_accounting){250, 2};
	read_mode = 2;
	spin_lock_bh(&p->lock);
	assert(!drain_locked(&h, 0, 1, &d));
	spin_unlock_bh(&p->lock);
	read_mode = 0;
	check(!slots[0][1].owner && p->stale_owner == 1 &&
	      p->unowned.bytes == 250 && p->prefill.bytes == 70,
	      "identity change during read separates unattributed MIB from prefill");
	clear_slot(1);

	gen = p->unknown_loss;
	clear_slot(2);
	bind(2, 2, true);
	hnat_account_abort_prefill(&h, 0, 2, slots[0][2].generation);
	check(!slots[0][2].prepared && !slots[0][2].owner && p->unknown_loss == gen,
	      "empty and prefill-only retirements do not count as an unknown hardware tail");

	bind(3, 3, false);
	h.nf_stat_en = 0;
	hardware[0][3] = (struct hnat_accounting){120, 3};
	clear_slot(3);
	check(p->no_ct.bytes == 120 && p->no_ct.packets == 3, "pending CT credit classified on retirement");
	check(p->mib_read.bytes == 1340 && p->mib_read.packets == 13 &&
	      p->discarded_bytes == 440 && p->discarded_packets == 6 &&
	      p->mib_read.bytes == p->ct_written_bytes + p->discarded_bytes &&
	      p->mib_read.packets == p->ct_written_packets + p->discarded_packets,
	      "measured hardware totals reconcile without crediting unrelated connections");
	bind(0, 0, false);
	gen = p->unknown_loss;
	read_mode = 2;
	clear_slot(0);
	read_mode = 0;
	check(p->unknown_loss == gen + 1, "reuse during a final clear counts one unknown tail");

	bind(0, 0, false);
	gen = p->unknown_loss;
	read_mode = 2;
	spin_lock_bh(&p->lock);
	retire_dying_locked(&h, 0, 0);
	spin_unlock_bh(&p->lock);
	read_mode = 0;
	check(p->unknown_loss == gen + 1, "a dying flow losing its identity counts one unknown tail");
	flush_rcu();
	check(owner_allocs == owner_frees && !lock_depth, "references and locks balance");
	return failures ? 1 : 0;
}
