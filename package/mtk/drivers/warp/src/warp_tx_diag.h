/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __WARP_TX_DIAG_H
#define __WARP_TX_DIAG_H

#include <linux/percpu.h>

/* Events, not packet or byte accounting. No pointers survive a TX call. */
#define WARP_TX_EVENTS(X) \
	X(no_device) \
	X(hw_disallowed) \
	X(tx_disabled) \
	X(tx_unbuilt) \
	X(submitted) \
	X(no_hook) \
	X(bad_packet) \
	X(invalid_link) \
	X(short_head) \
	X(invalid_tag) \
	X(head_rate) \
	X(tail_rate_only) \
	X(no_rate) \
	X(hook_call) \
	X(hook_drop)

#define WARP_TX_FIELD(name) u64 name;
struct warp_tx_events {
	WARP_TX_EVENTS(WARP_TX_FIELD)
};
#undef WARP_TX_FIELD

DECLARE_PER_CPU(struct warp_tx_events, warp_tx_stats);
#define warp_tx_count(name) this_cpu_inc(warp_tx_stats.name)

#endif
