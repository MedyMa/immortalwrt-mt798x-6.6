// SPDX-License-Identifier: GPL-2.0-only
/* Opt-in TOPS header classifier. No PCE, forwarding or DMA changes. */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/ktime.h>
#include <linux/in.h>
#include <linux/if_ether.h>
#include <linux/math64.h>
#include <linux/seq_file.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "npu/internal.h"
#include "npu/mbox.h"
#include "npu/tdma.h"
#include "npu/netsys.h"
#include <linux/workqueue.h>
#include "npu/mcu.h"
#include "npu/mirror.h"
#include "npu/procfs.h"
#include "npu/mirror-abi.h"

MODULE_INFO(mtk_acc6_receipt, "1");
MODULE_INFO(mtk_asm_receipt, "1");

#define MIRROR_PAGE 0xd000U
#define MIRROR_OFFSET (CLUST_L2SRAM_COM + MIRROR_PAGE)
#define MIRROR_COOKIE 0x52345031U
#define ACCOUNT_TAG 0x36434341U
#define FLOW_TAG 0x35464c57U
#define MIRROR_MAGIC 0x52344d31U

static u32 mirror_generation;
static DEFINE_MUTEX(mirror_lock);
static struct proc_dir_entry *endpoint;
static struct proc_dir_entry *load_endpoint;
static bool running, fault, negotiated;
static u64 next_ns;
static u32 sequence;
static struct mailbox_dev mirror_core = MBOX_SEND_OFFLOAD_DEV(0, NET);

/* CX0 CCOUNT advances at the offload clock. Keep a rolling window
 * independent of proc reader frequency and longer than a slow sample gap.
 * Slots are dated, so stopping the sampler needs no timer or cleanup work.
 */
#define SLOT_NS (NSEC_PER_SEC / 4)
#define LOAD_SLOTS 24
struct cycle_slot {
	u64 slot;
	u64 cycles;
};

struct mirror_load {
	u64 cycles;
	u64 busy_ns;
	u64 window_ns;
	u32 milli;
};

static struct cycle_slot slots[LOAD_SLOTS];
static u64 started_ns;
static u32 clock_hz;

static void record_cycles(u32 elapsed)
{
	u64 slot = div_u64(ktime_get_ns(), SLOT_NS);
	struct cycle_slot *s = &slots[slot % LOAD_SLOTS];

	if (s->slot != slot) {
		s->slot = slot;
		s->cycles = 0;
	}
	s->cycles += elapsed;
}

static struct mirror_load recent_load(void)
{
	struct mirror_load load = {};
	u64 now = ktime_get_ns(), slot = div_u64(now, SLOT_NS);
	u64 first = slot >= LOAD_SLOTS ? slot - LOAD_SLOTS + 1 : 0;
	u64 start = max_t(u64, started_ns, first * SLOT_NS);
	unsigned int i;

	lockdep_assert_held(&mirror_lock);
	if (!running || fault || now <= start)
		return load;
	load.window_ns = now - start;
	for (i = 0; i < LOAD_SLOTS; i++)
		if (slots[i].slot >= first && slots[i].slot <= slot)
			load.cycles += slots[i].cycles;

	if (load.cycles && clock_hz) {
		load.busy_ns = mul_u64_u32_div(load.cycles, NSEC_PER_SEC, clock_hz);
		load.milli = clamp_t(u64, div64_u64(load.busy_ns * 100000,
						    load.window_ns), 1, 100000);
	}
	return load;
}

int mtk_npu_mirror_milli(void)
{
	struct mirror_load load;
	int milli;

	mutex_lock(&mirror_lock);
	load = recent_load();
	/* An unclocked batch is missing data until it ages out. Stock
	 * firmware has no batches and continues to use raw TRM alone.
	 */
	milli = load.cycles && !clock_hz ? -ENODATA : (int)load.milli;
	mutex_unlock(&mirror_lock);
	return milli;
}

static int load_show(struct seq_file *s, void *unused)
{
	struct mirror_load load;
	u32 hz;

	mutex_lock(&mirror_lock);
	load = recent_load();
	hz = clock_hz;
	mutex_unlock(&mirror_lock);
	if (!hz || !load.window_ns)
		return -ENODATA;
	seq_printf(s, "clock_hz=%u cycles=%llu busy_ns=%llu window_ns=%llu core0_milli=%u\n",
		   hz, load.cycles, load.busy_ns, load.window_ns, load.milli);
	return 0;
}

static bool available(void);

/* Separate RX-task image only. Opening starts one bounded observation.
 * Releasing the fd, including on SIGKILL, revokes the generation. Never
 * write descriptors or any DMA registers, even on a timeout or reset. */
/* Joint ReBB image: code at e000..f3ff, 24 aligned lines for RX. */
#define RX_CONTROL (CLUST_L2SRAM_COM + 0xf400)
#define RX_SIZE 3072
#define RX_LINE 128
#define RX_LIMIT 512
#define RX_DESC_SLOTS 52
#define RX_HITS_LINE 13
#define RX_BANK_LINE 17
struct rx_dest {
	u32 mac, tail, volume;
};
struct rx_hits {
	u32 generation, frames[9], bytes[9], end;
	struct rx_dest dest[3];
	u32 egress, total;
};
/* Only the seal builder needs keys. Never cache or export MACs. */
struct rx_report {
	u32 frames[9], bytes[9], ring[TDMA_RING_NUM][3], clients[TDMA_RING_NUM * 3];
};
static bool rx_rules, rx_joint;
static struct rx_report rx_totals;
/* The first four words match RX_PROGRESS_CX. Append the ring masks of
 * completed frames, WDMA, verified copies and intact train markers. */
#define RX_PROGRESS_RINGS _IOR('R', 0x76, __u32[8])
/* Optional fourth progress word, scoped to the same sealed file. */
#define RX_PROGRESS_CX _IOR('R', 0x76, __u32[4])
/* Diagnostic only. A nonzero random cookie enables the UDP test train
 * in an already opened 1:1 RX window. Never program forwarding here. */
#define RX_TRAIN_SET _IOW('R', 0x7a, __u32[2])
#define RX_TRAIN_GET _IOR('R', 0x7b, __u32[7])
/* Same seal, with full unicast frame and byte totals appended. */
#define RX_TRAIN_COPIES _IOR('R', 0x7b, __u32[9])
/* v1: eight seal words and twelve counters/masks per ring. The ASM
 * selector is explicit so a multicast seal cannot pass as unicast. */
#define RX_TRAIN_RINGS _IOR('R', 0x7b, __u32[56])
/* Opt in on the RX owner's fd only. A generation stamp authorizes
 * ordinary unicast processing. Never enable it at module load. */
#define RX_UNICAST_SET _IOW('R', 0x7c, __u32[2])
#define RX_UNICAST_GET _IOR('R', 0x7d, __u32[9])
/* Optional private rule bank. Counters start with unmatched TCP/UDP,
 * then first match 1..8. Never expose the bank or packet addresses. */
#define RX_RULES_SET _IOW('R', 0x7c, __u32[50])
#define RX_RULES_GET _IOR('R', 0x7d, __u32[27])
/* Explicit opt-in. No legacy fallback. Same 27 words plus verified CX0
 * batches, three packed volumes per ring and 12 anonymous byte sums. */
#define RX_JOINT_SET _IOW('R', 0x7e, __u32[50])
#define RX_JOINT_GET _IOR('R', 0x7f, __u32[52])
/* Separate ABI for HNAT ASM. Never let a multicast
 * receipt satisfy a legacy or extended unicast query. Source is the
 * four network-order octets as a little-endian word, as read by RX. */
#define RX_ASM_SET _IOW('R', 0x7a, __u32[3])
#define RX_ASM_GET _IOR('R', 0x7b, __u32[10])
/* Immutable while the RX observer is installed. This controls only the
 * private header sample, never the forwarding or the original DMA ring. */
static unsigned int rx_sample_shift;
module_param(rx_sample_shift, uint, 0444);
MODULE_PARM_DESC(rx_sample_shift, "TDMA sample one in 2^n completions per ring (0..8)");

static u32 rx_asm_source;
static bool rx_unicast;
static u32 rx_token;
static struct proc_dir_entry *rx_endpoint, *rx_progress_endpoint;
static struct file *rx_owner;
static u64 rx_start;
static u32 rx_generation, rx_active_generation;

/* HNAT pins this optional symbol for the lifetime of a probe window.
 * Registration checks the exact open file. The bind path only checks
 * the generation and MCU state, without sleeping or accessing MMIO. */
u32 mtk_npu_mirror_rx_generation(struct file *file)
{
	u32 generation = 0;

	if (!file) {
		/* Reset/shutdown can begin before rx_stop() gets the mutex. */
		generation = smp_load_acquire(&rx_active_generation);
		if (!mtk_npu_is_ready() || !mtk_npu_mcu_alive())
			return 0;
		return generation;
	}
	mutex_lock(&mirror_lock);
	if (file == rx_owner && available() && mtk_npu_fw_rx_capable() &&
	    ktime_get_ns() - rx_start < NSEC_PER_SEC &&
	    readl(npu.base + RX_CONTROL) == rx_generation)
		generation = rx_generation;
	mutex_unlock(&mirror_lock);
	return generation;
}
EXPORT_SYMBOL_GPL(mtk_npu_mirror_rx_generation);

/* Only a fresh, 1:1 marked unicast window can authorize a targeted PS
 * sample. No legacy, multicast or classifier-only session qualifies. */
u32 mtk_npu_mirror_train_generation(struct file *file, u32 token)
{
	u32 generation = 0;

	mutex_lock(&mirror_lock);
	if (file && file == rx_owner && token && rx_token == token &&
	    !rx_unicast && !rx_asm_source && !rx_sample_shift &&
	    available() && mtk_npu_fw_rx_capable() &&
	    ktime_get_ns() - rx_start < NSEC_PER_SEC &&
	    readl(npu.base + RX_CONTROL) == rx_generation)
		generation = rx_generation;
	mutex_unlock(&mirror_lock);
	return generation;
}
EXPORT_SYMBOL_GPL(mtk_npu_mirror_train_generation);

static void rx_timeout(struct work_struct *work);
static DECLARE_DELAYED_WORK(rx_watchdog, rx_timeout);

struct rx_sample {
	u32 generation, frames, bytes, classes, wdma, ipv4, ipv6, arp, vlan;
	u32 rejected, attempts, cycles, end;
	u32 from_wdma, to_wdma, both, wifi_bytes, wifi_ipv4, wifi_ipv6, wifi_arp, wifi_vlan;
	u32 peak_pending, partial;
	u32 head, seen, candidates, shift;
	union {
		struct { u32 marks, copies, upstream, downstream, peer; };
		struct { u32 copied_bytes, digest, directions, tcp, udp; };
	};
};

/* Reuse the two mandatory layout checks. Index movement is evidence of
 * queue activity, never a packet count (wraps and non-Wi-Fi are possible).
 * Publish only the latest successfully sealed window. No MMIO on reads. */
static struct mtk_tdma_rx_cursor rx_pending, rx_begin, rx_finish;
static u32 rx_sealed_generation;
static u32 rx_cx_batches, rx_cx_sealed;
static struct rx_sample rx_sealed[TDMA_RING_NUM];
static u64 rx_end_ns;
static bool rx_sealed_unicast;

/* QDMA and WDMA can overlap. Only the two upper ten-bit counters
 * partition WDMA, and only while the normal unicast pass is active.
 */
static u32 rx_group(const struct rx_sample *r)
{
	return (r->classes >> 10) & 1023;
}

static u32 rx_outside(const struct rx_sample *r)
{
	return (r->classes >> 20) & 1023;
}

static int rx_progress_show(struct seq_file *s, void *unused)
{
	unsigned int i;
	u64 age;
	int ret = -ENODATA;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	mutex_lock(&mirror_lock);
	age = ktime_get_ns() - rx_end_ns;
	if (!rx_end_ns || !running || fault || !mtk_npu_is_ready() ||
	    !mtk_npu_mcu_alive() || age > 5 * NSEC_PER_SEC)
		goto out;
	seq_puts(s, "# tdma-progress-v1 generation age_ms ring crx_start crx_end drx_start drx_end attempts frames wdma\n");
	for (i = 0; i < TDMA_RING_NUM; i++)
		seq_printf(s, "%u %u %u %u %u %u %u %u %u %u\n",
			   rx_sealed_generation, (u32)div_u64(age, NSEC_PER_MSEC), i,
			   rx_begin.crx[i], rx_finish.crx[i],
			   rx_begin.drx[i], rx_finish.drx[i],
			   rx_sealed[i].attempts, rx_sealed[i].frames, rx_sealed[i].wdma);
	ret = 0;
out:
	mutex_unlock(&mirror_lock);
	return ret;
}

/* Shared with the word-only Xtensa RX task. The per-ring maximum is
 * 512 frames of 1600 bytes, so neither field can carry into the next. */
static bool rx_copy_valid(const struct rx_sample *r, u32 n, u32 bytes)
{
	return n <= r->wdma && bytes >= n * 16 && bytes <= n * 1600 &&
	       bytes + (r->wdma - n) * 16 <= r->wifi_bytes &&
	       r->wifi_bytes <= bytes + (r->wdma - n) * 1600;
}

static bool rx_payload_valid(const struct rx_sample *r)
{
	u32 marked = r->marks & 0xffff, corrupt = r->marks >> 16;
	u32 copies = r->copies >> 20, bytes = r->copies & 0xfffff;

	if (rx_unicast) {
		u32 up = r->directions & 1023, down = (r->directions >> 10) & 1023;
		u32 peer = r->directions >> 20;
		u32 n = up + down + peer;

		return !rx_token && n + rx_group(r) + rx_outside(r) == r->wdma &&
		       peer <= r->both &&
		       (u64)r->tcp + r->udp <= min(n, r->wifi_ipv4 + r->wifi_ipv6) &&
		       (u64)up + r->both <= r->from_wdma &&
		       (u64)down + r->both <= r->to_wdma &&
		       (n || !r->digest) && rx_copy_valid(r, n, r->copied_bytes);
	}
	if (rx_asm_source && (r->downstream || r->peer || copies + corrupt != marked))
		return false;
	return (rx_token || (!marked && !copies)) && marked <= r->wdma &&
	       corrupt <= marked && marked - corrupt <= copies &&
	       copies <= r->wdma - corrupt && rx_copy_valid(r, copies, bytes) &&
	       hweight32(r->upstream) <= r->from_wdma - r->both &&
	       hweight32(r->downstream) <= r->to_wdma - r->both &&
	       hweight32(r->peer) <= r->both &&
	       hweight32(r->upstream) + hweight32(r->downstream) +
	       hweight32(r->peer) <= marked - corrupt &&
	       (!!(r->upstream | r->downstream | r->peer) ==
		(marked != corrupt));
}

static void rx_stop(void)
{
	lockdep_assert_held(&mirror_lock);
	if (!rx_owner)
		return;
	smp_store_release(&rx_active_generation, 0);
	writel(0, npu.base + RX_CONTROL);
	writel(0, npu.base + RX_CONTROL + 12);
	readl(npu.base + RX_CONTROL);
	rx_owner = NULL;
	rx_end_ns = 0;
	cancel_delayed_work(&rx_watchdog);
}

/* Never wait for the watchdog while holding mirror_lock. A stale
 * invocation cannot disarm a newly opened window. */
static void rx_timeout(struct work_struct *work)
{
	mutex_lock(&mirror_lock);
	if (rx_owner) {
		u64 age = ktime_get_ns() - rx_start;

		if (age >= 5 * NSEC_PER_SEC)
			rx_stop();
		else
			mod_delayed_work(system_wq, &rx_watchdog,
					 nsecs_to_jiffies(5 * NSEC_PER_SEC - age) + 1);
	}
	mutex_unlock(&mirror_lock);
}

static int rx_release(struct inode *inode, struct file *file)
{
	mutex_lock(&mirror_lock);
	if (rx_owner == file)
		rx_stop();
	mutex_unlock(&mirror_lock);
	return single_release(inode, file);
}

/* Require the complete distribution to reconcile with the same ring.
 * A late writer can publish only one of the two lines before close. */
static bool rx_collect(struct rx_report *sum, struct rx_dest *keys,
		       unsigned int ring, const struct rx_sample *r)
{
	void __iomem *line = npu.base + RX_CONTROL + RX_LINE * (RX_HITS_LINE + ring);
	struct rx_hits a, b;
	u32 frames = 0, bytes = 0, rest;
	unsigned int i;

	if (rx_joint ? !r->directions : (!r->tcp && !r->udp))
		return true;
	memcpy_fromio(&a, line, sizeof(a));
	memcpy_fromio(&b, line, sizeof(b));
	if (memcmp(&a, &b, sizeof(a)) || a.generation != rx_generation ||
	    a.end != ~rx_generation)
		return false;
	for (i = 0; i < ARRAY_SIZE(a.frames); i++) {
		u32 n = a.frames[i], size = a.bytes[i];

		if (n > RX_LIMIT || size < 16 * n || size > 1600 * n)
			return false;
		frames += n;
		bytes += size;
		sum->frames[i] += n;
		sum->bytes[i] += size;
	}
	if (frames != r->tcp + r->udp)
		return false;
	rest = (r->directions & 1023) + ((r->directions >> 10) & 1023) +
	       (r->directions >> 20) - frames;
	if (bytes + 16 * rest > r->copied_bytes ||
	    r->copied_bytes > bytes + 1600 * rest)
		return false;
	if (rx_joint) {
		u32 up = r->directions & 1023, out = ((r->directions >> 10) & 1023) +
						  (r->directions >> 20);
		u32 size = a.egress & 0xfffff, nf = 0, nb = 0;

		/* Reconcile the two independently flushed lines even for
		 * non-IP and uplink-only traffic. All sums fit in 32 bits. */
		if (a.total != ((up + out) << 20) + r->copied_bytes ||
		    (a.egress >> 20) != out || size < 16 * out || size > 1600 * out ||
		    size + 16 * up > r->copied_bytes || r->copied_bytes > size + 1600 * up)
			return false;
		for (i = 0; i < ARRAY_SIZE(a.dest); i++) {
			const struct rx_dest *d = &a.dest[i];
			u32 n = d->volume >> 20, len = d->volume & 0xfffff;
			unsigned int j;

			if (!d->volume && !(d->mac | d->tail))
				continue;
			if (!n || (i && !a.dest[i - 1].volume) || !(d->mac | d->tail) ||
			    (d->mac & 1) || d->tail > 65535 || len < 16 * n || len > 1600 * n)
				return false;
			for (j = 0; j < i; j++)
				if (a.dest[j].mac == d->mac && a.dest[j].tail == d->tail)
					return false;
			for (j = 0; j < ARRAY_SIZE(sum->clients); j++) {
				if (!sum->clients[j] ||
				    (keys[j].mac == d->mac && keys[j].tail == d->tail)) {
					keys[j] = *d;
					sum->clients[j] += len;
					break;
				}
			}
			if (j == ARRAY_SIZE(sum->clients))
				return false;
			nf += n;
			nb += len;
		}
		/* A full table or a zero address leaves explicit residuals. */
		if (nf > out || nb + 16 * (out - nf) > size || size > nb + 1600 * (out - nf))
			return false;
		sum->ring[ring][0] = a.total;
		sum->ring[ring][1] = a.egress;
		sum->ring[ring][2] = (nf << 20) + nb;
	}
	return true;
}

/* Compare all committed completions (including the backlog at open)
 * with the producer. Equal indices can hide whole laps. A firmware
 * retirement gap is conclusive even if the endpoints line up. */
static bool rx_gap(const struct rx_sample *r, u32 initial_crx, u32 final_drx)
{
	return (r->classes & BIT(31)) ||
	       (initial_crx + 1 + r->candidates) % RX_DESC_SLOTS != final_drx;
}

static int rx_show(struct seq_file *s, void *unused)
{
	struct rx_sample row[TDMA_RING_NUM] = {};
	struct rx_report totals = {};
	struct rx_dest keys[TDMA_RING_NUM * 3] = {};
	struct mtk_tdma_rx_cursor finish;
	unsigned int i;
	int ret = -ENODATA;

	mutex_lock(&mirror_lock);
	if (!rx_owner || s->file != rx_owner)
		goto out;
	rx_stop();
	if (!available() || !mtk_npu_fw_rx_capable() || !mtk_npu_tdma_rx_layout(&finish) ||
	    ktime_get_ns() - rx_start > 5 * NSEC_PER_SEC)
		goto out;
	/* A writer can still be finishing the last cache line. Fail closed
	 * on an unstable snapshot. Never spin waiting on firmware. */
	for (i = 0; i < ARRAY_SIZE(row); ++i) {
		void __iomem *line = npu.base + RX_CONTROL + (i + 1) * RX_LINE;
		struct rx_sample *r = row + i, again;

		memcpy_fromio(r, line, sizeof(*r));
		memcpy_fromio(&again, line, sizeof(again));
		if (memcmp(r, &again, sizeof(again)))
			goto out;
		if (r->generation != rx_generation) {
			memset(r, 0, sizeof(*r));
			continue;
		}
		if (r->end != ~rx_generation || !r->attempts || r->attempts > RX_LIMIT ||
		    r->shift != rx_sample_shift || r->candidates > r->attempts ||
		    r->both > r->from_wdma || r->both > r->to_wdma ||
		    r->rejected > r->attempts - r->candidates ||
		    r->frames != DIV_ROUND_UP(r->candidates, 1U << r->shift) ||
		    r->peak_pending >= 52 || (r->frames && !r->peak_pending) ||
		    r->partial < r->rejected || r->partial > r->attempts ||
		    (r->classes & BIT(30)) || (r->classes & 1023) > r->frames ||
		    r->wdma > r->frames ||
		    rx_group(r) + rx_outside(r) > r->wdma || r->vlan > r->frames ||
		    (u64)r->ipv4 + r->ipv6 + r->arp > r->frames ||
		    r->bytes < 16 * r->frames || r->bytes > 1600 * r->frames ||
		    r->from_wdma > r->wdma || r->to_wdma > r->wdma ||
		    r->from_wdma + r->to_wdma != r->both + r->wdma ||
		    !rx_payload_valid(r) ||
		    r->wifi_bytes < 16 * r->wdma || r->wifi_bytes > 1600 * r->wdma ||
		    r->wifi_bytes + 16 * (r->frames - r->wdma) > r->bytes ||
		    r->bytes > r->wifi_bytes + 1600 * (r->frames - r->wdma) ||
		    r->wifi_ipv4 > r->ipv4 || r->wifi_ipv6 > r->ipv6 ||
		    r->wifi_arp > r->arp || r->wifi_vlan > min(r->vlan, r->wdma) ||
		    r->vlan - r->wifi_vlan > r->frames - r->wdma ||
		    (u64)r->wifi_ipv4 + r->wifi_ipv6 + r->wifi_arp > r->wdma ||
		    r->ipv4 + r->ipv6 + r->arp - r->wifi_ipv4 - r->wifi_ipv6 -
		    r->wifi_arp > r->frames - r->wdma)
			goto out;
		if (rx_rules && !rx_collect(&totals, keys, i, r))
			goto out;
		/* Mark an incomplete pass on the existing ABI, including
		 * the counts returned on the owner's fd. Do not invent a
		 * check for a ring which never ran the observer. */
		if ((rx_unicast || rx_token) && !r->partial &&
		    ((rx_unicast && rx_outside(r)) ||
		     rx_gap(r, rx_pending.crx[i], finish.drx[i])))
			r->partial = 1;
	}
	rx_totals = totals;
	/* Only this file may request the cursor evidence for this seal. */
	s->private = (void *)(unsigned long)rx_generation;
	/* Publish cursors, counters and generation together under mirror_lock.
	 * The next open must not overwrite this read-only progress snapshot. */
	rx_begin = rx_pending;
	rx_finish = finish;
	rx_sealed_generation = rx_generation;
	rx_sealed_unicast = rx_unicast;
	rx_cx_sealed = rx_cx_batches;
	memcpy(rx_sealed, row, sizeof(row));
	rx_end_ns = ktime_get_ns();
	seq_printf(s, "# tdma-rx-v%u ring attempts frames bytes qdma wdma ipv4 ipv6 arp vlan rejected cycles "
		    "from_wdma to_wdma both wifi_bytes wifi_ipv4 wifi_ipv6 wifi_arp wifi_vlan peak_pending partial%s\n",
		   rx_sample_shift ? 4 : 3, rx_sample_shift ? " candidates stride" : "");
	for (i = 0; i < ARRAY_SIZE(row); ++i) {
		struct rx_sample *r = row + i;

		seq_printf(s, "%u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u",
			   i, r->attempts, r->frames, r->bytes, r->classes & 1023, r->wdma,
			   r->ipv4, r->ipv6, r->arp, r->vlan, r->rejected, r->cycles,
			   r->from_wdma, r->to_wdma, r->both, r->wifi_bytes,
			   r->wifi_ipv4, r->wifi_ipv6, r->wifi_arp, r->wifi_vlan,
			   r->peak_pending, r->partial);
		if (rx_sample_shift)
			seq_printf(s, " %u %u", r->candidates, 1U << rx_sample_shift);
		seq_putc(s, '\n');
	}
	ret = 0;
out:
	mutex_unlock(&mirror_lock);
	return ret;
}

static int rx_open(struct inode *inode, struct file *file)
{
	struct mtk_tdma_rx_cursor cursor;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	ret = single_open(file, rx_show, NULL);
	if (ret)
		return ret;
	mutex_lock(&mirror_lock);
	if (!available() || !mtk_npu_fw_rx_capable() || !clock_hz ||
	    npu.size < RX_CONTROL + RX_SIZE || !mtk_npu_tdma_rx_layout(&cursor)) {
		ret = -EOPNOTSUPP;
	} else if (rx_owner || ktime_get_ns() - rx_start < NSEC_PER_SEC) {
		ret = -EBUSY;
	} else if (rx_sample_shift > 8) {
		ret = -EINVAL;
	} else if (rx_generation >= U32_MAX - 1) {
		ret = -EOVERFLOW;
	} else {
		rx_pending = cursor;
		rx_cx_batches = 0;
		rx_start = ktime_get_ns();
		rx_owner = file;
		rx_token = 0;
		rx_asm_source = 0;
		rx_unicast = false;
		rx_rules = false;
		rx_joint = false;
		writel(0, npu.base + RX_CONTROL + 20);
		writel(0, npu.base + RX_CONTROL + 12);
		writel(0, npu.base + RX_CONTROL + 16);
		writel(0, npu.base + RX_CONTROL + 8);
		writel(rx_sample_shift, npu.base + RX_CONTROL + 4);
		wmb();
		writel(++rx_generation, npu.base + RX_CONTROL);
		mod_delayed_work(system_wq, &rx_watchdog, 5 * HZ);
		if (readl(npu.base + RX_CONTROL) != rx_generation ||
		    readl(npu.base + RX_CONTROL + 8) ||
		    readl(npu.base + RX_CONTROL + 20) ||
		    readl(npu.base + RX_CONTROL + 16) ||
		    readl(npu.base + RX_CONTROL + 12)) {
			rx_stop();
			ret = -EIO;
		} else {
			smp_store_release(&rx_active_generation, rx_generation);
		}
	}
	mutex_unlock(&mirror_lock);
	if (ret)
		single_release(inode, file);
	return ret;
}

static bool valid_rules(const struct dpdk_rule *rule)
{
	unsigned int i;

	for (i = 0; i < DPDK_RULES; i++) {
		const struct dpdk_rule *r = &rule[i];

		if ((r->family && r->family != 4 && r->family != 6) ||
		    r->bits > (r->family == 4 ? 32 : 128) || r->pad ||
		    (r->proto && r->proto != IPPROTO_TCP && r->proto != IPPROTO_UDP) ||
		    memcmp(r->first, r->last, 2) > 0)
			return false;
	}
	return true;
}

static bool rx_program_rules(const u32 *bank, u32 selector)
{
	void __iomem *addr = npu.base + RX_CONTROL + RX_BANK_LINE * RX_LINE;
	unsigned int i;

	for (i = 0; i < 48; i++)
		writel(bank[i], addr + i * 4);
	wmb();
	for (i = 0; i < 48; i++)
		if (readl(addr + i * 4) != bank[i])
			return false;
	writel(selector, npu.base + RX_CONTROL + 20);
	return readl(npu.base + RX_CONTROL + 20) == selector;
}

/* Late opt-in leaves ordinary monitoring and the old ABI unchanged.
 * The activation instant is the verified store, not the earlier open.
 * The sender must wait for the ACK and use this cookie only once. */
static long rx_arm(struct file *file, void __user *arg, unsigned int cmd)
{
	bool joint = cmd == RX_JOINT_SET;
	bool rules = cmd == RX_RULES_SET || joint;
	bool unicast = cmd == RX_UNICAST_SET || rules;
	u32 request[50] = {};
	int ret = -ENODATA;

	if (copy_from_user(request, arg, _IOC_SIZE(cmd)))
		return -EFAULT;
	if (!request[0] || request[1] >= 95000 || rx_sample_shift ||
	    (rules && !valid_rules((const struct dpdk_rule *)(request + 2))) ||
	    (cmd == RX_ASM_SET && !request[2]))
		return -EINVAL;
	mutex_lock(&mirror_lock);
	if (file == rx_owner && !rx_token && !rx_unicast && available() &&
	    mtk_npu_fw_rx_capable() &&
	    ktime_get_ns() - rx_start < NSEC_PER_SEC &&
	    readl(npu.base + RX_CONTROL) == rx_generation) {
		void __iomem *addr = npu.base + RX_CONTROL + (unicast ? 12 : 8);
		u32 value = unicast ? rx_generation : request[0];

		if (rules && !rx_program_rules(request + 2, joint ? ~rx_generation : rx_generation)) {
			rx_stop();
			ret = -EIO;
			goto out;
		}
		/* Publish the selector before the cookie arms the RX task. */
		if (cmd == RX_ASM_SET) {
			writel(request[2], npu.base + RX_CONTROL + 16);
			if (readl(npu.base + RX_CONTROL + 16) != request[2]) {
				rx_stop();
				ret = -EIO;
				goto out;
			}
		}
		writel(value, addr);
		if (readl(addr) == value) {
			rx_asm_source = cmd == RX_ASM_SET ? request[2] : 0;
			rx_joint = joint;
			rx_rules = rules;
			rx_unicast = unicast;
			if (!unicast)
				rx_token = request[0];
			ret = 0;
		} else {
			rx_stop();
			ret = -EIO;
		}
	}
out:
	mutex_unlock(&mirror_lock);
	return ret;
}

/* Snapshot the same validated rows as rx_show(). A row with no
 * attempts remains unobserved, even if the DMA cursors moved. */
static void rx_train_rings(u32 *result, u64 age)
{
	unsigned int i;

	_Static_assert(_IOC_SIZE(RX_TRAIN_RINGS) == (8 + TDMA_RING_NUM * 12) * sizeof(u32),
		       "train ring layout");
	lockdep_assert_held(&mirror_lock);
	result[0] = 1;
	result[1] = rx_sealed_generation;
	result[2] = rx_token;
	result[3] = rx_asm_source;
	result[4] = (u32)div_u64(age, NSEC_PER_MSEC);
	result[5] = rx_cx_sealed;
	for (i = 0; i < TDMA_RING_NUM; i++) {
		const struct rx_sample *r = &rx_sealed[i];
		u32 *row = result + 8 + i * 12;

		if (rx_begin.crx[i] != rx_finish.crx[i])
			result[6] |= BIT(i);
		if (rx_begin.drx[i] != rx_finish.drx[i])
			result[7] |= BIT(i);
		row[0] = r->attempts;
		row[1] = r->frames;
		row[2] = r->wdma;
		row[3] = r->copies >> 20;
		row[4] = r->copies & 0xfffff;
		row[5] = r->marks & 0xffff;
		row[6] = r->marks >> 16;
		row[7] = r->upstream;
		row[8] = r->downstream;
		row[9] = r->peer;
		row[10] = r->rejected;
		row[11] = r->partial;
	}
}

/* Return CRX/DRX movement masks for the same sealed observation only.
 * A full wrap can look stationary. Neither index is a frame counter.
 * Use cached mandatory layout checks, never touch a live DMA register. */
static long rx_progress_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct seq_file *seq = file->private_data;
	u32 result[56] = {};
	bool joint = cmd == RX_JOINT_GET;
	bool unicast = cmd == RX_UNICAST_GET || cmd == RX_RULES_GET || joint;
	bool rings = cmd == RX_TRAIN_RINGS;
	bool train = rings || cmd == RX_TRAIN_GET || cmd == RX_TRAIN_COPIES || cmd == RX_ASM_GET;
	u64 age;
	unsigned int i;
	int ret = -ENODATA;

	if (cmd != _IOR('R', 0x76, __u32[3]) && !train &&
	    cmd != RX_TRAIN_SET && cmd != RX_ASM_SET &&
	    cmd != RX_UNICAST_SET && cmd != RX_RULES_SET && cmd != RX_JOINT_SET && !unicast &&
	    cmd != RX_PROGRESS_CX && cmd != RX_PROGRESS_RINGS)
		return -ENOTTY;
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (cmd == RX_TRAIN_SET || cmd == RX_ASM_SET || cmd == RX_UNICAST_SET ||
	    cmd == RX_RULES_SET || cmd == RX_JOINT_SET)
		return rx_arm(file, (void __user *)arg, cmd);
	mutex_lock(&mirror_lock);
	/* Neither a new request nor an aborted one can inherit old evidence. */
	age = ktime_get_ns() - rx_end_ns;
	if (rx_end_ns && rx_sealed_generation == rx_generation &&
	    available() && mtk_npu_fw_rx_capable() && !rx_owner &&
	    (!train || rx_token) &&
	    (!train || rings || (cmd == RX_ASM_GET) == !!rx_asm_source) &&
	    (!unicast || rx_unicast) && (cmd != RX_RULES_GET || rx_rules) &&
	    (!joint || (rx_rules && rx_joint)) &&
	    seq && seq->file == file && (unsigned long)seq->private == rx_generation &&
	    (rings ? age < 5 * NSEC_PER_SEC : age <= 5 * NSEC_PER_SEC)) {
		if (rings) {
			rx_train_rings(result, age);
			ret = 0;
			goto out;
		}
		result[0] = rx_generation;
		if (cmd == RX_PROGRESS_CX || cmd == RX_PROGRESS_RINGS)
			result[3] = rx_cx_sealed;
		if (joint) {
			result[27] = rx_cx_sealed;
			memcpy(result + 28, rx_totals.ring, sizeof(rx_totals.ring));
			memcpy(result + 40, rx_totals.clients, sizeof(rx_totals.clients));
		}
		if (cmd == RX_RULES_GET || joint) {
			memcpy(result + 9, rx_totals.frames, sizeof(rx_totals.frames));
			memcpy(result + 18, rx_totals.bytes, sizeof(rx_totals.bytes));
		}
		for (i = 0; i < TDMA_RING_NUM; i++) {
			const struct rx_sample *r = &rx_sealed[i];

			if (cmd == RX_PROGRESS_RINGS) {
				if (r->frames)
					result[4] |= BIT(i);
				if (r->wdma)
					result[5] |= BIT(i);
				if (rx_unicast ? r->directions : (r->copies >> 20))
					result[6] |= BIT(i);
				if (rx_token && (r->upstream | r->downstream | r->peer))
					result[7] |= BIT(i);
			}
			if (unicast) {
				result[1] += r->copied_bytes;
				result[2] += r->directions & 1023;
				result[3] += (r->directions >> 10) & 1023;
				result[4] += r->directions >> 20;
				result[5] += r->partial;
				result[6] += r->rejected;
				result[7] += r->tcp;
				result[8] += r->udp;
				continue;
			}
			if (train) {
				result[1] = rx_token;
				result[9] = rx_asm_source;
				result[2] += rx_sealed[i].marks & 0xffff;
				result[3] += rx_sealed[i].marks >> 16;
				result[4] |= rx_sealed[i].upstream;
				result[5] |= rx_sealed[i].downstream;
				result[6] |= rx_sealed[i].peer;
				result[7] += rx_sealed[i].copies >> 20;
				result[8] += rx_sealed[i].copies & 0xfffff;
				continue;
			}
			if (rx_begin.crx[i] != rx_finish.crx[i])
				result[1] |= BIT(i);
			if (rx_begin.drx[i] != rx_finish.drx[i])
				result[2] |= BIT(i);
		}
		ret = 0;
	}
out:
	mutex_unlock(&mirror_lock);
	if (ret)
		return ret;
	return copy_to_user((void __user *)arg, result, _IOC_SIZE(cmd)) ? -EFAULT : 0;
}

static const struct proc_ops rx_ops = {
	.proc_ioctl = rx_progress_ioctl,
#ifdef CONFIG_COMPAT
	.proc_compat_ioctl = compat_ptr_ioctl,
#endif
	.proc_open = rx_open,
	.proc_read = seq_read,
	.proc_release = rx_release,
};

/* Only firmware explicitly reserving this page and command may opt in.
 * A timeout quarantines the page until a full firmware reload.
 */
void mtk_npu_mirror_online(bool reload, unsigned long hz)
{
	mutex_lock(&mirror_lock);
	rx_end_ns = 0;
	/* Only a successful boot self-test can lift quarantine. */
	if (reload)
		negotiated = false;
	memset(slots, 0, sizeof(slots));
	started_ns = ktime_get_ns();
	if (!++mirror_generation)
		++mirror_generation;
	clock_hz = mtk_npu_fw_mirror_capable() && hz <= U32_MAX ? hz : 0;
	running = true;
	mutex_unlock(&mirror_lock);
}

void mtk_npu_mirror_offline(void)
{
	mutex_lock(&mirror_lock);
	rx_stop();
	rx_end_ns = 0;
	running = false;
	negotiated = false;
	mutex_unlock(&mirror_lock);
}

static bool available(void)
{
	return running && !fault && mtk_npu_is_ready() && mtk_npu_mcu_alive() &&
	       mtk_npu_fw_mirror_capable() && npu.size >= MIRROR_OFFSET + 4096;
}

static int mirror_open(struct inode *inode, struct file *file)
{
	bool ready;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	mutex_lock(&mirror_lock);
	ready = available();
	if (ready)
		file->private_data = (void *)(unsigned long)mirror_generation;
	mutex_unlock(&mirror_lock);
	return ready ? nonseekable_open(inode, file) : -EOPNOTSUPP;
}

static void reply(void *priv, struct mailbox_msg *msg)
{
	*(struct mailbox_msg *)priv = *msg;
}

/* Never write a frame before checking both the loaded page and live CX0.
 * A count-zero probe only uses mailbox registers, even on an ABI mismatch.
 */
static int negotiate(void)
{
	struct mailbox_msg ack = {};
	struct mailbox_msg req = {
		.msg1 = MIRROR_MAGIC, .msg3 = ++sequence, .msg4 = MIRROR_COOKIE,
	};
	int ret;

	ret = mbox_send_msg(&mirror_core, &req, &ack, reply);
	if (ret)
		return ret;
	if (ack.msg1 != ~MIRROR_MAGIC || ack.msg2 || ack.msg3 != sequence ||
	    ack.msg4 != (0x00060000U | MIRROR_PAGE))
		return -EPROTO;
	negotiated = true;
	return 0;
}

static int exchange(const void *frames, u32 count, u32 *result, bool flow,
		    struct dpdk_totals *totals, struct dpdk_account_receipt *proof)
{
	struct mailbox_msg ack = {};
	struct mailbox_msg req = { .msg1 = MIRROR_MAGIC, .msg2 = count };
	const u8 *bytes = frames;
	u32 size = (flow || totals) ? sizeof_field(struct dpdk_flow_batch, rule) +
			  count * (totals ? sizeof(struct dpdk_delta) : sizeof(struct dpdk_tuple)) :
			  count * sizeof(struct dpdk_header);
	u64 sent = 0, done = 0;
	u32 check, elapsed;
	unsigned int i;
	int ret;

	lockdep_assert_held(&mirror_lock);
	if (readl(npu.base + MIRROR_OFFSET + 4092) != MIRROR_COOKIE)
		return -EPROTO;
	if (proof)
		proof->net_acks = negotiated ? 1 : 2;
	if (!negotiated) {
		ret = negotiate();
		if (ret)
			return ret;
		if (readl(npu.base + MIRROR_OFFSET + 4092) != MIRROR_COOKIE)
			return -EPROTO;
	}
	req.msg3 = ++sequence;
	/* v5: the mailbox sequence alone cannot detect cached SRAM data.
	 * Match CX0's FNV-1a over the exact slots, including unused bytes.
	 * Compute outside the IRQ-disabled mailbox transaction.
	 */
	req.msg4 = totals ? ACCOUNT_TAG : flow ? FLOW_TAG : 0;
	check = 2166136261U ^ sequence ^ count ^ req.msg4;
	for (i = 0; i < size; i++)
		check = (check ^ bytes[i]) * 16777619U;

	/* Use the same 32-bit SRAM accesses as the TOPS image loader. */
	for (i = 0; i < size; i += sizeof(u32)) {
		u32 word;

		memcpy(&word, bytes + i, sizeof(word));
		writel(word, npu.base + MIRROR_OFFSET + i);
	}
	wmb();
	if (proof)
		sent = ktime_get_ns();
	ret = mbox_send_msg(&mirror_core, &req, &ack, reply);
	if (proof)
		done = ktime_get_ns();
	if (ret)
		return ret;
	/* The sequence and FNV receipt cover both the result and the
	 * CCOUNT delta. Reject zero and durations beyond the 2 ms mailbox
	 * timeout (allow one extra millisecond for clock granularity).
	 */
	elapsed = ack.msg1 ^ ~MIRROR_MAGIC;
	if (totals) {
		u32 *data = (u32 *)totals;

		BUILD_BUG_ON(sizeof(*totals) != 384);
		BUILD_BUG_ON(offsetof(struct dpdk_delta_batch, totals) != 1732);
		if (ack.msg4 != ACCOUNT_TAG || ack.msg3 != sequence)
			return -EPROTO;
		for (i = 0; i < sizeof(*totals); i += sizeof(u32))
			data[i / 4] = readl(npu.base + MIRROR_OFFSET + 2048 + i);
		bytes = (const u8 *)totals;
		for (i = 0; i < sizeof(*totals); i++)
			check = (check ^ bytes[i]) * 16777619U;
	}
	if (!elapsed || (clock_hz && elapsed > 3 * (clock_hz / 1000)) ||
	    ack.msg3 != sequence ||
	    ack.msg2 != (((check ^ elapsed) * 16777619U) ^ ack.msg4) ||
	    readl(npu.base + MIRROR_OFFSET + 4092) != MIRROR_COOKIE)
		return -EPROTO;
	if (running)
		record_cycles(elapsed);
	if (proof) {
		proof->version = 1;
		proof->clock_hz = clock_hz;
		proof->sequence = req.msg3;
		proof->count = count;
		proof->ack[0] = ack.msg1;
		proof->ack[1] = ack.msg2;
		proof->ack[2] = ack.msg3;
		proof->ack[3] = ack.msg4;
		proof->send[0] = (u32)sent;
		proof->send[1] = sent >> 32;
		proof->done[0] = (u32)done;
		proof->done[1] = done >> 32;
	}
	*result = ack.msg4;
	return 0;
}

/* Run after all INIT replies, before publishing success or enabling traffic.
 * Distinct counters verify byte order, VLAN traversal and short-frame handling.
 */
int mtk_npu_mirror_selftest(void)
{
	static const struct dpdk_header frames[] = {
		{ 14, { [12] = 0x08, 0x00 } },
		{ 14, { [12] = 0x86, 0xdd } },
		{ 14, { [12] = 0x08, 0x06 } },
		{ 18, { [12] = 0x81, 0x00, [16] = 0x08, 0x06 } },
		{ 18, { [12] = 0x81, 0x00, [16] = 0x08, 0x06 } },
		{ 22, { [12] = 0x88, 0xa8, [16] = 0x81, 0x00, [20] = 0x86, 0xdd } },
		{ 14, { [12] = 0x81, 0x00 } },
		{ 13, { [12] = 0x08 } },
	};
	/* Reuse the same slots with different contents to detect stale lines. */
	static const struct dpdk_header replacement[ARRAY_SIZE(frames)] = {
		[0 ... ARRAY_SIZE(frames) - 1] = { 14, { [12] = 0x86, 0xdd } },
	};
	static const struct dpdk_flow_batch probe = {
		.rule = {
			{ .family = 4, .bits = 9, .dst = { 10, 128 }, .proto = 6,
			  .first = { 1, 187 }, .last = { 1, 187 } },
			{ .family = 6, .bits = 64, .dst = { 0x20, 1 }, .proto = 17,
			  .first = { 0, 53 }, .last = { 0, 53 } },
		},
		.tuple = {
			{ .family = 4, .proto = 6, .dst = { 10, 129 }, .dport = { 1, 187 } },
			{ .family = 6, .proto = 17, .dst = { 0x20, 1 }, .dport = { 0, 53 } },
			{ .family = 4, .proto = 6, .dst = { 10, 127 }, .dport = { 1, 187 } },
		},
	};
	u32 result;
	int ret = -EPROTO;

	mutex_lock(&mirror_lock);
	if (running || !mtk_npu_fw_mirror_capable() || npu.size < MIRROR_OFFSET + 4096)
		goto out;
	negotiated = false;
	ret = exchange(frames, ARRAY_SIZE(frames), &result, false, NULL, NULL);
	if (!ret && result != 0x04030201)
		ret = -EPROTO;
	if (!ret) {
		ret = exchange(replacement, ARRAY_SIZE(replacement), &result, false, NULL, NULL);
		if (!ret && result != (ARRAY_SIZE(replacement) << 8))
			ret = -EPROTO;
	}
	if (!ret) {
		ret = exchange((const u8 *)&probe + offsetof(struct dpdk_flow_batch, rule), 3, &result, true, NULL, NULL);
		if (!ret && result != 0x021)
			ret = -EPROTO;
	}
	negotiated = false;
	fault = !!ret;
out:
	mutex_unlock(&mirror_lock);
	return ret;
}

/* The receipt covers the SRAM bytes, not their meaning. Recompute the
 * v6 reduction from the original private copy before accepting a batch.
 */
static unsigned int account_rule(const struct dpdk_rule *rules,
				 const struct dpdk_tuple *t)
{
	unsigned int i;

	for (i = 0; i < DPDK_RULES; i++) {
		const struct dpdk_rule *r = &rules[i];
		unsigned int n = r->bits / 8, tail = r->bits % 8;

		if (r->family != t->family || (r->proto && r->proto != t->proto) ||
		    memcmp(t->dport, r->first, 2) < 0 || memcmp(t->dport, r->last, 2) > 0 ||
		    memcmp(t->dst, r->dst, n))
			continue;
		if (!tail || !((t->dst[n] ^ r->dst[n]) >> (8 - tail)))
			return i + 1;
	}
	return 0;
}

static void account_add(u32 pair[2], const struct dpdk_delta *delta)
{
	/* The ABI guarantees only word alignment. */
	pair[0] += delta->lo;
	pair[1] += delta->hi + (pair[0] < delta->lo);
}

static bool account_matches(const struct dpdk_delta_batch *a)
{
	struct dpdk_totals expected = {};
	unsigned int i;

	for (i = 0; i < a->count; i++) {
		const struct dpdk_delta *d = &a->delta[i];
		const struct dpdk_tuple *t = &d->tuple;
		unsigned int id = account_rule(a->rule, t);

		expected.match[i] = id;
		account_add(expected.client[t->pad[0]], d);
		account_add(expected.protocol[t->proto == IPPROTO_UDP], d);
		account_add(expected.rule[id], d);
	}
	/* Equal totals select the lowest slot, including an all-zero batch. */
	for (i = 1; i < a->count; i++) {
		const u32 *cur = expected.client[i];
		const u32 *best = expected.client[expected.largest];

		if (cur[1] > best[1] || (cur[1] == best[1] && cur[0] > best[0]))
			expected.largest = i;
	}
	return !memcmp(&expected, &a->totals, sizeof(expected));
}

static int classify_locked(struct dpdk_batch *b, struct dpdk_flow_batch *f,
			   const u32 *expected, struct dpdk_delta_batch *a,
			   struct dpdk_account_receipt *proof)
{
	u32 result;
	u64 now;
	int ret;

	lockdep_assert_held(&mirror_lock);
	if (!available()) {
		ret = -EHOSTDOWN;
		goto out;
	}
	/* A descriptor from an earlier boot cannot attest this exchange. */
	if (proof && (proof->generation != mirror_generation || clock_hz < 1000)) {
		ret = -ESTALE;
		goto out;
	}
	now = ktime_get_ns();
	if (now < next_ns) {
		ret = -EAGAIN;
		goto out;
	}
	/* Bound mailbox traffic even if several clients sample concurrently. */
	next_ns = now + 4 * NSEC_PER_MSEC;
	if (a) {
		ret = exchange((const u8 *)a + offsetof(struct dpdk_delta_batch, rule),
			       a->count, &result, false, &a->totals, proof);
		if (!ret && !account_matches(a))
			ret = -EBADMSG;
		if (ret)
			goto quarantine;
		goto out;
	}
	if (f) {
		unsigned int i;

		ret = exchange((const u8 *)f + offsetof(struct dpdk_flow_batch, rule),
			       f->count, &result, true, NULL, NULL);
		if (ret)
			goto quarantine;
		for (i = 0; i < DPDK_FLOWS; i++) {
			u32 id = (result >> (4 * i)) & 15;

			if (id > DPDK_RULES || (id && (i >= f->count || !f->rule[id-1].family))) {
				ret = -EPROTO;
				goto quarantine;
			}
			/* A valid rule index may still come from a stale cache line. */
			if (i < f->count && id != account_rule(f->rule, &f->tuple[i])) {
				ret = -EBADMSG;
				goto quarantine;
			}
		}
		f->result = result;
		goto out;
	}
	ret = exchange(b->frame, b->count, &result, false, NULL, NULL);
	if (ret)
		goto quarantine;
	/* Independently known L2 totals must agree before releasing the lock. */
	if (expected && result != *expected) {
		ret = -EBADMSG;
		goto quarantine;
	}
	b->ipv4 = result;
	b->ipv6 = result >> 8;
	b->arp = result >> 16;
	b->tagged = result >> 24;
	if (b->ipv4 + b->ipv6 + b->arp > b->count || b->tagged > b->count) {
		ret = -EPROTO;
		goto quarantine;
	}
	goto out;
quarantine:
	rx_stop();
	rx_end_ns = 0;
	fault = true;
	negotiated = false;
	pr_warn("mtk-npu: mirror disabled until firmware reload (%d)\n", ret);
out:
	/* Count validated mailbox replies only while this RX window is open. */
	if (!ret && rx_owner)
		rx_cx_batches++;
	return ret;
}

static int classify(struct dpdk_batch *b, struct dpdk_flow_batch *f, const u32 *expected,
		    struct dpdk_delta_batch *a, struct dpdk_account_receipt *proof)
{
	int ret;

	if (!mutex_trylock(&mirror_lock))
		return -EAGAIN;
	ret = classify_locked(b, f, expected, a, proof);
	mutex_unlock(&mirror_lock);
	return ret;
}

static long account_submit(void __user *ptr, u32 generation)
{
	const size_t offset = offsetof(struct dpdk_delta_batch, totals);
	struct dpdk_account_trace *packet;
	struct dpdk_account_receipt *proof = NULL;
	size_t size = generation ? sizeof(*packet) : sizeof(packet->batch);
	struct dpdk_delta_batch *a;
	unsigned int i;
	int ret = -EINVAL;

	packet = memdup_user(ptr, size);
	if (IS_ERR(packet))
		return PTR_ERR(packet);
	a = &packet->batch;
	if (generation) {
		proof = &packet->receipt;
		*proof = (struct dpdk_account_receipt){ .generation = generation };
	}
	if (!a->count || a->count > DPDK_DELTAS || !valid_rules(a->rule))
		goto out;
	for (i = 0; i < a->count; i++) {
		const struct dpdk_tuple *t = &a->delta[i].tuple;

		if ((t->family != 4 && t->family != 6) ||
		    (t->proto != IPPROTO_TCP && t->proto != IPPROTO_UDP) ||
		    t->pad[0] >= a->count || t->pad[1] > 1 ||
		    a->delta[i].hi >= BIT(16))
			goto out;
	}
	ret = classify(NULL, NULL, NULL, a, proof);
	if (!ret && copy_to_user((u8 __user *)ptr + offset, (u8 *)packet + offset, size - offset))
		ret = -EFAULT;
out:
	kfree_sensitive(packet);
	return ret;
}

static long account_ioctl(void __user *ptr)
{
	return account_submit(ptr, 0);
}

static long flow_ioctl(void __user *ptr)
{
	struct dpdk_flow_batch f;
	unsigned int i;
	int ret;

	if (copy_from_user(&f, ptr, sizeof(f)))
		return -EFAULT;
	if (!f.count || f.count > DPDK_FLOWS)
		return -EINVAL;
	if (!valid_rules(f.rule))
		return -EINVAL;
	for (i = 0; i < f.count; i++) {
		const struct dpdk_tuple *t = &f.tuple[i];

		if ((t->family != 4 && t->family != 6) ||
		    (t->proto != IPPROTO_TCP && t->proto != IPPROTO_UDP) ||
		    t->pad[0] || t->pad[1])
			return -EINVAL;
	}
	ret = classify(NULL, &f, NULL, NULL, NULL);
	if (!ret && copy_to_user(ptr, &f, offsetof(struct dpdk_flow_batch, rule)))
		ret = -EFAULT;
	return ret;
}

/* Optional GPL symbol resolved by the HNAT window reader only. Convert
 * metadata to zero-padded L2 slots, never accept DMA addresses or skbs. */
int mtk_npu_mirror_l2_v1(const __be16 (*l2)[2], u32 count)
{
	struct dpdk_batch *b;
	u32 i, expected, v4 = 0, tagged = 0;
	int ret = -EINVAL;

	if (!l2 || !count || count > DPDK_BATCH)
		return -EINVAL;
	b = kzalloc(sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	b->count = count;
	for (i = 0; i < count; i++) {
		struct dpdk_header *h = &b->frame[i];
		u16 vlan = be16_to_cpu(l2[i][0]), type = be16_to_cpu(l2[i][1]);
		u8 at = 12;

		if (vlan) {
			if (vlan != ETH_P_8021Q && vlan != ETH_P_8021AD)
				goto out;
			h->data[12] = vlan >> 8;
			h->data[13] = vlan;
			at += 4;
			tagged++;
		}
		if (type != ETH_P_IP && type != ETH_P_IPV6)
			goto out;
		h->data[at] = type >> 8;
		h->data[at + 1] = type;
		h->len = at + 2;
		v4 += type == ETH_P_IP;
	}
	expected = v4 | ((count - v4) << 8) | (tagged << 24);
	ret = classify(b, NULL, &expected, NULL, NULL);
out:
	kfree_sensitive(b);
	return ret;
}
EXPORT_SYMBOL_GPL(mtk_npu_mirror_l2_v1);

/* A completed ReBB RX window can feed one CX0 reduction. The data path
 * keeps its original ring and buffer ownership. No HPDMA, descriptor
 * access or waits in the RX task. Never credit these bytes to CT.
 */
static u32 asm_submitted;

static int asm_batch(struct dpdk_asm_trace *t, u64 now)
{
	const u8 group[4] = { 239, 255, 79, 88 };
	struct dpdk_delta_batch *a = &t->trace.batch;
	u32 masks[TDMA_RING_NUM], seen = 0;
	unsigned int i, j;

	BUILD_BUG_ON(TDMA_RING_NUM != 4);
	lockdep_assert_held(&mirror_lock);
	if (!rx_end_ns || now - rx_end_ns >= 5 * NSEC_PER_SEC ||
	    rx_owner || rx_unicast || rx_sample_shift || !rx_token || !rx_asm_source ||
	    t->generation != rx_generation || rx_sealed_generation != rx_generation ||
	    t->token != rx_token || t->source != rx_asm_source)
		return -ESTALE;
	if (asm_submitted == rx_generation)
		return -EALREADY;

	/* ReBB check_train() validates this exact, untagged IPv4/UDP flow.
	 * A zero-family rule cannot match. Its unused address bytes bind the
	 * RX selector, challenge and actual ring masks into the ACC6 receipt.
	 */
	a->rule[0] = (struct dpdk_rule){ .family = 4, .bits = 32, .proto = IPPROTO_UDP,
					.first = { 0xbb, 0x74 }, .last = { 0xbb, 0x74 } };
	memcpy(a->rule[0].dst, group, sizeof(group));
	memcpy(a->rule[1].dst, "ASM1", 4);
	memcpy(a->rule[1].dst + 4, &t->generation, 4);
	memcpy(a->rule[1].dst + 8, &t->token, 4);
	memcpy(a->rule[1].dst + 12, &t->source, 4);
	memcpy(a->rule[2].dst, t->challenge, sizeof(t->challenge));

	for (i = 0; i < TDMA_RING_NUM; i++) {
		const struct rx_sample *r = &rx_sealed[i];
		u32 n = r->copies >> 20, size = r->copies & 0xfffff;
		static const u32 lengths[] = { 92, 168, 552, 1444 };
		u32 minimum = 0;
		struct dpdk_delta *d;

		if (r->generation != rx_generation || r->end != ~rx_generation ||
		    !r->attempts || r->attempts >= RX_LIMIT || r->shift ||
		    r->rejected || r->partial || r->peer || r->downstream ||
		    r->marks != n || n != hweight32(r->upstream) || n > r->wdma ||
		    (seen & r->upstream) || !rx_copy_valid(r, n, size))
			return -ENODATA;
		/* check_train() fixes the IP length for each sequence.
		 * Use descriptor lengths, including any trailing padding. */
		for (j = 0; j < 32; j++)
			if (r->upstream & BIT(j))
				minimum += lengths[j % ARRAY_SIZE(lengths)];
		if (size < minimum)
			return -ENODATA;
		masks[i] = r->upstream;
		seen |= masks[i];
		if (!n)
			continue;
		/* The packed index denotes a nonempty ring, never a client. */
		d = &a->delta[a->count];
		d->tuple = (struct dpdk_tuple){ .family = 4, .proto = IPPROTO_UDP,
					       .sport = { 0xbb, 0x73 }, .dport = { 0xbb, 0x74 } };
		memcpy(d->tuple.src, &t->source, sizeof(t->source));
		memcpy(d->tuple.dst, group, sizeof(group));
		d->tuple.pad[0] = a->count++;
		d->lo = size;
	}
	if (seen != U32_MAX)
		return -ENODATA;
	memcpy(a->rule[3].dst, masks, sizeof(masks));
	return 0;
}

static long asm_trace_ioctl(void __user *ptr, u32 generation)
{
	struct dpdk_asm_trace *t;
	u64 now;
	int ret;

	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	ret = -EFAULT;
	if (copy_from_user(t, ptr, offsetof(struct dpdk_asm_trace, trace)))
		goto free;
	ret = -EINVAL;
	if (!memchr_inv(t->challenge, 0, sizeof(t->challenge)))
		goto free;
	ret = -EAGAIN;
	if (!mutex_trylock(&mirror_lock))
		goto free;
	now = ktime_get_ns();
	if (!generation || generation != mirror_generation || !available() ||
	    !mtk_npu_fw_rx_capable() || clock_hz < 1000) {
		ret = -ESTALE;
		goto unlock;
	}
	ret = asm_batch(t, now);
	if (ret)
		goto unlock;
	if (now < next_ns) {
		ret = -EAGAIN;
		goto unlock;
	}
	/* Consume before touching the mailbox. Lost replies and failed
	 * userspace copies must not allow a second dispatch of the seal.
	 */
	asm_submitted = rx_generation;
	t->trace.receipt.generation = generation;
	ret = classify_locked(NULL, NULL, NULL, &t->trace.batch, &t->trace.receipt);
unlock:
	mutex_unlock(&mirror_lock);
	if (!ret && copy_to_user(ptr, t, sizeof(*t)))
		ret = -EFAULT;
free:
	kfree_sensitive(t);
	return ret;
}

/* An independent, read-only snapshot on the existing classifier fd.
 * No monitor activation, work queue or DMA register writes. The masks
 * describe observations, not packet totals. A recycled or empty slot
 * cannot contribute a completion. Never follow a DMA pointer.
 */
#define RX_LIVE _IOR('R', 0x75, __u32[24])
/* Same payload on success. Preserve RX_LIVE's original errno contract. */
#define RX_LIVE_CHECKED _IOR('R', 0x82, __u32[24])
#define RX_DESC_OFFSET (CLUST_L2SRAM_COM + 0x18000)
#define RX_DESC_SIZE 32

static bool rx_wifi_port(u32 port)
{
	return port == 8 || port == 9 || port == 13;
}

static long rx_live_checked(void __user *ptr)
{
	struct mtk_tdma_rx_cursor a, b;
	u32 v[24] = {};
	unsigned int i;
	int ret = -EAGAIN;

	mutex_lock(&mirror_lock);
	/* Stop at the first failed prerequisite. Never inspect a descriptor
	 * after an invalid layout, or return a partial snapshot.
	 */
	if (!available()) {
		ret = -ENODEV;
		goto out;
	}
	if (!mtk_npu_fw_rx_capable()) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	if (npu.size < RX_DESC_OFFSET + (TDMA_RING_NUM - 1) * TDMA_REBB_RX_STRIDE +
		       RX_DESC_SLOTS * RX_DESC_SIZE) {
		ret = -ERANGE;
		goto out;
	}
	if (!mtk_npu_tdma_rx_layout(&a)) {
		ret = -EPROTO;
		goto out;
	}
	if (!mtk_npu_netsys_tdma_pages(&v[2])) {
		ret = -EIO;
		goto out;
	}
	v[0] = (u32)started_ns;
	v[1] = started_ns >> 32;
	v[3] = rx_active_generation;
	for (i = 0; i < TDMA_RING_NUM; i++) {
		u32 slot = (a.crx[i] + 1) % RX_DESC_SLOTS;
		void __iomem *d = npu.base + RX_DESC_OFFSET + i * TDMA_REBB_RX_STRIDE +
				  slot * RX_DESC_SIZE;
		u32 flags, len, src, dst, buf;

		v[8 + i] = a.crx[i];
		v[12 + i] = a.drx[i];
		if (slot == a.drx[i])
			continue;
		flags = readl(d + 4);
		len = (flags >> 8) & 0xffff;
		if ((flags >> 30) != 3 || len < 16 || len > 1600)
			continue;
		buf = readl(d);
		if (buf != 0x09700200 + i * 0x40000 + slot * 2048)
			continue;
		dst = readl(d + 8);
		src = readl(d + 16);
		if (src != readl(d + 16) || dst != readl(d + 8) ||
		    buf != readl(d) || flags != readl(d + 4))
			continue;
		v[5] |= BIT(i);
		if (rx_wifi_port((src >> 16) & 15))
			v[6] |= BIT(i);
		if (rx_wifi_port((dst >> 8) & 15))
			v[7] |= BIT(i);
	}
	if (!mtk_npu_tdma_rx_layout(&b) || !available() || !mtk_npu_fw_rx_capable())
		goto out;
	/* Another ring may be hot. Keep only independently stable heads. */
	for (i = 0; i < TDMA_RING_NUM; i++)
		if (a.crx[i] == b.crx[i] && a.drx[i] == b.drx[i])
			v[4] |= BIT(i);
	v[5] &= v[4];
	v[6] &= v[4];
	v[7] &= v[4];

	/* Append the last independently sealed unicast window. A live
	 * head can never fill in a missing frame or extend that window.
	 */
	if (rx_end_ns && rx_sealed_unicast &&
	    ktime_get_ns() - rx_end_ns <= 5 * NSEC_PER_SEC) {
		v[16] = rx_sealed_generation;
		for (i = 0; i < TDMA_RING_NUM; i++) {
			const struct rx_sample *r = &rx_sealed[i];

			v[17] += r->attempts;
			v[18] += r->frames;
			v[19] += r->wdma;
			v[20] += rx_group(r);
			v[21] += rx_outside(r);
			v[22] += (r->directions & 1023) + ((r->directions >> 10) & 1023) +
				 (r->directions >> 20);
			if (r->partial || r->attempts >= RX_LIMIT ||
			    (!r->attempts &&
			     (rx_begin.crx[i] != rx_finish.crx[i] ||
			      rx_gap(r, rx_begin.crx[i], rx_finish.drx[i]))))
				v[23] |= BIT(i);
		}
	}
	ret = 0;
out:
	mutex_unlock(&mirror_lock);
	if (ret)
		return ret;
	return copy_to_user(ptr, v, sizeof(v)) ? -EFAULT : 0;
}

static long rx_live(void __user *ptr)
{
	long ret = rx_live_checked(ptr);

	if (ret == -ENODEV || ret == -ERANGE || ret == -EPROTO || ret == -EIO)
		return -EOPNOTSUPP;
	return ret;
}

static long mirror_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *ptr = (void __user *)arg;
	struct dpdk_batch *b;
	unsigned int i;
	int ret = -EINVAL;

	if (cmd != DPDK_CLASSIFY && cmd != DPDK_CLASSIFY_VERIFIED &&
	    cmd != DPDK_FLOW_CLASSIFY && cmd != DPDK_ACCOUNT &&
	    cmd != DPDK_ACCOUNT_TRACE && cmd != DPDK_ASM_TRACE &&
	    cmd != RX_LIVE && cmd != RX_LIVE_CHECKED)
		return -ENOTTY;
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (cmd == RX_LIVE_CHECKED)
		return rx_live_checked(ptr);
	if (cmd == RX_LIVE)
		return rx_live(ptr);
	if (cmd == DPDK_ASM_TRACE)
		return asm_trace_ioctl(ptr, (unsigned long)file->private_data);
	if (cmd == DPDK_ACCOUNT_TRACE) {
		if (!file->private_data)
			return -ESTALE;
		return account_submit(ptr, (unsigned long)file->private_data);
	}
	if (cmd == DPDK_ACCOUNT)
		return account_ioctl(ptr);
	if (cmd == DPDK_FLOW_CLASSIFY)
		return flow_ioctl(ptr);
	b = memdup_user(ptr, sizeof(*b));
	if (IS_ERR(b))
		return PTR_ERR(b);
	if (!b->count || b->count > DPDK_BATCH)
		goto out;
	for (i = 0; i < b->count; i++)
		if (b->frame[i].len > sizeof(b->frame[i].data) || b->frame[i].reserved)
			goto out;
	ret = classify(b, NULL, NULL, NULL, NULL);
	if (!ret && copy_to_user(ptr, b, offsetof(struct dpdk_batch, frame)))
		ret = -EFAULT;
out:
	kfree_sensitive(b);
	return ret;
}

static const struct proc_ops mirror_ops = {
	.proc_open = mirror_open,
	.proc_ioctl = mirror_ioctl,
#ifdef CONFIG_COMPAT
	.proc_compat_ioctl = compat_ptr_ioctl,
#endif
};

void mtk_npu_mirror_init(void)
{
	BUILD_BUG_ON(sizeof(struct rx_sample) != RX_LINE);
	BUILD_BUG_ON(sizeof(struct rx_hits) > RX_LINE);
	BUILD_BUG_ON(TDMA_RING_NUM != 4);
	BUILD_BUG_ON(_IOC_SIZE(RX_JOINT_GET) != sizeof(struct rx_report) + 10 * sizeof(u32));
	BUILD_BUG_ON(RX_HITS_LINE + TDMA_RING_NUM > RX_BANK_LINE);
	BUILD_BUG_ON(RX_BANK_LINE * RX_LINE + DPDK_RULES * 24 > RX_SIZE);
	BUILD_BUG_ON(RX_CONTROL + RX_SIZE > CLUST_L2SRAM_COM + L2SRAM_COM_LEN);
	BUILD_BUG_ON(MIRROR_PAGE + 4096 > L2SRAM_COM_LEN);
	BUILD_BUG_ON(sizeof(struct dpdk_rule) != 24 || sizeof(struct dpdk_tuple) != 40);
	BUILD_BUG_ON(offsetof(struct dpdk_tuple, dst) != 22);
	BUILD_BUG_ON(sizeof(struct dpdk_asm_trace) != 2200);
	BUILD_BUG_ON(offsetof(struct dpdk_asm_trace, trace) != 28);
	BUILD_BUG_ON(sizeof(struct dpdk_account_trace) != 2172);
	BUILD_BUG_ON(offsetof(struct dpdk_account_trace, receipt) != 2116);
	BUILD_BUG_ON(sizeof(struct dpdk_flow_batch) != 520);
	BUILD_BUG_ON(offsetof(struct dpdk_flow_batch, tuple) != 8 + 8 * 24);
	/* CX0 scratch starts at offset 3072 and never shares the cookie line. */
	BUILD_BUG_ON(sizeof_field(struct dpdk_batch, frame) != 3072);
	BUILD_BUG_ON(3072 + 8 * 24 + 40 > 4096 - 128);
	BUILD_BUG_ON(sizeof(struct dpdk_header) != 24);
	BUILD_BUG_ON(DPDK_BATCH != 128);
	BUILD_BUG_ON(sizeof(struct dpdk_batch) != 3080);
	rx_endpoint = proc_create("mirror-rx", 0400, npu_proc_root, &rx_ops);
	rx_progress_endpoint = proc_create_single("mirror-rx-progress", 0400, npu_proc_root,
						  rx_progress_show);
	endpoint = proc_create("mirror", 0600, npu_proc_root, &mirror_ops);
	load_endpoint = proc_create_single("mirror-load", 0444, npu_proc_root, load_show);
}

void mtk_npu_mirror_exit(void)
{
	proc_remove(rx_progress_endpoint);
	rx_progress_endpoint = NULL;
	proc_remove(rx_endpoint);
	cancel_delayed_work_sync(&rx_watchdog);
	rx_endpoint = NULL;
	proc_remove(load_endpoint);
	load_endpoint = NULL;
	proc_remove(endpoint);
	endpoint = NULL;
}
