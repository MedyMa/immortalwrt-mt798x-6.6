// SPDX-License-Identifier: GPL-2.0-only
/* Dedicated MT7988 image. Keep the WED RX/TX pools owned by WARP.
 * A read-only HPDMA grant pins backing RAM. Withdrawals do not wait
 * on TOPS. References retire in batches after every reader crosses
 * a quiescent point. No device command or wait under the pool lock.
 */
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/export.h>
#include <linux/hashtable.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/mtk_wdma_shadow.h>
#include <linux/slab.h>
#include <linux/skbuff.h>
#include <linux/vmalloc.h>

#define SH_FIRST 256u
#define SH_BLOCKS 1024u
#define SH_TABLE_BYTES 32768u
#define SH_MAX_PINS 131072u
#define SH_BUCKETS 13
/* Offsets from cluster SRAM + 0x11000. Only mailbox words are writable
 * by Linux. TOPS reads the directory through HPDMA, never as an address
 * taken from the wire. Only existing 32-bit identity DMA mappings qualify. */
/* WED v3 CTRL. Reading a clear-on-read MIB would consume the owner's
 * statistics, so reject that mode before touching any MIB. */
#define SH_WED_ETH_FMT BIT(25)
#define SH_WED_MIB_CLEAR BIT(28)
#define SH_ACTIVE 0
#define SH_TICKET 4
#define SH_ACK(i) (0x40 + (i) * 0x40)
#define SH_RING(i) (0x200 + (i) * 32)
#define SH_TABLE(i) (0x1000 + (i) * 4)

struct sh_lease {
	struct mtk_shadow_ring ring;
	dma_addr_t dma;
	size_t len;
};

struct sh_table {
	__le32 *words;
	dma_addr_t dma;
};

/* TX completions can race the independent WED reader. The WPDMA HIF
 * address is only a lookup key, never dereferenced by TOPS for host
 * submissions. Publish actual linear mappings from the TX token, not
 * copies of packet headers. No host address is accepted from userspace.
 * Each entry sits in a four-way cache, backed by 256-byte records. */
#define SH_HOST_GROUPS 2048
#define SH_HOST_WAYS 4
#define SH_HOST_SLOTS (SH_HOST_GROUPS * SH_HOST_WAYS)
#define SH_HOST_BLOCK 128
#define SH_HOST_BLOCKS (SH_HOST_SLOTS / SH_HOST_BLOCK)
#define SH_HOST_DIR(i) (0x800 + 4 * (i))
#define SH_HOST_BUDGET (16u << 20)
#define SH_HOST_LIMIT 8192u

struct sh_host_record {
	__le32 address, generation, count, inverse;
	__le32 data[MTK_SHADOW_MSDUS][2];
	__le32 reserved, mask, floor[MTK_SHADOW_MAX];
	__le32 pad[23];
};

struct sh_host_slot {
	struct sk_buff *packet[MTK_SHADOW_MSDUS];
	u32 count, bytes;
	bool retired;
};

struct sh_host_block {
	struct sh_host_record *records;
	dma_addr_t dma;
};

struct mtk_shadow_session {
	struct sh_host_slot *slots;
	struct sh_host_block host[SH_HOST_BLOCKS];
	u16 pending_host[SH_HOST_SLOTS];
	u32 host_bytes, host_packets, host_head, host_tail, host_cutoff, serial;
	bool hosting;
	struct sh_lease leases[MTK_SHADOW_MAX];
	struct sh_table tables[SH_BLOCKS];
	struct device *dev;
	void __iomem *control;
	struct page **retired;
	unsigned long needed[BITS_TO_LONGS(SH_BLOCKS)];
	u32 head, tail, cutoff, ticket, pins, denied, online;
	bool revoked, publishing;
};

static DEFINE_HASHTABLE(buffers, SH_BUCKETS);
static DEFINE_SPINLOCK(pool_lock);
static struct mtk_shadow_ring rings[MTK_SHADOW_MAX];
static struct mtk_shadow_session *holder;
static bool poisoned;

static void cancel_session(struct mtk_shadow_session *s);

static bool wed_readable(const struct mtk_shadow_ring *r)
{
	u32 ctrl = readl(r->control);

	return (ctrl & (SH_WED_ETH_FMT | SH_WED_MIB_CLEAR)) == SH_WED_ETH_FMT;
}

/* UP uses the shared token manager, including the second PCIe function.
 * The physical grant must belong to a participating device, and always
 * preserves the original pool kind. */
static bool participating(struct mtk_shadow_session *s, struct device *dev)
{
	unsigned int i;

	for (i = 0; i < MTK_SHADOW_MAX; ++i)
		if (dev && s->leases[i].ring.dev == dev)
			return true;
	return false;
}

static struct sh_host_record *record(struct mtk_shadow_session *s, u32 i)
{
	return s->host[i / SH_HOST_BLOCK].records + i % SH_HOST_BLOCK;
}

/* A host TXD pointer is a lookup key, never an HPDMA source. Pack
 * address bits 35:32 into the guaranteed zero alignment nibble. This
 * also distinguishes two tokens with identical low words. */
static u32 host_key(dma_addr_t header)
{
	if (!IS_ALIGNED(header, 16) || header < 0x40000000 || upper_32_bits(header) > 15)
		return 0;
	return (u32)header | upper_32_bits(header);
}

static u32 host_group(u32 key)
{
	return ((key >> 4) ^ (key >> 13) ^ (key >> 22) ^
		((key & 15) << 7)) & (SH_HOST_GROUPS - 1);
}

static void retire_host(struct mtk_shadow_session *s, u32 i)
{
	struct sh_host_slot *slot = &s->slots[i];

	if (!slot->count || slot->retired)
		return;
	WRITE_ONCE(record(s, i)->address, 0);
	dma_wmb();
	slot->retired = true;
	s->pending_host[s->host_head++ % SH_HOST_SLOTS] = i;
}

/* The in-flight token itself is not a lease. Do not read the token
 * again after it is returned to HWIFI. No allocation, waiting or
 * original-packet writes from this completion path. */
void mtk_shadow_host_done(dma_addr_t header)
{
	struct mtk_shadow_session *s;
	unsigned long flags;
	u32 i, group, key = host_key(header);

	if (!READ_ONCE(holder) || !key)
		return;
	spin_lock_irqsave(&pool_lock, flags);
	s = holder;
	if (!s || !s->hosting || s->revoked)
		goto out;
	group = host_group(key) * SH_HOST_WAYS;
	for (i = group; i < group + SH_HOST_WAYS; ++i)
		if (le32_to_cpu(READ_ONCE(record(s, i)->address)) == key)
			retire_host(s, i);
out:
	spin_unlock_irqrestore(&pool_lock, flags);
}
EXPORT_SYMBOL_GPL(mtk_shadow_host_done);

void mtk_shadow_host_tx(struct device *dev, dma_addr_t header,
			struct sk_buff_head *queue, const dma_addr_t *dma, u32 n)
{
	struct mtk_shadow_session *s;
	struct sh_host_slot *slot;
	struct sh_host_record *rec;
	struct sk_buff *skb, *list[MTK_SHADOW_MSDUS];
	unsigned long flags;
	u32 group, id, i = 0, bytes = 0, floor[MTK_SHADOW_MAX];
	u32 key = host_key(header);

	if (!READ_ONCE(holder) || !dev || !queue || !dma || !n || n > MTK_SHADOW_MSDUS ||
	    !key)
		return;
	/* TX has not yet been offered to the device. Only metadata is
	 * inspected. Rounded DMA beats stay inside the retained skb head. */
	skb_queue_walk(queue, skb) {
		const u8 *end;
		u32 len = skb->len;

		if (i == n || len < 14 || len > 1536 || skb_is_nonlinear(skb) ||
		    skb_zcopy(skb) ||
		    !virt_addr_valid(skb->data) || dma[i] != virt_to_phys(skb->data) ||
		    dma[i] < 0x40000000 || dma[i] > 0x100000000ULL - len ||
		    skb_headroom(skb) < (dma[i] & 15) ||
		    skb_tailroom(skb) < (int)(-(dma[i] + len) & 15) ||
		    skb->truesize > SH_HOST_BUDGET - bytes)
			return;
		end = skb->data + len - 1;
		if (!virt_addr_valid(end) || virt_to_phys(end) != dma[i] + len - 1)
			return;
		list[i++] = skb;
		bytes += skb->truesize;
	}
	if (i != n)
		return;
	spin_lock_irqsave(&pool_lock, flags);
	s = holder;
	if (!s || !s->hosting || s->revoked || !participating(s, dev))
		goto out;
	group = host_group(key) * SH_HOST_WAYS;
	id = SH_HOST_SLOTS;
	for (i = group; i < group + SH_HOST_WAYS; ++i) {
		if (le32_to_cpu(READ_ONCE(record(s, i)->address)) == key)
			retire_host(s, i);
		if (!s->slots[i].count)
			id = i;
	}
	if (id == SH_HOST_SLOTS || s->host_bytes > SH_HOST_BUDGET - bytes ||
	    s->host_packets > SH_HOST_LIMIT - n) {
		WRITE_ONCE(s->denied, s->denied + 1);
		goto out;
	}
	for (i = 0; i < MTK_SHADOW_MAX; ++i) {
		struct mtk_shadow_ring *r = &s->leases[i].ring;

		if (!(s->online & BIT(i)) || !(i % MTK_SHADOW_RINGS))
			continue;
		if (unlikely(!wed_readable(r))) {
			cancel_session(s);
			goto out;
		}
		floor[i] = readl(r->mib);
	}
	slot = &s->slots[id];
	rec = record(s, id);
	slot->bytes = bytes;
	slot->count = n;
	s->host_bytes += bytes;
	s->host_packets += n;
	if (!++s->serial)
		++s->serial;
	rec->generation = cpu_to_le32(s->serial);
	rec->inverse = cpu_to_le32(~s->serial);
	rec->count = cpu_to_le32(n);
	rec->mask = cpu_to_le32(s->online);
	/* A host token can travel through a different PCIe function.
	 * Authorise only later positions on active downlink producers. */
	for (i = 0; i < MTK_SHADOW_MAX; ++i)
		if ((s->online & BIT(i)) && i % MTK_SHADOW_RINGS)
			rec->floor[i] = cpu_to_le32(floor[i]);
	for (i = 0; i < n; ++i) {
		slot->packet[i] = skb_get(list[i]);
		rec->data[i][0] = cpu_to_le32(dma[i]);
		rec->data[i][1] = cpu_to_le32(list[i]->len);
	}
	dma_wmb();
	WRITE_ONCE(rec->address, cpu_to_le32(key));
out:
	spin_unlock_irqrestore(&pool_lock, flags);
}
EXPORT_SYMBOL_GPL(mtk_shadow_host_tx);

static int install_host(struct mtk_shadow_session *s)
{
	unsigned int i;

	BUILD_BUG_ON(sizeof(struct sh_host_record) != 256);
	s->slots = kvcalloc(SH_HOST_SLOTS, sizeof(*s->slots), GFP_KERNEL);
	if (!s->slots)
		return -ENOMEM;
	for (i = 0; i < SH_HOST_BLOCKS; ++i) {
		struct sh_host_block *b = &s->host[i];
		void __iomem *addr = s->control + SH_HOST_DIR(i);

		b->records = dma_alloc_coherent(s->dev, SH_TABLE_BYTES, &b->dma, GFP_KERNEL);
		if (!b->records)
			return -ENOMEM;
		if (!IS_ALIGNED(b->dma, 16) || b->dma < 0x40000000 ||
		    b->dma > 0x100000000ULL - SH_TABLE_BYTES)
			return -ERANGE;
		memset(b->records, 0, SH_TABLE_BYTES);
		dma_wmb();
		writel(b->dma, addr);
		if (readl(addr) != b->dma)
			return -EIO;
	}
	return 0;
}

static void consume_host(struct sh_host_slot *slot)
{
	u32 i;

	for (i = 0; i < slot->count; ++i)
		consume_skb(slot->packet[i]);
}

static void free_host(struct mtk_shadow_session *s)
{
	u32 i;

	if (s->slots) {
		for (i = 0; i < SH_HOST_SLOTS; ++i)
			consume_host(s->slots + i);
		kvfree(s->slots);
	}
	for (i = 0; i < SH_HOST_BLOCKS; ++i)
		if (s->host[i].records)
			dma_free_coherent(s->dev, SH_TABLE_BYTES, s->host[i].records,
					  s->host[i].dma);
}

static void grant(struct mtk_shadow_session *s, struct mtk_shadow_buffer *b)
{
	u32 block = b->addr >> 22;
	__le32 *p = s->tables[block].words;
	int i;

	if (b->grant || !participating(s, b->dev))
		return;
	if (!p) {
		set_bit(block, s->needed);
		goto denied;
	}
	if (s->pins >= SH_MAX_PINS)
		goto denied;
	p += ((b->addr >> 12) & 1023) * 8;
	for (i = 0; i < 4; ++i, p += 2) {
		u32 gen;

		if (READ_ONCE(p[0]))
			continue;
		get_page(b->page);
		s->pins++;
		b->grant = p;
		gen = le32_to_cpu(READ_ONCE(p[1])) + 1;
		WRITE_ONCE(p[1], cpu_to_le32(gen ? gen : 1));
		dma_wmb();
		/* Address offset and size must be indivisible on the reader.
		 * The DMA burst itself need not be atomic across both words. */
		WRITE_ONCE(p[0], cpu_to_le32(((b->size - 1) << 12) |
					   (b->addr & 4095) | b->kind));
		return;
	}
denied:
	WRITE_ONCE(s->denied, s->denied + 1);
}

static void revoke(struct mtk_shadow_session *s, struct mtk_shadow_buffer *b)
{
	if (!b->grant)
		return;
	WRITE_ONCE(b->grant[0], 0);
	dma_wmb();
	b->grant = NULL;
	/* A grant first consumes one of SH_MAX_PINS credits. Its slot in
	 * this queue is reserved even when all other grants retire at once. */
	s->retired[s->head % SH_MAX_PINS] = b->page;
	s->head++;
}

void mtk_shadow_add(struct mtk_shadow_buffer *b, struct device *dev,
		    const void *va, dma_addr_t addr, u32 size, u8 kind)
{
	unsigned long flags;
	const u8 *end;
	struct page *page;

	if (kind < MTK_SHADOW_WLAN_RX || kind > MTK_SHADOW_TX_HEADER ||
	    !dev || !va || !virt_addr_valid(va) || !IS_ALIGNED(addr, 4) ||
	    size < 1024 || size > (kind == MTK_SHADOW_TX_HEADER ? 65536 : 4096) ||
	    (kind == MTK_SHADOW_TX_HEADER && (size != 65536 || !IS_ALIGNED(addr, 65536))) ||
	    dma_mapping_error(dev, addr) || addr < 0x40000000ULL ||
	    addr > 0x100000000ULL - size || virt_to_phys(va) != addr)
		goto invalid;
	end = (const u8 *)va + size - 1;
	page = virt_to_head_page(va);
	/* Only page fragments and WARP compound pages support get_page. */
	if (PageSlab(page) || PageReserved(page) || !virt_addr_valid(end) ||
	    virt_to_phys(end) != addr + size - 1 || page != virt_to_head_page(end))
		goto invalid;
	spin_lock_irqsave(&pool_lock, flags);
	if (unlikely(!hlist_unhashed(&b->node))) {
		if (holder)
			revoke(holder, b);
		hash_del(&b->node);
	}
	b->dev = dev;
	b->page = page;
	b->addr = addr;
	b->size = size;
	b->kind = kind;
	hash_add(buffers, &b->node, b->addr >> 12);
	if (holder && holder->publishing && !holder->revoked)
		grant(holder, b);
	spin_unlock_irqrestore(&pool_lock, flags);
	return;
invalid:
	mtk_shadow_del(b);
}
EXPORT_SYMBOL_GPL(mtk_shadow_add);

void mtk_shadow_del(struct mtk_shadow_buffer *b)
{
	unsigned long flags;

	spin_lock_irqsave(&pool_lock, flags);
	if (holder)
		revoke(holder, b);
	hash_del(&b->node);
	spin_unlock_irqrestore(&pool_lock, flags);
}
EXPORT_SYMBOL_GPL(mtk_shadow_del);

/* Reset and unbind may run from atomic context. Do not wait here. */
static void cancel_session(struct mtk_shadow_session *s)
{
	if (!s->revoked) {
		WRITE_ONCE(s->revoked, true);
		writel(0, s->control + SH_ACTIVE);
	}
}

static void update(unsigned int radio, const struct mtk_shadow_ring *set,
		   const unsigned int *stage)
{
	unsigned long flags;
	int i;

	if (radio >= MTK_SHADOW_RADIOS)
		return;
	spin_lock_irqsave(&pool_lock, flags);
	/* Reset clears the stage before taking pool_lock. Never reinstall
	 * stale descriptors after offline, even for a late FWDL callback. */
	if (set && (!stage || READ_ONCE(*stage) != WED_SHADOW_READY)) {
		spin_unlock_irqrestore(&pool_lock, flags);
		return;
	}
	if (holder)
		cancel_session(holder);
	for (i = 0; i < MTK_SHADOW_RINGS; i++) {
		struct mtk_shadow_ring *r = rings + radio * MTK_SHADOW_RINGS + i;

		*r = set ? set[i] : (struct mtk_shadow_ring){};
	}
	spin_unlock_irqrestore(&pool_lock, flags);
}

void mtk_shadow_online(unsigned int radio, const struct mtk_shadow_ring *set,
		       const unsigned int *stage)
{
	if (set)
		update(radio, set, stage);
}
EXPORT_SYMBOL_GPL(mtk_shadow_online);

void mtk_shadow_offline(unsigned int radio)
{
	update(radio, NULL, NULL);
}
EXPORT_SYMBOL_GPL(mtk_shadow_offline);

/* A coherent descriptor allocation cannot be retained with get_page().
 * Move its final free behind the TOPS fence. The original owner does not
 * wait for the observer and can replace the ring immediately. */
bool mtk_shadow_defer(struct device *owner, void *va, dma_addr_t addr, size_t len)
{
	unsigned long flags;
	bool moved = false;
	int i;

	spin_lock_irqsave(&pool_lock, flags);
	for (i = 0; i < MTK_SHADOW_MAX; i++) {
		struct mtk_shadow_ring *r;

		if (rings[i].desc == va && rings[i].owner == owner)
			rings[i] = (struct mtk_shadow_ring){};
		if (!holder)
			continue;
		r = &holder->leases[i].ring;
		if (va && r->owner == owner && r->desc == va) {
			cancel_session(holder);
			/* Preserve the arguments of the real owner. Even a
			 * mismatch must not free storage from under a reader. */
			if (!moved && !holder->leases[i].len) {
				holder->leases[i].dma = addr;
				holder->leases[i].len = len;
			}
			moved = true;
		}
	}
	spin_unlock_irqrestore(&pool_lock, flags);
	return moved;
}
EXPORT_SYMBOL_GPL(mtk_shadow_defer);

/* Avoid holding an IRQ lock while walking the whole Wi-Fi pool.
 * An added mapping either belongs to a future bucket walk or is
 * published by mtk_shadow_add(). Retiring one revokes it in place. */
static int scan(struct mtk_shadow_session *s, u32 pass)
{
	struct mtk_shadow_buffer *b;
	unsigned long flags;
	int i;

	for (i = 0; i < HASH_SIZE(buffers); ++i) {
		spin_lock_irqsave(&pool_lock, flags);
		if (pass && s->revoked) {
			spin_unlock_irqrestore(&pool_lock, flags);
			return -ESTALE;
		}
		hlist_for_each_entry(b, &buffers[i], node) {
			if (!pass)
				revoke(s, b);
			else if (pass == 1) {
				if (participating(s, b->dev))
					set_bit(b->addr >> 22, s->needed);
			} else {
				grant(s, b);
			}
		}
		spin_unlock_irqrestore(&pool_lock, flags);
		cond_resched();
	}
	return 0;
}

/* A 32-bit identity address limits the directory to 768 tables (24 MiB
 * in the most fragmented case). Allocate only for populated blocks.
 * A newly installed table can serve already-live mappings even if the
 * device keeps recycling their tokens without calling add again. */
static int install_tables(struct mtk_shadow_session *s)
{
	unsigned int i;
	bool rescan = false;

	for (i = SH_FIRST; i < SH_BLOCKS; ++i) {
		struct sh_table *t = &s->tables[i];
		unsigned long flags;
		dma_addr_t dma;
		__le32 *words;

		if (t->words || !test_bit(i, s->needed))
			continue;
		words = dma_alloc_coherent(s->dev, SH_TABLE_BYTES, &dma, GFP_KERNEL);
		if (!words)
			return -ENOMEM;
		if (!IS_ALIGNED(dma, 16) || dma < 0x40000000 ||
		    dma > 0x100000000ULL - SH_TABLE_BYTES) {
			dma_free_coherent(s->dev, SH_TABLE_BYTES, words, dma);
			return -ERANGE;
		}
		memset(words, 0, SH_TABLE_BYTES);
		dma_wmb();
		writel(dma, s->control + SH_TABLE(i));
		if (readl(s->control + SH_TABLE(i)) != dma) {
			/* Could be visible to a running reader. Keep the table
			 * until the same fence as a successful installation. */
			t->dma = dma;
			spin_lock_irqsave(&pool_lock, flags);
			t->words = words;
			spin_unlock_irqrestore(&pool_lock, flags);
			return -EIO;
		}
		spin_lock_irqsave(&pool_lock, flags);
		t->dma = dma;
		t->words = words;
		rescan = s->publishing;
		spin_unlock_irqrestore(&pool_lock, flags);
	}
	return rescan ? scan(s, 2) : 0;
}

/* AP-only service. Respond to hotplug or a failed reader by withdrawing
 * the session, never by touching a WED, PPE or WDMA producer register. */
int mtk_shadow_reap(struct mtk_shadow_session *s, u32 *denied)
{
	unsigned long flags;
	u32 freed = 0;
	int i;

	if (!s || READ_ONCE(s->revoked))
		return -ESTALE;
	i = install_tables(s);
	if (i)
		return i;
	if (READ_ONCE(s->revoked))
		return -ESTALE;
	*denied = READ_ONCE(s->denied);
	if (s->cutoff != s->tail || s->host_tail != s->host_cutoff) {
		for (i = 0; i < MTK_SHADOW_RADIOS; i++)
			if (readl(s->control + SH_ACK(i)) != s->ticket)
				return -EAGAIN;
		dma_rmb();
		while (s->host_tail != s->host_cutoff) {
			u32 id = s->pending_host[s->host_tail % SH_HOST_SLOTS];
			struct sh_host_slot *slot = &s->slots[id];

			/* Active readers have all crossed the same ticket. A
			 * retired slot is unavailable for reuse until count=0. */
			consume_host(slot);
			spin_lock_irqsave(&pool_lock, flags);
			s->host_packets -= slot->count;
			s->host_bytes -= slot->bytes;
			slot->retired = false;
			slot->count = 0;
			s->host_tail++;
			spin_unlock_irqrestore(&pool_lock, flags);
			cond_resched();
		}
		while (s->tail != s->cutoff) {
			put_page(s->retired[s->tail % SH_MAX_PINS]);
			s->tail++;
			freed++;
			cond_resched();
		}
	}
	spin_lock_irqsave(&pool_lock, flags);
	s->pins -= freed;
	s->cutoff = s->head;
	s->host_cutoff = s->host_head;
	if (s->tail != s->cutoff || s->host_tail != s->host_cutoff) {
		if (!++s->ticket)
			s->ticket++;
		dma_wmb();
		writel(s->ticket, s->control + SH_TICKET);
	}
	spin_unlock_irqrestore(&pool_lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(mtk_shadow_reap);

static void free_session(struct mtk_shadow_session *s)
{
	unsigned int i;

	for (i = 0; i < MTK_SHADOW_MAX; ++i) {
		struct mtk_shadow_ring *r = &s->leases[i].ring;

		if (!r->desc)
			continue;
		if (s->leases[i].len)
			dma_free_coherent(r->owner, s->leases[i].len,
					  (void *)r->desc, s->leases[i].dma);
		put_device(r->owner);
		put_device(r->dev);
	}
	while (s->tail != s->head) {
		put_page(s->retired[s->tail % SH_MAX_PINS]);
		s->tail++;
		cond_resched();
	}
	for (i = SH_FIRST; i < SH_BLOCKS; ++i)
		if (s->tables[i].words)
			dma_free_coherent(s->dev, SH_TABLE_BYTES, s->tables[i].words,
					  s->tables[i].dma);
	free_host(s);
	kvfree(s->retired);
	kvfree(s);
}

void mtk_shadow_drop(struct mtk_shadow_session *s, bool idle)
{
	unsigned long flags;

	if (!s)
		return;
	spin_lock_irqsave(&pool_lock, flags);
	cancel_session(s);
	s->publishing = false;
	s->hosting = false;
	spin_unlock_irqrestore(&pool_lock, flags);
	scan(s, 0);
	spin_lock_irqsave(&pool_lock, flags);
	if (!idle) {
		/* Keep the holder so future WARP frees are quarantined too. */
		poisoned = true;
		spin_unlock_irqrestore(&pool_lock, flags);
		return;
	}
	WRITE_ONCE(holder, NULL);
	spin_unlock_irqrestore(&pool_lock, flags);
	free_session(s);
}
EXPORT_SYMBOL_GPL(mtk_shadow_drop);

int mtk_shadow_claim_v2(struct mtk_shadow_session **out, struct device *dev,
		     void __iomem *control)
{
	struct mtk_shadow_session *s;
	unsigned long flags;
	unsigned int i;
	int ret;

	s = kvzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	s->retired = kvcalloc(SH_MAX_PINS, sizeof(struct page *), GFP_KERNEL);
	if (!s->retired) {
		kvfree(s);
		return -ENOMEM;
	}
	s->dev = dev;
	s->control = control;
	spin_lock_irqsave(&pool_lock, flags);
	if (holder || poisoned) {
		spin_unlock_irqrestore(&pool_lock, flags);
		free_session(s);
		return -EBUSY;
	}
	for (i = 0; i < MTK_SHADOW_MAX; i++) {
		struct mtk_shadow_ring *r = &rings[i];
		u32 count;

		if (!r->desc || !r->owner || !r->dev || !r->control ||
		    !r->regs || !r->mib || !IS_ALIGNED(r->base, 16) ||
		    r->count < 2 || r->count > 4096 || !is_power_of_2(r->count) ||
		    r->stride != (i % 3 ? 16 : 32) || r->base < 0x40000000 ||
		    r->base > 0x100000000ULL - r->stride * r->count)
			continue;
		count = readl(r->regs + 4);
		if (!wed_readable(r) ||
		    (count & 0xff0fff) != (r->count & 4095) || readl(r->regs) != r->base)
			continue;
		get_device(r->owner);
		get_device(r->dev);
		s->leases[i].ring = *r;
		s->online |= BIT(i);
	}
	if (!s->online) {
		spin_unlock_irqrestore(&pool_lock, flags);
		free_session(s);
		return -ENODEV;
	}
	WRITE_ONCE(holder, s);
	spin_unlock_irqrestore(&pool_lock, flags);
	/* Called only after clearing retained state and before GO. */
	memset_io(control, 0, MTK_SHADOW_CONTROL_BYTES);
	ret = install_host(s);
	if (!ret)
		ret = scan(s, 1);
	if (!ret)
		ret = install_tables(s);
	if (ret)
		goto fail;
	spin_lock_irqsave(&pool_lock, flags);
	s->publishing = true;
	spin_unlock_irqrestore(&pool_lock, flags);
	ret = scan(s, 2);
	if (ret)
		goto fail;
	for (i = 0; i < MTK_SHADOW_MAX; ++i) {
		struct mtk_shadow_ring *r = &s->leases[i].ring;
		void __iomem *dst = control + SH_RING(i);

		if (!r->desc)
			continue;
		writel(r->base, dst);
		writel(r->count, dst + 4);
		writel(~r->base, dst + 8);
		writel(~r->count, dst + 12);
	}
	dma_wmb();
	spin_lock_irqsave(&pool_lock, flags);
	if (!s->revoked) {
		s->hosting = true;
		writel(s->online, control + SH_ACTIVE);
	}
	spin_unlock_irqrestore(&pool_lock, flags);
	if (!READ_ONCE(s->pins) || READ_ONCE(s->revoked) ||
	    readl(control + SH_ACTIVE) != s->online) {
		ret = -ESTALE;
		goto fail;
	}
	*out = s;
	return 0;
fail:
	mtk_shadow_drop(s, true);
	return ret;
}
EXPORT_SYMBOL_GPL(mtk_shadow_claim_v2);
