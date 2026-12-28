// SPDX-License-Identifier: GPL-2.0-only
/* Standalone MT7988 TOPS owner. Explicit module load on a dedicated build.
 * No DT alias, no automatic binding to other boards or firmware fallback.
 * Boot/reset sequence follows mtk_npu/firmware.c. Mailbox and flow control
 * follow the MT7988 TOPS service protocol (meehien/linux-bpi 1951dc3).
 */
#include <linux/clk.h>
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/of_address.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/pm_domain.h>
#include <linux/pm_runtime.h>
#include <linux/random.h>
#include <linux/version.h>
#include "npu/mbox.h"
#include "npu/mcu.h"
#include "npu/tdma.h"
#include "unicast_code.h"
#include "wdma-shadow.h"

#define ABI 0x57444301u
/* Older drivers ignore unknown module parameters. A different arm value
 * prevents an old forwarding build from accepting a loopback request. */
#define LOOP_ARM 0x57444c01u
#define REPORT_ABI 0x464c5701u
#define REPORT_WORDS 54
#define CONTROL_OFFSET (CLUST_L2SRAM_COM + 0x16000)
#define START_ID (CONTROL_OFFSET + 0xc4)
#define DMA_OWNER (CONTROL_OFFSET + 0xc8)
#define BANK_OFFSET (CONTROL_OFFSET + 0x800)
#define LOOP_RECEIPT(i) (CONTROL_OFFSET + 0x600 + (i) * 64)
#define RX_SLOT_ZERO(i) (CLUST_L2SRAM_COM + 0x10000 + (i) * 0x400)
#define DRAM_SIZE SZ_128K
#define WDT_STATUS 0x140b0
#define WDT_MODE(i) ((i) == CORE_MGMT ? 0x12000 : 0x512000 + 0x100 * (i))
#define DM(i) (TOP_CORE_M_DTCM + 4 * (i))
#define HP_START(i) (0x506014 + 0x100 * (i))
#define ENABLED (TX_DMA_EN | RX_DMA_EN)
#define BUSY (TX_DMA_BUSY | RX_DMA_BUSY)

extern int mtk_hnat_unicast_control(u32 abi, int enable, u64 *bindings);

static unsigned int token;
module_param(token, uint, 0);
MODULE_PARM_DESC(token, "Optional one-session UDP observation cookie, zero disables");

static bool existing_flows;
module_param(existing_flows, bool, 0);
MODULE_PARM_DESC(existing_flows, "One bounded pass over eligible existing bindings after startup");

static bool loopback, shadow, shadow_stall;
module_param(shadow_stall, bool, 0);
MODULE_PARM_DESC(shadow_stall, "Pause the lab TDMA consumer once for 500 ms");
static unsigned int arm;
module_param(arm, uint, 0);
MODULE_PARM_DESC(arm, "Exclusive TOPS: 0x57444301 inline, 0x57444c01 loopback, 0x57445302 independent WDMA observer");

/* Optional, immutable destination rules. Never install forwarding policy. */
static u8 bank[8 * 24];
static char rules[sizeof(bank) * 2 + 1];
module_param_string(rules, rules, sizeof(rules), 0);
MODULE_PARM_DESC(rules, "Eight network-order rule slots encoded as 384 hex digits");

static int parse_bank(void)
{
	unsigned int i;
	bool end = false;

	if (!rules[0])
		return 0;
	if (strlen(rules) != sizeof(bank) * 2 || hex2bin(bank, rules, sizeof(bank)))
		return -EINVAL;
	for (i = 0; i < sizeof(bank); i += 24) {
		const u8 *b = &bank[i];

		if (!memchr_inv(b, 0, 24)) {
			end = true;
			continue;
		}
		if (end || (b[0] != 4 && b[0] != 6) || b[1] > (b[0] == 4 ? 32 : 128) ||
		    (b[2] && b[2] != 6 && b[2] != 17) || b[3] ||
		    memcmp(b + 4, b + 6, 2) > 0 ||
		    (b[0] == 4 && memchr_inv(b + 12, 0, 12)))
			return -EINVAL;
	}
	return 0;
}

struct copy_dev {
	struct device *dev, *pd[2];
	struct device_link *link[2];
	struct clk_bulk_data clocks[5];
	void __iomem *base, *tdma;
	void *mem[2];
	dma_addr_t dma[2];
	struct delayed_work watch;
	struct wdma_shadow *observer;
	struct completion response;
	struct mutex reader;
	unsigned long booting, init;
	int irq, wdt;
	u32 want, result, last_hb, misses, start_id;
	u64 bindings;
	bool powered, running, live, failed, steering, owned, armed, fenced, idle;
};

static irqreturn_t event(int irq, void *data)
{
	struct copy_dev *c = data;
	void __iomem *b = c->base;
	u32 i, msg, result, bits;
	bool handled = false;

	/* Only this driver's boot may produce a completion. In particular
	 * no IRQ may clear a previous owner's mailbox during probe. */
	if (irq == READ_ONCE(c->wdt)) {
		bits = readl(b + WDT_STATUS);
		if (!bits)
			return IRQ_NONE;
		if (!READ_ONCE(c->owned) || (bits & ~READ_ONCE(c->booting)))
			goto unclaimed;
		for (i = 0; i < CORE_NPU_NUM; i++)
			if (bits & BIT(i))
				writel(readl(b + WDT_MODE(i)) | 0x22000000, b + WDT_MODE(i));
		WRITE_ONCE(c->failed, true);
		return IRQ_HANDLED;
	}
	for (i = 0; i < CORE_NPU_NUM; i++) {
		u32 set = i == CORE_MGMT ? NPU_TOP_CM_TO_AP_CMD_SET :
					   NPU_CLUST0_CX_TO_AP_CMD_SET(i);

		bits = readl(b + set);
		if (!bits)
			continue;
		if (!READ_ONCE(c->owned) || !test_bit(i, &c->booting))
			goto unclaimed;
		handled = true;
		msg = readl(b + set + 12);
		result = readl(b + set + 16);
		writel(bits, b + set + 4);
		if (bits != 1) {
			WRITE_ONCE(c->failed, true);
		} else if (msg == MCU_CMD_TYPE_INIT_DONE) {
			/* The offload firmware selects its ring by PRID & 3. */
			if ((i != CORE_MGMT && (result & 3) != i) ||
			    test_and_set_bit(i, &c->init))
				WRITE_ONCE(c->failed, true);
		} else if (i != CORE_MGMT || READ_ONCE(c->init) != CORE_NPU_MASK) {
			WRITE_ONCE(c->failed, true);
		} else if (msg == 0x400) {
			u32 want = READ_ONCE(c->want);

			if (result || READ_ONCE(c->live) ||
			    (want != 0x320 && want != 0x324))
				WRITE_ONCE(c->failed, true);
			else
				WRITE_ONCE(c->live, true);
		} else if (msg >= 0x300 && msg <= 0x3ff &&
			   msg == READ_ONCE(c->want)) {
			WRITE_ONCE(c->want, 0);
			c->result = result;
			complete(&c->response);
		} else {
			WRITE_ONCE(c->failed, true);
		}
	}
	return handled ? IRQ_HANDLED : IRQ_NONE;

unclaimed:
	/* A retained level can be asserted as soon as the IRQ is enabled.
	 * Suppress that line until devm_free_irq(), without an MMIO ack. */
	WRITE_ONCE(c->failed, true);
	disable_irq_nosync(irq);
	return IRQ_HANDLED;
}

/* Serialised by probe, then by the stats reader mutex. */
static int command(struct copy_dev *c, u32 cmd, u32 arg)
{
	void __iomem *b = c->base;
	u32 v;

	if (READ_ONCE(c->failed) ||
	    readl_poll_timeout(b + NPU_TOP_AP_TO_CM_CMD_SET, v, !v, 50, 10000))
		return -EIO;
	reinit_completion(&c->response);
	WRITE_ONCE(c->want, 0x300 + cmd);
	writel(0, b + NPU_TOP_AP_TO_CM_MSG_N(0));
	writel(cmd, b + NPU_TOP_AP_TO_CM_MSG_N(1));
	writel(arg, b + NPU_TOP_AP_TO_CM_MSG_N(2));
	writel(1, b + NPU_TOP_AP_TO_CM_CMD_SET);
	if (!wait_for_completion_timeout(&c->response, msecs_to_jiffies(500))) {
		WRITE_ONCE(c->want, 0);
		WRITE_ONCE(c->failed, true);
		return -ETIMEDOUT;
	}
	if (READ_ONCE(c->failed))
		return -EIO;
	if (cmd == 0x22 && c->result == 0x10)
		return -EAGAIN;
	return c->result ? -EPROTO : 0;
}

static void boot(struct copy_dev *c, u32 i)
{
	void __iomem *b = c->base;
	bool mgmt = i == CORE_MGMT;
	u32 ctrl = mgmt ? TOP_CORE_NPU_CTRL : CLUST_CORE_NPU_CTRL(i);
	u32 rst = mgmt ? TOP_CORE_NPU_SW_RST : CLUST_CORE_NPU_SW_RST(i);
	u32 itcm = mgmt ? TOP_CORE_M_ITCM : CLUST_CORE_X_ITCM(i);
	const u32 *code = mgmt ? mgmt_code : offload_code;
	size_t n = mgmt ? ARRAY_SIZE(mgmt_code) : ARRAY_SIZE(offload_code);

	writel(0x40020000, b + (mgmt ? TOP_CORE_M_RESET_VECTOR : CLUST_CORE_X_RESET_VECTOR(i)));
	writel(0, b + rst);
	writel(1, b + ctrl);
	writel(1, b + (mgmt ? TOP_CORE_M_STAT_VECTOR_SEL : CLUST_CORE_X_STAT_VECTOR_SEL(i)));
	writel(1, b + rst);
	writel(0, b + rst);
	for (size_t j = 0; j < n; j++)
		writel(code[j], b + itcm + 4 * j);
	readl(b + itcm + 4 * (n - 1));
	set_bit(i, &c->booting);
	writel(0, b + ctrl);
}

static void withdraw(struct copy_dev *c)
{
	if (c->steering) {
		mtk_hnat_unicast_control(ABI, 0, &c->bindings);
		c->steering = false;
	}
}

/* The stock engine uses four 52-slot RX rings. Require the complete
 * dedicated geometry before touching TDMA, even if a cursor is corrupt. */
static bool copy_rings(struct copy_dev *c)
{
	void __iomem *t = c->tdma;
	unsigned int i;

	if (readl(t + TDMA_TX_BASE_0) != 0x09814000 ||
	    readl(t + TDMA_TX_MAX_CNT_0) != 256)
		return false;
	for (i = 0; i < TDMA_RING_NUM; ++i)
		if (readl(t + TDMA_RX_BASE_X(i)) != 0x09810000 + i * 0x400 ||
		    readl(t + TDMA_RX_MAX_CNT_X(i)) != 32)
			return false;
	return true;
}

static bool copy_layout(struct copy_dev *c)
{
	void __iomem *t = c->tdma;
	unsigned int i;

	if (!copy_rings(c) || readl(t + TDMA_TX_CTX_IDX_0) >= 256 ||
	    readl(t + TDMA_TX_DTX_IDX_0) >= 256)
		return false;
	for (i = 0; i < TDMA_RING_NUM; ++i)
		if (readl(t + TDMA_RX_CRX_IDX_X(i)) >= 32 ||
		    readl(t + TDMA_RX_DRX_IDX_X(i)) >= 32)
			return false;
	return copy_rings(c);
}

/* Even the one-shot test uses PSE port 10, never TDMA LB_MODE. Busy
 * bits may fluctuate in service but must be clear before takeover. */
static bool copy_channel(u32 val, u32 enable, u32 busy, bool run)
{
	if (val == U32_MAX)
		return false;
	return run ? (val & enable) == enable : !(val & (enable | busy));
}

static bool copy_state(struct copy_dev *c, bool run)
{
	void __iomem *t = c->tdma;
	u32 mask = ENABLED | LB_MODE | (run ? 0 : BUSY);
	u32 want = run ? ENABLED : 0;

	return (readl(t + TDMA_GLO_CFG0) & mask) == want &&
	       copy_channel(readl(t + TDMA_PREF_TX_CFG), PREF_EN, PREF_BUSY, run) &&
	       copy_channel(readl(t + TDMA_PREF_RX_CFG), PREF_EN, PREF_BUSY, run) &&
	       copy_channel(readl(t + TDMA_WRBK_TX_CFG), WRBK_EN, WRBK_BUSY, run) &&
	       copy_channel(readl(t + TDMA_WRBK_RX_CFG), WRBK_EN, WRBK_BUSY, run) &&
	       (!run || copy_layout(c)) &&
	       (readl(t + TDMA_GLO_CFG0) & mask) == want;
}

static bool copy_quiet(struct copy_dev *c)
{
	unsigned int i;

	for (i = 0; i < CORE_OFFLOAD_NUM; ++i)
		if (readl(c->base + HP_START(i)) & (BIT(15) | 1))
			return false;
	return copy_state(c, false);
}

/* The command can time out either side of the DMA enable. Ring
 * geometry alone cannot distinguish the previous session from ours.
 * Management echoes the fresh ID just before enabling its channels. */
static bool copy_confirmed(struct copy_dev *c)
{
	return c->armed && c->start_id && readl(c->base + DMA_OWNER) == c->start_id &&
	       readl(c->base + START_ID) == c->start_id && copy_rings(c) &&
	       readl(c->base + DMA_OWNER) == c->start_id &&
	       readl(c->base + START_ID) == c->start_id;
}

/* A previous poll may have slept across a NETSYS reset. */
static bool stop_channel(struct copy_dev *c, u32 offset, u32 enable, u32 busy)
{
	void __iomem *reg = c->tdma + offset;
	u32 v;

	if (!copy_confirmed(c) || readl(c->tdma + TDMA_GLO_CFG0) == U32_MAX)
		return false;
	v = readl(reg);
	if (v == U32_MAX)
		return false;
	if (v & enable)
		writel(v & ~enable, reg);
	return !readl_poll_timeout(reg, v, !(v & (busy | enable)), 50, 100000);
}

/* A quiet engine is insufficient after a reset. A partial probe can
 * still have its own start ID with no grant, but an active session must
 * never fall back to the pre-grant state. Do not adopt a new owner's ID. */
static bool fence_session(struct copy_dev *c, u32 grant)
{
	return c->start_id && c->start_id != U32_MAX &&
	       (grant == c->start_id || (!grant && !READ_ONCE(c->live))) &&
	       readl(c->base + START_ID) == c->start_id &&
	       readl(c->base + DMA_OWNER) == grant &&
	       readl(c->base + START_ID) == c->start_id;
}

/* Stop admitting traffic before fencing the five cores. Keep backing
 * pages reserved on a failed DMA fence, including an incomplete probe. */
static bool fence(struct copy_dev *c)
{
	void __iomem *b = c->base, *t = c->tdma;
	u32 i, v, grant;
	bool idle = true;

	if (!c->owned)
		return false;
	grant = readl(b + DMA_OWNER);
	for (i = 0; i < CORE_NPU_NUM; i++) {
		/* Probe can abort partway through the boot sequence. */
		if (!test_bit(i, &c->booting))
			continue;
		if (!fence_session(c, grant))
			goto failed;
		writel(1, b + (i == CORE_MGMT ? TOP_CORE_NPU_CTRL : CLUST_CORE_NPU_CTRL(i)));
		if (!fence_session(c, grant))
			goto failed;
		writel(1, b + (i == CORE_MGMT ? TOP_CORE_NPU_SW_RST : CLUST_CORE_NPU_SW_RST(i)));
	}
	readl(b + TOP_CORE_NPU_SW_RST);
	if (!fence_session(c, grant))
		goto failed;
	/* Cluster ownership alone does not authorise a write to shared
	 * NETSYS registers. A stopped engine needs no writes at all. */
	if (!copy_state(c, false)) {
		/* Continue stopping the remaining engines on timeout. */
		idle &= stop_channel(c, TDMA_PREF_TX_CFG, PREF_EN, PREF_BUSY);
		idle &= stop_channel(c, TDMA_PREF_RX_CFG, PREF_EN, PREF_BUSY);
		idle &= stop_channel(c, TDMA_GLO_CFG0, ENABLED, BUSY);
		idle &= stop_channel(c, TDMA_WRBK_TX_CFG, WRBK_EN, WRBK_BUSY);
		idle &= stop_channel(c, TDMA_WRBK_RX_CFG, WRBK_EN, WRBK_BUSY);
	}
	for (i = 0; i < CORE_OFFLOAD_NUM; i++)
		if (readl_poll_timeout(b + HP_START(i), v, !(v & (BIT(15) | 1)), 50, 100000))
			idle = false;
	if (!idle)
		goto failed;
	if (readl(t + TDMA_GLO_CFG0) & LB_MODE) {
		if (!copy_confirmed(c))
			goto failed;
		v = readl(t + TDMA_GLO_CFG0);
		if (v & (BUSY | ENABLED))
			goto failed;
		if (v & LB_MODE)
			writel(v & ~LB_MODE, t + TDMA_GLO_CFG0);
	}
	if (copy_quiet(c) && fence_session(c, grant))
		return true;
failed:
	dev_crit(c->dev, "unicast DMA fence unverified, reserving buffers until power cycle\n");
	return false;
}

/* The watchdog can precede module removal by an arbitrary interval.
 * Never repeat writes for a fenced device or reuse a stale idle result. */
static bool release_idle(struct copy_dev *c)
{
	if (!c->fenced)
		return fence(c);
	if (!c->idle)
		return false;
	if (copy_quiet(c) && copy_confirmed(c))
		return true;
	dev_crit(c->dev, "unicast DMA changed after fence, retaining buffers\n");
	return false;
}

static void release(struct copy_dev *c)
{
	bool idle = true;
	int i;

	withdraw(c);
	if (c->irq > 0)
		devm_free_irq(c->dev, c->irq, c);
	if (c->wdt > 0)
		devm_free_irq(c->dev, c->wdt, c);
	if (c->owned) {
		if (c->booting)
			idle = release_idle(c);
		WRITE_ONCE(c->owned, false);
	}
	wdma_shadow_release(c->observer, idle);
	c->observer = NULL;
	if (shadow && idle)
		for (i = 0; i < 2; ++i)
			if (c->mem[i])
				memzero_explicit(c->mem[i], DRAM_SIZE);
	for (i = 1; i >= 0; --i) {
		if (c->mem[i] && idle)
			dma_free_coherent(c->dev, DRAM_SIZE, c->mem[i], c->dma[i]);
		c->mem[i] = NULL;
	}
	if (c->powered) {
		pm_runtime_put_sync(c->dev);
		clk_bulk_disable_unprepare(ARRAY_SIZE(c->clocks), c->clocks);
		c->powered = false;
	}
	pm_runtime_disable(c->dev);
	for (i = 1; i >= 0; --i) {
		if (c->link[i])
			device_link_del(c->link[i]);
		if (!IS_ERR_OR_NULL(c->pd[i]))
			dev_pm_domain_detach(c->pd[i], true);
	}
}

static int power(struct copy_dev *c)
{
	int i, ret;
	static const char *const names[] = { "bus", "sram", "xdma", "offload", "mgmt" };

	for (i = 0; i < ARRAY_SIZE(c->clocks); i++)
		c->clocks[i].id = names[i];
	ret = devm_clk_bulk_get(c->dev, ARRAY_SIZE(c->clocks), c->clocks);
	if (ret)
		return ret;
	for (i = 0; i < 2; i++) {
		c->pd[i] = dev_pm_domain_attach_by_id(c->dev, i);
		if (IS_ERR_OR_NULL(c->pd[i]))
			return c->pd[i] ? PTR_ERR(c->pd[i]) : -ENODEV;
		c->link[i] = device_link_add(c->dev, c->pd[i], DL_FLAG_STATELESS | DL_FLAG_PM_RUNTIME);
		if (!c->link[i])
			return -ENOMEM;
	}
	ret = clk_bulk_prepare_enable(ARRAY_SIZE(c->clocks), c->clocks);
	if (ret)
		return ret;
	ret = pm_runtime_resume_and_get(c->dev);
	if (ret < 0) {
		clk_bulk_disable_unprepare(ARRAY_SIZE(c->clocks), c->clocks);
		return ret;
	}
	c->powered = true;
	return 0;
}

static int check_fuse(void)
{
	struct device_node *np = of_find_compatible_node(NULL, NULL, "mediatek,efuse");
	struct resource res;
	void __iomem *base;
	int ret = -ENODEV;

	if (np && !of_address_to_resource(np, 0, &res) && resource_size(&res) >= 0xd0c) {
		base = ioremap(res.start, resource_size(&res));
		if (base) {
			ret = readl(base + 0xd08) ? -ENODEV : 0;
			iounmap(base);
		}
	}
	of_node_put(np);
	return ret;
}

/* Quiet DMA alone does not grant ownership. A retained vendor ring,
 * stale command or pending watchdog bars a warm start. The only allowed
 * layouts are reset (all bases zero) and our own intact, stopped rings.
 * Recheck after allocating resources and again before arming. */
static bool copy_available(struct copy_dev *c)
{
	void __iomem *b = c->base;
	void __iomem *t = c->tdma;
	unsigned int i;

	if (READ_ONCE(c->failed) || !copy_quiet(c) || readl(b + WDT_STATUS) ||
	    readl(b + NPU_TOP_AP_TO_CM_CMD_SET) || readl(b + NPU_TOP_CM_TO_AP_CMD_SET))
		return false;
	for (i = 0; i < CORE_OFFLOAD_NUM; ++i)
		if (readl(b + NPU_CLUST0_CX_TO_AP_CMD_SET(i)) ||
		    readl(b + NPU_CLUST0_AP_TO_CX_CMD_SET(i)))
			return false;
	if (readl(t + TDMA_TX_BASE_0))
		return copy_layout(c) && copy_quiet(c) && !READ_ONCE(c->failed);
	if (readl(t + TDMA_TX_MAX_CNT_0) == U32_MAX)
		return false;
	for (i = 0; i < TDMA_RING_NUM; ++i)
		if (readl(t + TDMA_RX_BASE_X(i)) ||
		    readl(t + TDMA_RX_MAX_CNT_X(i)) == U32_MAX)
			return false;
	return !readl(t + TDMA_TX_BASE_0) && copy_quiet(c) && !READ_ONCE(c->failed);
}

/* Exclusive one-shot. Leave slot zero owned by the CPU and verify its
 * coherent DRAM bytes independently after fencing all DMA engines. */
static int loop_once(struct copy_dev *c)
{
	u32 nonce = get_random_u32() | 1, mask, ring, i;
	const __le32 *slot;
	int ret;

	ret = command(c, 0x23, nonce);
	if (ret)
		return ret;
	mask = readl(c->base + DM(74));
	if (!copy_confirmed(c) || !copy_layout(c) || readl(c->base + DM(73)) != nonce || !is_power_of_2(mask) ||
	    mask >= BIT(CORE_OFFLOAD_NUM) || READ_ONCE(c->live))
		return -EPROTO;
	ring = __ffs(mask);
	/* Management has stopped DMA. Check the real producer, the four
	 * offload receipts and the bus address before resetting the cores.
	 * A stale mailbox reply or matching DRAM bytes alone cannot pass. */
	if (!copy_quiet(c) ||
	    readl(c->tdma + TDMA_TX_CTX_IDX_0) != 1 ||
	    readl(c->tdma + TDMA_TX_DTX_IDX_0) != 1)
		return -EPROTO;
	for (i = 0; i < CORE_OFFLOAD_NUM; ++i) {
		void __iomem *d = c->base + RX_SLOT_ZERO(i);
		u32 addr = c->dma[i >> 1] + (i & 1) * (DRAM_SIZE / 2);
		u32 flags = readl(d + 4);

		if (readl(c->tdma + TDMA_RX_DRX_IDX_X(i)) != (i == ring) ||
		    readl(c->base + LOOP_RECEIPT(i)) != (i == ring ? nonce : 0) ||
		    readl(d) != addr || !!(flags & BIT(31)) != (i == ring) ||
		    (i == ring && (!(flags & BIT(30)) || ((flags >> 8) & 0xffff) != 128)))
			return -EPROTO;
	}
	c->idle = fence(c);
	c->fenced = true;
	if (!c->idle || READ_ONCE(c->failed))
		return -EIO;
	dma_rmb();
	slot = c->mem[ring >> 1] + (ring & 1) * (DRAM_SIZE / 2);
	if (le32_to_cpu(slot[0]) != 2 || le32_to_cpu(slot[1]) != 0x00020100 ||
	    le32_to_cpu(slot[2]) != 0x02000000 || le32_to_cpu(slot[3]) != 0xb588)
		return -EBADMSG;
	for (i = 4; i < 32; ++i)
		if (le32_to_cpu(slot[i]) != (nonce ^ (i * 4)))
			return -EBADMSG;
	dev_info(c->dev, "TDMA PSE10 loopback passed: RX ring %u, 128 bytes, no steering\n",
		 ring);
	return 0;
}

static int startup(struct copy_dev *c, struct platform_device *pdev)
{
	u32 i, seq, v;
	int irq, ret;

	if (!copy_available(c))
		return -EBUSY;
	for (i = 0; i < 2; ++i) {
		c->mem[i] = dma_alloc_coherent(c->dev, DRAM_SIZE, &c->dma[i], GFP_KERNEL);
		if (!c->mem[i])
			return -ENOMEM;
		if (c->dma[i] < 0x40000000 || c->dma[i] > 0xffc00000 ||
		    !IS_ALIGNED(c->dma[i], 4096))
			return -ERANGE;
	}
	/* RX slot zero in each ring is a preflight source, never a TX. */
	for (i = 0; i < CORE_OFFLOAD_NUM; i++) {
		u32 offset = (i & 1) * DRAM_SIZE / 2, n;
		u32 *slot = c->mem[i >> 1] + offset;
		u32 address = c->dma[i >> 1] + offset;

		for (n = 0; n < 1536; n += 4)
			slot[n / 4] = ABI ^ address ^ n;
	}
	dma_wmb();
	irq = platform_get_irq_byname(pdev, "mbox");
	if (irq <= 0)
		return -ENODEV;
	ret = devm_request_irq(c->dev, irq, event, IRQF_NO_AUTOEN, dev_name(c->dev), c);
	if (ret)
		return ret;
	c->irq = irq;
	irq = platform_get_irq_byname(pdev, "wdt");
	if (irq <= 0)
		return -ENODEV;
	WRITE_ONCE(c->wdt, irq);
	ret = devm_request_irq(c->dev, irq, event, IRQF_NO_AUTOEN, dev_name(c->dev), c);
	if (ret) {
		WRITE_ONCE(c->wdt, 0);
		return ret;
	}
	/* DMA allocation and both IRQ requests can sleep. */
	if (!copy_available(c))
		return -EBUSY;
	/* Keep both handlers passive through enable. A retained interrupt
	 * must fail probe without touching WDT, mailboxes or core reset. */
	enable_irq(c->wdt);
	if (READ_ONCE(c->failed))
		return -EBUSY;
	enable_irq(c->irq);
	if (!copy_available(c))
		return -EBUSY;
	WRITE_ONCE(c->owned, true);
	/* Clear private cluster state before starting the management core. */
	writel(0, c->base + CONTROL_OFFSET);
	c->start_id = (get_random_u32() & 0x7fffffffu) | 1;
	writel(0, c->base + DMA_OWNER);
	writel(c->start_id, c->base + START_ID);
	if (readl(c->base + CONTROL_OFFSET) || readl(c->base + DMA_OWNER) ||
	    readl(c->base + START_ID) != c->start_id)
		return -EIO;
	for (i = 0; i < sizeof(bank); i += 4) {
		u32 word;

		memcpy(&word, bank + i, 4);
		writel(word, c->base + BANK_OFFSET + i);
		if (readl(c->base + BANK_OFFSET + i) != word)
			return -EIO;
	}
	writel(token, c->base + BANK_OFFSET + sizeof(bank));
	if (readl(c->base + BANK_OFFSET + sizeof(bank)) != token)
		return -EIO;
	/* Never discard commands belonging to a previous session. */
	if (!copy_available(c))
		return -EBUSY;
	boot(c, CORE_MGMT);
	for (i = 0; i < CORE_OFFLOAD_NUM; ++i) {
		if (READ_ONCE(c->failed))
			return -EIO;
		boot(c, i);
	}
	ret = read_poll_timeout(READ_ONCE, v, v == CORE_NPU_MASK || READ_ONCE(c->failed),
				100, 250000, false, c->init);
	if (ret || READ_ONCE(c->failed))
		return ret ? ret : -EIO;
	for (i = 0; i < 2; ++i)
		if (command(c, 0x1c, (u32)c->dma[i] | i))
			return -EPROTO;
	if (command(c, 0x16, ABI))
		return -EIO;
	/* Only the following start commands may program dedicated rings. */
	if (!copy_available(c) || readl(c->base + DMA_OWNER) ||
	    readl(c->base + START_ID) != c->start_id)
		return -EBUSY;
	c->armed = true;
	if (loopback)
		return loop_once(c);
	if (shadow) {
		ret = wdma_shadow_start(&c->observer, c->dev, c->base, shadow_stall);
		if (ret)
			return ret;
		if (!copy_available(c))
			return -EBUSY;
		if (command(c, 0x24, SHADOW_ARM) || !READ_ONCE(c->live) ||
		    !copy_confirmed(c) ||
		    readl(c->base + DM(75)) != SHADOW_ARM ||
		    readl(c->base + CONTROL_OFFSET) != SHADOW_ARM || !copy_state(c, true))
			return -EPROTO;
		seq = readl(c->base + DM(126));
		if (readl_poll_timeout(c->base + DM(126), v, v != seq, 50, 10000))
			return -ETIMEDOUT;
		return wdma_shadow_monitor(c->observer);
	}
	if (command(c, 0x20, 0) || !READ_ONCE(c->live) || !copy_confirmed(c))
		return -EIO;
	seq = readl(c->base + DM(126));
	ret = readl_poll_timeout(c->base + DM(126), v, v != seq, 50, 10000);
	if (ret)
		return ret;
	for (i = 0; i < 3; ++i) {
		ret = command(c, 0x22, 0);
		if (ret != -EAGAIN)
			break;
	}
	if (ret || readl(c->base + DM(0)) != ABI || readl(c->base + DM(6)) != REPORT_ABI ||
	    readl(c->base + DM(2)) != 1 || readl(c->base + DM(3)))
		return -EPROTO;
	return 0;
}

static void watch(struct work_struct *work)
{
	struct copy_dev *c = container_of(to_delayed_work(work), struct copy_dev, watch);
	u32 hb = readl(c->base + DM(126));
	u64 bindings;

	c->misses = hb == c->last_hb ? c->misses + 1 : 0;
	c->last_hb = hb;
	if (!READ_ONCE(c->running))
		return;
	if (READ_ONCE(c->failed) || c->misses >= 3 || !copy_confirmed(c) ||
	    !copy_state(c, true) ||
	    (shadow ? (readl(c->base + DM(75)) != SHADOW_ARM ||
		       readl(c->base + CONTROL_OFFSET) != SHADOW_ARM ||
		       wdma_shadow_monitor(c->observer)) :
	     mtk_hnat_unicast_control(ABI, existing_flows && !c->misses ? -2 : -1,
				       &bindings))) {
		WRITE_ONCE(c->failed, true);
		withdraw(c);
		mutex_lock(&c->reader);
		c->idle = fence(c);
		c->fenced = true;
		if (shadow) {
			/* A failed observer can stay loaded. Release its packet
			 * references immediately after a successful DMA fence. */
			wdma_shadow_release(c->observer, c->idle);
			c->observer = NULL;
		}
		mutex_unlock(&c->reader);
		dev_err(c->dev, "TOPS offline, DMA fence requested\n");
		return;
	}
	if (!shadow)
		WRITE_ONCE(c->bindings, bindings);
	schedule_delayed_work(&c->watch, msecs_to_jiffies(shadow ? 10 : 25));
}

/* The single reader also serialises management mailbox commands. */
static ssize_t stats_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct copy_dev *c = dev_get_drvdata(dev);
	u32 i, j, gen, v[73], flow[4][REPORT_WORDS];
	ssize_t n;
	int ret;

	if (!mutex_trylock(&c->reader))
		return -EBUSY;
	if (shadow) {
		bool active = READ_ONCE(c->running) && !READ_ONCE(c->failed) &&
			      copy_confirmed(c);

		n = wdma_shadow_report(c->observer, buf, active, c->start_id, token);
		if (active && (READ_ONCE(c->failed) || !READ_ONCE(c->running) ||
			       !copy_confirmed(c)))
			n = -EIO;
		goto out;
	}
	if (READ_ONCE(c->failed) || !READ_ONCE(c->running)) {
		n = sysfs_emit(buf, "active=0 failed=1\n");
		goto out;
	}
	ret = command(c, 0x22, 0);
	if (ret) {
		n = ret;
		if (ret != -EAGAIN)
			WRITE_ONCE(c->failed, true);
		goto out;
	}
	gen = readl(c->base + DM(1));
	for (i = 0; i < ARRAY_SIZE(v); ++i)
		v[i] = readl(c->base + DM(i));
	for (i = 0; i < ARRAY_SIZE(flow); ++i)
		for (j = 0; j < REPORT_WORDS; ++j)
			flow[i][j] = readl(c->base + DM(128 + i * REPORT_WORDS + j));
	if (v[6] != REPORT_ABI || !gen || (gen & 1) || gen != v[72] || gen != v[1] || v[0] != ABI ||
	    gen != readl(c->base + DM(1)) || READ_ONCE(c->failed)) {
		n = -EAGAIN;
		goto out;
	}
	n = sysfs_emit(buf, "active=%u fault=%u bindings=%llu submitted=%u completed=%u\n",
		       v[2], v[3], READ_ONCE(c->bindings), v[4], v[5]);
	for (i = 0; i < 4; ++i) {
		u32 *r = &v[8 + i * 16];

		n += sysfs_emit_at(buf, n,
			"ring=%u rx=%u group=%u wired=%u copies=%u bytes=%llu from=%u to=%u peer=%u ipv4=%u ipv6=%u other=%u tagged=%u fault=%u\n",
			i, r[1], r[2], r[3], r[4], ((u64)r[6] << 32) | r[5],
			r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14]);
	}
	/* Fixed-width report keeps all rings and the exact loaded bank in
	 * one generation, within PAGE_SIZE even for maximum counter values. */
	n += sysfs_emit_at(buf, n, "flow_v1=%*phN", 64, bank);
	n += sysfs_emit_at(buf, n, "%*phN", 64, bank + 64);
	n += sysfs_emit_at(buf, n, "%*phN\n", 64, bank + 128);
	for (i = 0; i < ARRAY_SIZE(flow); ++i) {
		n += sysfs_emit_at(buf, n, "report%u=", i);
		for (j = 0; j < REPORT_WORDS; ++j)
			n += sysfs_emit_at(buf, n, "%08x", flow[i][j]);
		n += sysfs_emit_at(buf, n, "\n");
	}
out:
	mutex_unlock(&c->reader);
	return n;
}
/* Destination MACs and rule prefixes are restricted to root. */
static DEVICE_ATTR(stats, 0400, stats_show, NULL);

/* Adapted from mtk_npu/init.c, Copyright (c) 2025 MediaTek Inc.
 * Author Ren-Ting Wang. Stop before either supplier. */
static int link_supplier(struct platform_device *pdev, const char *name)
{
	struct platform_device *supplier;
	struct device_node *node;
	int ret = 0;

	node = of_parse_phandle(pdev->dev.of_node, name, 0);
	if (!node)
		return -EINVAL;
	supplier = of_find_device_by_node(node);
	of_node_put(node);
	if (!supplier)
		return -ENODEV;
	if (supplier == pdev) {
		put_device(&supplier->dev);
		return -EINVAL;
	}

	/* Serialize provider readiness and link creation with supplier unbind. */
	device_lock(&supplier->dev);
	/* Some successful providers do not store platform driver data. */
	/* device_is_bound() is not exported to modules by Linux 6.6. */
	if (!supplier->dev.driver ||
	    supplier->dev.links.status != DL_DEV_DRIVER_BOUND)
		ret = -ENODEV;
	else if (!device_link_add(&pdev->dev, &supplier->dev,
				 DL_FLAG_AUTOREMOVE_CONSUMER))
		ret = -ENOMEM;
	device_unlock(&supplier->dev);
	put_device(&supplier->dev);
	return ret;
}

/* A declared DMAEngine provider can bind after an idle check. This
 * exclusive driver has no contract to borrow its channels or reset its
 * domain. Veto either provider before linking or powering the cluster. */
static bool hpdma_reserved(void)
{
	struct device_node *np;

	for_each_of_allnodes(np) {
		if (of_device_is_available(np) &&
		    (of_device_is_compatible(np, "mediatek,hpdma-sub") ||
		     of_device_is_compatible(np, "mediatek,hpdma-top"))) {
			of_node_put(np);
			return true;
		}
	}
	return false;
}

static int copy_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct device_node *np;
	struct resource res;
	struct copy_dev *c;
	int ret;

	if (xchg(&arm, 0) != (shadow ? SHADOW_ARM : loopback ? LOOP_ARM : ABI) || !of_root ||
	    of_property_match_string(of_root, "compatible", "bananapi,bpi-r4") ||
	    check_fuse() || of_count_phandle_with_args(dev->of_node, "power-domains",
						       "#power-domain-cells") != 2)
		return -ENODEV;
	if (hpdma_reserved())
		return -EBUSY;
	if (of_address_to_resource(dev->of_node, 0, &res) || res.start != 0x09100000 ||
	    resource_size(&res) < 0x900000 || dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32)))
		return -ENODEV;
	ret = link_supplier(pdev, "fe_mem");
	if (!ret)
		ret = link_supplier(pdev, "hnat");
	if (ret)
		return ret;
	c = devm_kzalloc(dev, sizeof(*c), GFP_KERNEL);
	if (!c)
		return -ENOMEM;
	c->dev = dev;
	c->base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(c->base))
		return PTR_ERR(c->base);
	np = of_parse_phandle(dev->of_node, "fe_mem", 0);
	if (!np)
		return -ENODEV;
	ret = of_address_to_resource(np, 0, &res);
	of_node_put(np);
	if (ret || res.start != 0x15100000 || resource_size(&res) < TDMA_BASE + 0x400)
		return -ENODEV;
	c->tdma = devm_ioremap(dev, res.start + TDMA_BASE, 0x400);
	if (!c->tdma)
		return -ENOMEM;
	init_completion(&c->response);
	mutex_init(&c->reader);
	INIT_DELAYED_WORK(&c->watch, watch);
	platform_set_drvdata(pdev, c);
	pm_runtime_enable(dev);
	ret = power(c);
	if (!ret)
		ret = startup(c, pdev);
	if (loopback) {
		platform_set_drvdata(pdev, NULL);
		release(c);
		return ret;
	}
	if (!ret && !READ_ONCE(c->failed))
		ret = device_create_file(dev, &dev_attr_stats);
	else if (!ret)
		ret = -EIO;
	if (!ret) {
		if (READ_ONCE(c->failed) || !copy_confirmed(c) || !copy_state(c, true))
			ret = -EPROTO;
		else if (!shadow)
			ret = mtk_hnat_unicast_control(ABI, 1, &c->bindings);
		if (ret)
			device_remove_file(dev, &dev_attr_stats);
		else {
			c->steering = !shadow;
			c->last_hb = readl(c->base + DM(126));
			WRITE_ONCE(c->running, true);
		}
	}
	if (ret) {
		release(c);
		return ret;
	}
	schedule_delayed_work(&c->watch, msecs_to_jiffies(shadow ? 10 : 25));
	return 0;
}

static void copy_shutdown(struct platform_device *pdev)
{
	struct copy_dev *c = platform_get_drvdata(pdev);

	if (!c || !xchg(&c->running, false))
		return;
	device_remove_file(c->dev, &dev_attr_stats);
	cancel_delayed_work_sync(&c->watch);
	withdraw(c);
	/* Firmware drain writes TDMA registers, too. */
	if (!READ_ONCE(c->failed) && copy_confirmed(c) && copy_state(c, true) &&
	    command(c, 0x21, 0))
		dev_warn(c->dev, "TOPS drain failed, forcing DMA fence\n");
	release(c);
}

static const struct of_device_id copy_match[] = {
	{ .compatible = "mediatek,npu" },
	{}
};

static struct platform_driver copy_driver = {
	.driver = {
		.name = "mt7988-unicast",
		.of_match_table = copy_match,
		.suppress_bind_attrs = true,
	},
	.shutdown = copy_shutdown,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 11, 0)
	.remove_new = copy_shutdown,
#else
	.remove = copy_shutdown,
#endif
};

/* platform_driver_probe fails the insertion if the NPU is already
 * bound. No deferred probing, autoload alias or automatic retry. */
static int __init copy_init(void)
{
	loopback = arm == LOOP_ARM;
	shadow = IS_ENABLED(CONFIG_MTK_WDMA_SHADOW) && arm == SHADOW_ARM;
	if (!shadow && shadow_stall)
		return -EINVAL;
	if (shadow) {
		if (existing_flows || rules[0])
			return -EINVAL;
	} else if (loopback) {
		if (existing_flows || token || rules[0])
			return -EINVAL;
	} else if (arm != ABI || parse_bank()) {
		return -EINVAL;
	}
	return platform_driver_probe(&copy_driver, copy_probe);
}
module_init(copy_init);

static void __exit copy_exit(void)
{
	platform_driver_unregister(&copy_driver);
}
module_exit(copy_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MT7988 exclusive TDMA unicast replication");
