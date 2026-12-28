// SPDX-License-Identifier: GPL-2.0-only
/* One outstanding command on the private ring. Never DMA to caller memory. */
#include <crypto/algapi.h>
#include <linux/delay.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/scatterlist.h>
#include <linux/sched.h>
#include "crypto-eip/crypto-eip197-inline-ddk.h"
#include "crypto-eip/lookaside-gcm.h"

#define GCM_RING 1
#define TAG_SIZE 16

struct gcm_dma {
	DMABuf_Handle_t handle;
	DMABuf_HostAddress_t host;
	unsigned int size;
};

/* Ring 1 has one producer and one in-flight command under mtk_eip_sa_lock.
 * Retain only its private DMA objects. Never retain a request, SG or key
 * pointer, and never deliver data from a late completion to the caller.
 */
static struct {
	struct gcm_dma sa, token, input, output;
	void *cookie;
	unsigned int expected;
	bool shared_rx;
} late;

static int dma_new(struct gcm_dma *buf, unsigned int bank, unsigned int size)
{
	DMABuf_Properties_t props = {
		.Bank = bank, .Size = size,
		.Alignment = MTK_EIP197_INLINE_DMA_ALIGNMENT_BYTE_COUNT,
		.fCached = true,
	};
	DMABuf_Status_t status;

	status = DMABuf_Alloc(props, &buf->host, &buf->handle);

	if (status != DMABUF_STATUS_OK) {
		pr_warn_ratelimited("EIP GCM: DMA bank=%u status=%d\n", bank, status);
		return -ENOMEM;
	}
	buf->size = size;
	memset(buf->host.p, 0, size);
	return 0;
}

static bool dma_drop(struct gcm_dma *buf)
{
	if (!buf->size)
		return true;
	memzero_explicit(buf->host.p, buf->size);
	if (DMABuf_Release(buf->handle) != DMABUF_STATUS_OK)
		return false;
	buf->size = 0;
	return true;
}

/* Only after all DMA has finished and the SA has been retired. Clean
 * other independent buffers even if one allocator reports a bad handle.
 */
static bool dma_retire(struct gcm_dma *output, struct gcm_dma *input,
		       struct gcm_dma *token, struct gcm_dma *sa)
{
	bool ok = dma_drop(output);

	ok &= dma_drop(input);
	ok &= dma_drop(token);
	ok &= dma_drop(sa);
	return ok;
}

/* The DDK strips E14 and its low-byte detail when decoding the primary
 * errors. Require E9 alone, and only the extended detail observed for a
 * rejected GCM tag on MT7988. Unknown details remain device errors.
 */
static bool gcm_auth_error(const u32 *token, unsigned int raw, unsigned int detail)
{
	unsigned int code;

	if (IOToken_ErrorCode_Get(token, &code) <= 0 || code != BIT(9))
		return false;

	return (raw & BIT(14)) ? detail == 0x4f : !detail;
}

/* PEC returns User_p from a software FIFO. Also compare the independent
 * seven-bit EIP-96 output identifier on shared and late RX. Use 1..113 to
 * avoid both zero and the reserved 0x76 ring race marker. This short
 * identifier supplements the private ring and full authenticated data.
 */
static unsigned int rx_app_id(void *cookie)
{
	return (unsigned long)cookie % 113 + 1;
}

static int check_result(const PEC_ResultDescriptor_t *result, u32 *output,
			const char *op, unsigned int expected,
			bool decrypt, bool invalidate, unsigned int app_id)
{
	IOToken_Output_Dscr_Ext_t out_ext = {};
	IOToken_Output_Dscr_t out = { .Ext_p = &out_ext };
	unsigned int overflow;

	if (IOToken_Parse(output, &out) <= 0) {
		pr_warn_ratelimited("EIP GCM: %s output token parse failed\n", op);
		return app_id ? -EUCLEAN : -EIO;
	}
	if (app_id && out.AppID != app_id) {
		pr_err("EIP GCM: RX output identifier mismatch\n");
		return -EUCLEAN;
	}
	overflow = (result->Status1 >> 20) & 3;
	if (overflow || out_ext.CfyErrors || out_ext.ExtErrors || out.ErrorCode) {
		if (decrypt && !invalidate && !overflow && !out_ext.CfyErrors &&
		    gcm_auth_error(output, out.ErrorCode, out_ext.ExtErrors))
			return -EBADMSG;
		pr_warn_ratelimited("EIP GCM: %s result overflow=%x engine=%x cfy=%x ext=%x\n",
				    op, overflow, out.ErrorCode,
				    out_ext.CfyErrors, out_ext.ExtErrors);
		return -EIO;
	}
	/* PEC derives DstPkt_ByteCount from the token too. For a single
	 * shared RX segment also check the independent EIP-202 RDR word.
	 * Reject short output before any stale ciphertext can reach the SG.
	 */
	if (app_id && (result->Status1 & (BIT(20) - 1)) != expected) {
		pr_warn_ratelimited("EIP GCM: RX segment length mismatch\n");
		return -EIO;
	}
	if (!invalidate && (result->DstPkt_ByteCount != expected ||
			    out.OutPacket_ByteCount != expected)) {
		pr_warn_ratelimited("EIP GCM: %s length expected=%u dst=%u token=%u\n",
				    op, expected, result->DstPkt_ByteCount,
				    out.OutPacket_ByteCount);
		return -EIO;
	}
	return 0;
}

/* -ETIMEDOUT means DMA ownership is uncertain. Invalidation must itself
 * complete before a submitted SA can be returned to the shared TR pool.
 * -EAGAIN is reserved for a busy ring with zero descriptors accepted.
 */
static int execute(PEC_CommandDescriptor_t *cmd, u32 header, bool invalidate,
		   unsigned int expected, bool decrypt,
		   struct mtk_gcm_completion *done)
{
	IOToken_Input_Dscr_Ext_t ext = {
		.HW_Services = invalidate ? IOTOKEN_CMD_INV_TR : IOTOKEN_CMD_PKT_LAC,
	};
	IOToken_Input_Dscr_t in = {
		.InPacket_ByteCount = cmd->SrcPkt_ByteCount,
		.Ext_p = &ext, .TknHdrWordInit = header,
	};
	u32 input[IOTOKEN_IN_WORD_COUNT_IL] = {}, output[IOTOKEN_OUT_WORD_COUNT_IL] = {};
	PEC_ResultDescriptor_t result = { .OutputToken_p = output };
	PEC_Status_t status;
	unsigned int count = 0;
	ktime_t deadline, spin_until, now, started;
	bool final_poll = false;
	int ret;
	unsigned int polls = 0, busy = 0;
	static unsigned long sequence;
	const char *op = invalidate ? "invalidate" : decrypt ? "decrypt" : "encrypt";

	BUILD_BUG_ON(GCM_RING == PEC_INTERFACE_ID || GCM_RING >= PEC_MAX_INTERFACE_NUM ||
		     GCM_RING == PEC_INLINE_INTERFACE || GCM_RING == PEC_REDIRECT_INTERFACE);
	if (unlikely(!++sequence))
		sequence++;
	cmd->User_p = (void *)sequence;
	if ((done->allow_drain || done->shared_rx) && !invalidate && decrypt)
		in.AppID = rx_app_id(cmd->User_p);
	if (IOToken_InWordCount_Get() > ARRAY_SIZE(input) ||
	    IOToken_OutWordCount_Get() > ARRAY_SIZE(output) ||
	    IOToken_Create(&in, input) <= 0) {
		pr_warn_ratelimited("EIP GCM: input token creation failed\n");
		return -EIO;
	}
	cmd->InputToken_p = input;
	/* PEC can report OK with zero accepted descriptors. Retry only
	 * before ownership transfers, never replay a submitted record. */
	deadline = ktime_add_ms(ktime_get(), 50);
	do {
		count = 0;
		status = PEC_Packet_Put(GCM_RING, cmd, 1, &count);
		if (count || (status != PEC_STATUS_BUSY && status != PEC_STATUS_OK))
			break;
		usleep_range(20, 50);
	} while (ktime_before(ktime_get(), deadline));
	if (status != PEC_STATUS_OK || count != 1) {
		pr_warn_ratelimited("EIP GCM: %s submit status=%d count=%u\n",
				    op, status, count);
		if (count || status == PEC_ERROR_INTERNAL)
			return -ETIMEDOUT;
		return status == PEC_STATUS_OK || status == PEC_STATUS_BUSY ? -EAGAIN : -EIO;
	}
	if (!invalidate)
		done->submitted = true;
	started = ktime_get();
	deadline = ktime_add_ms(started, 50);
	spin_until = ktime_add_us(started, 4);
	/* A descheduled poller can wake after the deadline with a valid
	 * completion already queued. Always check the ring before giving up.
	 */
	for (;;) {
		count = 0;
		status = PEC_Packet_Get(GCM_RING, &result, 1, &count);
		polls++;
		if (status == PEC_STATUS_BUSY)
			busy++;
		if (count || (status != PEC_STATUS_BUSY && status != PEC_STATUS_OK))
			break;
		if (final_poll) {
			done->timeout = true;
			if (done->allow_drain && !busy && status == PEC_STATUS_OK &&
			    !invalidate && decrypt && done->submitted && !late.cookie)
				done->drainable = true;
			break;
		}
		now = ktime_get();
		if (!ktime_before(now, deadline)) {
			/* We may have been preempted after the empty Get. */
			final_poll = true;
			continue;
		}
		/* Short completions otherwise pay a timer tick twice per
		 * record. Bound polling and yield immediately under pressure.
		 */
		if (!need_resched() && ktime_before(now, spin_until))
			cpu_relax();
		else
			usleep_range(10, 30);
	}
	if (status != PEC_STATUS_OK || count != 1 || result.User_p != cmd->User_p) {
		if (count)
			pr_err("EIP GCM: %s completion status=%d count=%u cookie_ok=%d\n",
			       op, status, count, result.User_p == cmd->User_p);
		else
			pr_err("EIP GCM: %s empty status=%d timeout=%d polls=%u busy=%u elapsed_us=%lld\n",
			       op, status, done->timeout, polls, busy,
			       ktime_us_delta(ktime_get(), started));
		return -ETIMEDOUT;
	}
	/* A FIFO cookie alone does not prove that the shared allocation
	 * was returned. Never invalidate or free on uncertain ownership.
	 */
	if (done->shared_rx && !invalidate &&
	    (result.NumParticles != 1 ||
	     !DMABuf_Handle_IsSame(&result.SrcPkt_Handle, &cmd->SrcPkt_Handle) ||
	     !DMABuf_Handle_IsSame(&result.DstPkt_Handle, &cmd->DstPkt_Handle))) {
		pr_err("EIP GCM: shared RX buffer identity mismatch\n");
		return -ETIMEDOUT;
	}
	ret = check_result(&result, output, op, expected, decrypt, invalidate,
			   done->shared_rx ? in.AppID : 0);
	/* Ownership errors pin the ring without counting a timer expiry. */
	return ret == -EUCLEAN ? -ETIMEDOUT : ret;
}

int mtk_gcm_hw(struct mtk_gcm_key *key, const u8 *iv, u8 *buf,
	       unsigned int aad, unsigned int len, bool decrypt,
	       struct mtk_gcm_sg *sg, struct mtk_gcm_completion *done)
{
	SABuilder_Params_t params = {};
	SABuilder_Params_Basic_t basic = {};
	struct gcm_dma sa = {}, token = {}, input = {}, output = {};

	/* Only input owns the shared handle. Output stays empty in this
	 * mode, including when the objects are moved into late.
	 */
	struct gcm_dma *result = done->shared_rx ? &input : &output;
	u8 counter[16] = { [15] = 1 };
	TokenBuilder_Params_t tp = { .IV_p = counter, .AdditionalValue = aad };
	PEC_CommandDescriptor_t cmd = {}, inv = {};
	unsigned int src = aad + len + (decrypt ? TAG_SIZE : 0);
	unsigned int dst = len + (decrypt ? 0 : TAG_SIZE);
	u32 words, header, *context = NULL;
	int ret = -EIO, rc;
	const char *stage = "sa-init";

	if (done->shared_rx && (!decrypt || aad != 5 || !len || dst >= src))
		return -EINVAL;
	memcpy(counter, iv, 12);
	rc = SABuilder_Init_Basic(&params, &basic, decrypt ?
				  SAB_DIRECTION_INBOUND : SAB_DIRECTION_OUTBOUND);
	if (rc)
		goto failed;
	/* Linux AEAD leaves the AAD in the caller's buffer. Authenticate it
	 * from the source, but start GCM output and REMRES at offset zero. */
	params.flags |= SAB_FLAG_SUPPRESS_HEADER;
	params.CryptoAlgo = SAB_CRYPTO_AES;
	params.CryptoMode = SAB_CRYPTO_MODE_GCM;
	params.KeyByteCount = key->size;
	params.Key_p = key->key;
	params.IVSrc = SAB_IV_SRC_TOKEN;
	params.AuthAlgo = SAB_AUTH_AES_GCM;
	params.AuthKey1_p = key->h;
	basic.ICVByteCount = TAG_SIZE;
	stage = "sa-size";
	rc = SABuilder_GetSizes(&params, &words, NULL, NULL);
	if (rc)
		goto failed;
	if (dma_new(&sa, MTK_EIP197_INLINE_BANK_TRANSFORM, max(words * 4, 256U)))
		return -ENOMEM;
	stage = "sa-build";
	rc = SABuilder_BuildSA(&params, sa.host.p, NULL, NULL);
	if (rc)
		goto failed;
	stage = "context-size";
	rc = TokenBuilder_GetContextSize(&params, &words);
	if (rc)
		goto failed;
	context = kcalloc(words, sizeof(u32), GFP_KERNEL);
	if (!context) {
		ret = -ENOMEM;
		goto free;
	}
	stage = "context-build";
	rc = TokenBuilder_BuildContext(&params, context);
	if (rc)
		goto failed;
	stage = "token-size";
	rc = TokenBuilder_GetSize(context, &words);
	if (rc)
		goto failed;
	if (dma_new(&token, MTK_EIP197_INLINE_BANK_TOKEN, words * 4) ||
	    dma_new(&input, MTK_EIP197_INLINE_BANK_PACKET, ALIGN(src, 16)) ||
	    (!done->shared_rx &&
	     dma_new(&output, MTK_EIP197_INLINE_BANK_PACKET, ALIGN(dst, 16)))) {
		ret = -ENOMEM;
		goto free;
	}
	if (sg) {
		if (sg_copy_to_buffer(sg->src, sg->ns, input.host.p, src) != src) {
			ret = -EINVAL;
			goto free;
		}
	} else {
		memcpy(input.host.p, buf, src);
	}
	stage = "token-build";
	rc = TokenBuilder_BuildToken(context, input.host.p, src, &tp, token.host.p,
				     &words, &header);
	if (rc)
		goto failed;
	stage = "sa-register";
	rc = PEC_SA_Register(GCM_RING, sa.handle, DMABuf_NULLHandle, DMABuf_NULLHandle);
	if (rc != PEC_STATUS_OK)
		goto failed;
	cmd.Token_Handle = token.handle;
	cmd.Token_WordCount = words;
	cmd.SrcPkt_Handle = input.handle;
	/* PEC prepares and finalizes a matching handle exactly once.
	 * SUPPRESS_HEADER removes AAD and RX consumes the tag, so the
	 * output starts at zero and never expands into unread input.
	 */
	cmd.DstPkt_Handle = result->handle;
	cmd.SrcPkt_ByteCount = src;
	cmd.SA_Handle1 = sa.handle;
	ret = execute(&cmd, header, false, dst, decrypt, done);
	/* No descriptors accepted means the engine never saw the SA. Sending
	 * INV_TR to that same full ring would spuriously quarantine it.
	 */
	if (ret == -ETIMEDOUT) {
		stage = "packet";
		rc = ret;
	} else {
		rc = 0;
		if (done->submitted) {
			inv.SA_Handle1 = sa.handle;
			stage = "invalidate";
			rc = execute(&inv, 0, true, 0, false, done);
		}
		if (!rc) {
			stage = "sa-unregister";
			rc = PEC_SA_UnRegister(GCM_RING, sa.handle, DMABuf_NULLHandle,
					       DMABuf_NULLHandle);
		}
	}
	if (rc) {
		/* Pin the DDK until ownership is proven. Only a known, accepted
		 * RX packet with an empty result queue is eligible for drain.
		 */
		__module_get(THIS_MODULE);
		if (done->drainable) {
			late.sa = sa;
			late.token = token;
			late.input = input;
			late.output = output;
			late.cookie = cmd.User_p;
			late.expected = dst;
			late.shared_rx = done->shared_rx;
			pr_warn("EIP GCM: isolating ring %d for late RX\n", GCM_RING);
		} else {
			pr_err("EIP GCM: ring %d quarantined at %s (%d), reboot required\n",
			       GCM_RING, stage, rc);
		}
		kfree_sensitive(context);
		done->quarantine = true;
		/* Never turn a rejected record into a retryable device error. */
		return ret == -EBADMSG ? ret : -ETIMEDOUT;
	}
	/* Copy exactly once in each direction. No descriptor references
	 * caller pages. A rejected tag never reaches the output SG.
	 */
	if (!ret && sg) {
		if (!mtk_gcm_ready())
			ret = -EIO;
		else if (sg_pcopy_from_buffer(sg->dst, sg->nd, result->host.p,
					      dst, aad) != dst)
			ret = -EINVAL;
	} else if (!ret) {
		memcpy(buf + aad, result->host.p, dst);
	}
	goto free;
failed:
	pr_warn_ratelimited("EIP GCM: %s status=%d\n", stage, rc);
free:
	kfree_sensitive(context);
	if (!dma_retire(&output, &input, &token, &sa)) {
		/* A successful in-place operation has already consumed its
		 * input. Isolate the allocator without repeating this record.
		 */
		__module_get(THIS_MODULE);
		done->quarantine = true;
		pr_err("EIP GCM: DMA release failed, ring %d quarantined\n", GCM_RING);
	}
	return ret;
}

/* One nonblocking read per invocation. A late result must pass the same
 * token checks as the original plus the saved side-channel identity.
 * No packet is resubmitted. Only the mandatory SA invalidation is new.
 */
int mtk_gcm_drain_late(const u8 *plain, unsigned int len)
{
	u32 output[IOTOKEN_OUT_WORD_COUNT_IL] = {};
	PEC_ResultDescriptor_t result = { .OutputToken_p = output };
	PEC_CommandDescriptor_t inv = { .SA_Handle1 = late.sa.handle };
	struct gcm_dma *packet = late.shared_rx ? &late.input : &late.output;
	struct mtk_gcm_completion done = {};
	PEC_Status_t status;
	unsigned int count = 0;
	int ret;

	if (!late.cookie || !mtk_gcm_draining() || !plain || len != late.expected)
		return -EIO;
	status = PEC_Packet_Get(GCM_RING, &result, 1, &count);
	if (status == PEC_STATUS_OK && !count)
		return -EAGAIN;
	if (status != PEC_STATUS_OK || count != 1 || result.NumParticles != 1 ||
	    result.User_p != late.cookie ||
	    !DMABuf_Handle_IsSame(&result.SrcPkt_Handle, &late.input.handle) ||
	    !DMABuf_Handle_IsSame(&result.DstPkt_Handle, &packet->handle))
		return -EIO;
	ret = check_result(&result, output, "late RX", late.expected, true, false,
			   rx_app_id(late.cookie));
	if (ret)
		return ret;
	if (crypto_memneq(plain, packet->host.p, len))
		return -EIO;
	if (!mtk_gcm_draining())
		return -EIO;
	/* Once a packet was consumed, even a busy INV_TR is terminal.
	 * Reserve -EAGAIN strictly for an empty result queue.
	 */
	if (execute(&inv, 0, true, 0, false, &done))
		return done.timeout ? -ETIMEDOUT : -EIO;
	if (!mtk_gcm_draining() ||
	    PEC_SA_UnRegister(GCM_RING, late.sa.handle, DMABuf_NULLHandle,
			      DMABuf_NULLHandle) != PEC_STATUS_OK)
		return -EIO;
	if (!dma_retire(&late.output, &late.input, &late.token, &late.sa))
		return -EIO;
	memset(&late, 0, sizeof(late));
	return 0;
}
