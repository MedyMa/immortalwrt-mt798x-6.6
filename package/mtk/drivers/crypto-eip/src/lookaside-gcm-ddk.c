// SPDX-License-Identifier: GPL-2.0-only
/* One outstanding command on the private ring. Never DMA to caller memory. */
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

static void dma_drop(struct gcm_dma *buf)
{
	if (buf->size) {
		memzero_explicit(buf->host.p, buf->size);
		DMABuf_Release(buf->handle);
	}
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

/* -ETIMEDOUT means DMA ownership is uncertain. Invalidation must itself
 * complete before a submitted SA can be returned to the shared TR pool.
 * -EAGAIN is reserved for a busy ring with zero descriptors accepted.
 */
static int execute(PEC_CommandDescriptor_t *cmd, u32 header, bool invalidate,
		   unsigned int expected, bool decrypt)
{
	IOToken_Input_Dscr_Ext_t ext = {
		.HW_Services = invalidate ? IOTOKEN_CMD_INV_TR : IOTOKEN_CMD_PKT_LAC,
	};
	IOToken_Input_Dscr_t in = {
		.InPacket_ByteCount = cmd->SrcPkt_ByteCount,
		.Ext_p = &ext, .TknHdrWordInit = header,
	};
	IOToken_Output_Dscr_Ext_t out_ext = {};
	IOToken_Output_Dscr_t out = { .Ext_p = &out_ext };
	u32 input[IOTOKEN_IN_WORD_COUNT_IL] = {}, output[IOTOKEN_OUT_WORD_COUNT_IL] = {};
	PEC_ResultDescriptor_t result = { .OutputToken_p = output };
	PEC_Status_t status;
	unsigned int count = 0, overflow;
	ktime_t deadline, spin_until;
	static unsigned long sequence;
	const char *op = invalidate ? "invalidate" : decrypt ? "decrypt" : "encrypt";

	BUILD_BUG_ON(GCM_RING == PEC_INTERFACE_ID || GCM_RING >= PEC_MAX_INTERFACE_NUM ||
		     GCM_RING == PEC_INLINE_INTERFACE || GCM_RING == PEC_REDIRECT_INTERFACE);
	if (IOToken_InWordCount_Get() > ARRAY_SIZE(input) ||
	    IOToken_OutWordCount_Get() > ARRAY_SIZE(output) ||
	    IOToken_Create(&in, input) <= 0) {
		pr_warn_ratelimited("EIP GCM: input token creation failed\n");
		return -EIO;
	}
	cmd->InputToken_p = input;
	cmd->User_p = (void *)++sequence;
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
	deadline = ktime_add_ms(ktime_get(), 50);
	spin_until = ktime_add_us(ktime_get(), 4);
	do {
		count = 0;
		status = PEC_Packet_Get(GCM_RING, &result, 1, &count);
		if (count || (status != PEC_STATUS_BUSY && status != PEC_STATUS_OK))
			break;
		/* Short completions otherwise pay a timer tick twice per
		 * record. Bound polling and yield immediately under pressure.
		 */
		if (!need_resched() && ktime_before(ktime_get(), spin_until))
			cpu_relax();
		else
			usleep_range(10, 30);
	} while (ktime_before(ktime_get(), deadline));
	if (status != PEC_STATUS_OK || count != 1 || result.User_p != cmd->User_p) {
		pr_err("EIP GCM: %s completion status=%d count=%u cookie_ok=%d\n",
		       op, status, count, result.User_p == cmd->User_p);
		return -ETIMEDOUT;
	}
	if (IOToken_Parse(output, &out) <= 0) {
		pr_warn_ratelimited("EIP GCM: %s output token parse failed\n", op);
		return -EIO;
	}
	overflow = (result.Status1 >> 20) & 3;
	if (overflow || out_ext.CfyErrors || out_ext.ExtErrors || out.ErrorCode) {
		if (decrypt && !invalidate && !overflow && !out_ext.CfyErrors &&
		    gcm_auth_error(output, out.ErrorCode, out_ext.ExtErrors))
			return -EBADMSG;
		pr_warn_ratelimited("EIP GCM: %s result overflow=%x engine=%x cfy=%x ext=%x\n",
				    op, overflow, out.ErrorCode,
				    out_ext.CfyErrors, out_ext.ExtErrors);
		return -EIO;
	}
	if (!invalidate && (result.DstPkt_ByteCount != expected ||
			    out.OutPacket_ByteCount != expected)) {
		pr_warn_ratelimited("EIP GCM: %s length expected=%u dst=%u token=%u\n",
				    op, expected, result.DstPkt_ByteCount,
				    out.OutPacket_ByteCount);
		return -EIO;
	}
	return 0;
}

int mtk_gcm_hw(struct mtk_gcm_key *key, const u8 *iv, u8 *buf,
	       unsigned int aad, unsigned int len, bool decrypt,
	       struct mtk_gcm_sg *sg)
{
	SABuilder_Params_t params = {};
	SABuilder_Params_Basic_t basic = {};
	struct gcm_dma sa = {}, token = {}, input = {}, output = {};
	u8 counter[16] = { [15] = 1 };
	TokenBuilder_Params_t tp = { .IV_p = counter, .AdditionalValue = aad };
	PEC_CommandDescriptor_t cmd = {}, inv = {};
	unsigned int src = aad + len + (decrypt ? TAG_SIZE : 0);
	unsigned int dst = len + (decrypt ? 0 : TAG_SIZE);
	u32 words, header, *context = NULL;
	int ret = -EIO, rc;
	const char *stage = "sa-init";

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
	    dma_new(&output, MTK_EIP197_INLINE_BANK_PACKET, ALIGN(dst, 16))) {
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
	cmd.DstPkt_Handle = output.handle;
	cmd.SrcPkt_ByteCount = src;
	cmd.SA_Handle1 = sa.handle;
	ret = execute(&cmd, header, false, dst, decrypt);
	/* No descriptors accepted means the engine never saw the SA. Sending
	 * INV_TR to that same full ring would spuriously quarantine it.
	 */
	if (ret == -ETIMEDOUT) {
		stage = "packet";
		rc = ret;
	} else {
		rc = 0;
		if (ret != -EAGAIN) {
			inv.SA_Handle1 = sa.handle;
			stage = "invalidate";
			rc = execute(&inv, 0, true, 0, false);
		}
		if (!rc) {
			stage = "sa-unregister";
			rc = PEC_SA_UnRegister(GCM_RING, sa.handle, DMABuf_NULLHandle,
					       DMABuf_NULLHandle);
		}
	}
	if (rc) {
		/* Fail closed. One bounded quarantine until reboot. No subsequent
		 * request may touch the ring, or tear down its underlying DDK.
		 */
		__module_get(THIS_MODULE);
		pr_err("EIP GCM: ring %d quarantined at %s (%d), reboot required\n",
		       GCM_RING, stage, rc);
		kfree_sensitive(context);
		return -ETIMEDOUT;
	}
	/* Copy exactly once in each direction. No descriptor references
	 * caller pages. A rejected tag never reaches the output SG.
	 */
	if (!ret && sg) {
		if (!mtk_gcm_ready())
			ret = -EIO;
		else if (sg_pcopy_from_buffer(sg->dst, sg->nd, output.host.p,
					      dst, aad) != dst)
			ret = -EINVAL;
	} else if (!ret) {
		memcpy(buf + aad, output.host.p, dst);
	}
	goto free;
failed:
	pr_warn_ratelimited("EIP GCM: %s status=%d\n", stage, rc);
free:
	kfree_sensitive(context);
	dma_drop(&output);
	dma_drop(&input);
	dma_drop(&token);
	dma_drop(&sa);
	return ret;
}
