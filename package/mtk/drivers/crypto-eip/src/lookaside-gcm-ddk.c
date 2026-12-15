// SPDX-License-Identifier: GPL-2.0-only
/* One outstanding command on the private ring. Never DMA to caller memory. */
#include <linux/delay.h>
#include <linux/module.h>
#include <linux/slab.h>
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
		.Bank = bank, .Size = size, .Alignment = 16, .fCached = true,
	};

	if (DMABuf_Alloc(props, &buf->host, &buf->handle) != DMABUF_STATUS_OK)
		return -ENOMEM;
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

/* -ETIMEDOUT means DMA ownership is uncertain. Invalidation must itself
 * complete before the SA address can be returned to the shared TR pool.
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
	unsigned int count = 0;
	ktime_t deadline;
	static unsigned long sequence;

	BUILD_BUG_ON(GCM_RING == PEC_INTERFACE_ID || GCM_RING >= PEC_MAX_INTERFACE_NUM ||
		     GCM_RING == PEC_INLINE_INTERFACE || GCM_RING == PEC_REDIRECT_INTERFACE);
	if (IOToken_InWordCount_Get() > ARRAY_SIZE(input) ||
	    IOToken_OutWordCount_Get() > ARRAY_SIZE(output) ||
	    IOToken_Create(&in, input) < 0)
		return -EIO;
	cmd->InputToken_p = input;
	cmd->User_p = (void *)++sequence;
	status = PEC_Packet_Put(GCM_RING, cmd, 1, &count);
	if (status != PEC_STATUS_OK || count != 1)
		return count || status == PEC_ERROR_INTERNAL ? -ETIMEDOUT : -EIO;
	deadline = ktime_add_ms(ktime_get(), 50);
	do {
		count = 0;
		status = PEC_Packet_Get(GCM_RING, &result, 1, &count);
		if (status == PEC_STATUS_OK && count == 1) {
			if (result.User_p != cmd->User_p)
				return -ETIMEDOUT;
			if ((result.Status1 & (BIT(20) | BIT(21))) ||
			    IOToken_Parse(output, &out) < 0 || out_ext.CfyErrors ||
			    out_ext.ExtErrors)
				return -EIO;
			if (out.ErrorCode)
				return decrypt && out.ErrorCode == BIT(9) ? -EBADMSG : -EIO;
			if (!invalidate && (result.DstPkt_ByteCount != expected ||
					    out.OutPacket_ByteCount != expected))
				return -EIO;
			return 0;
		}
		if (count || (status != PEC_STATUS_BUSY && status != PEC_STATUS_OK))
			return -ETIMEDOUT;
		usleep_range(20, 50);
	} while (ktime_before(ktime_get(), deadline));
	return -ETIMEDOUT;
}

int mtk_gcm_hw(struct mtk_gcm_key *key, const u8 *iv, u8 *buf,
	       unsigned int aad, unsigned int len, bool decrypt)
{
	SABuilder_Params_t params = {};
	SABuilder_Params_Basic_t basic = {};
	struct gcm_dma sa = {}, token = {}, packet = {};
	u8 counter[16] = { [15] = 1 };
	TokenBuilder_Params_t tp = { .IV_p = counter, .AdditionalValue = aad };
	PEC_CommandDescriptor_t cmd = {}, inv = {};
	unsigned int src = aad + len + (decrypt ? TAG_SIZE : 0);
	unsigned int dst = aad + len + (decrypt ? 0 : TAG_SIZE);
	u32 words, header, *context = NULL;
	int ret = -EIO;

	memcpy(counter, iv, 12);
	if (SABuilder_Init_Basic(&params, &basic, decrypt ?
				 SAB_DIRECTION_INBOUND : SAB_DIRECTION_OUTBOUND))
		return -EIO;
	params.CryptoAlgo = SAB_CRYPTO_AES;
	params.CryptoMode = SAB_CRYPTO_MODE_GCM;
	params.KeyByteCount = key->size;
	params.Key_p = key->key;
	params.IVSrc = SAB_IV_SRC_TOKEN;
	params.AuthAlgo = SAB_AUTH_AES_GCM;
	params.AuthKey1_p = key->h;
	basic.ICVByteCount = TAG_SIZE;
	if (SABuilder_GetSizes(&params, &words, NULL, NULL))
		return -EIO;
	if (dma_new(&sa, MTK_EIP197_INLINE_BANK_TRANSFORM, max(words * 4, 256U)))
		return -ENOMEM;
	if (SABuilder_BuildSA(&params, sa.host.p, NULL, NULL) ||
	    TokenBuilder_GetContextSize(&params, &words))
		goto free;
	context = kcalloc(words, sizeof(u32), GFP_KERNEL);
	if (!context) {
		ret = -ENOMEM;
		goto free;
	}
	if (TokenBuilder_BuildContext(&params, context) ||
	    TokenBuilder_GetSize(context, &words))
		goto free;
	if (dma_new(&token, MTK_EIP197_INLINE_BANK_TOKEN, words * 4) ||
	    dma_new(&packet, MTK_EIP197_INLINE_BANK_PACKET, ALIGN(max(src, dst), 16))) {
		ret = -ENOMEM;
		goto free;
	}
	memcpy(packet.host.p, buf, src);
	if (TokenBuilder_BuildToken(context, packet.host.p, src, &tp, token.host.p,
				    &words, &header))
		goto free;
	if (PEC_SA_Register(GCM_RING, sa.handle, DMABuf_NULLHandle,
			    DMABuf_NULLHandle) != PEC_STATUS_OK)
		goto free;
	cmd.Token_Handle = token.handle;
	cmd.Token_WordCount = words;
	cmd.SrcPkt_Handle = packet.handle;
	cmd.DstPkt_Handle = packet.handle;
	cmd.SrcPkt_ByteCount = src;
	cmd.SA_Handle1 = sa.handle;
	ret = execute(&cmd, header, false, dst, decrypt);
	inv.SA_Handle1 = sa.handle;
	if (ret == -ETIMEDOUT || execute(&inv, 0, true, 0, false) ||
	    PEC_SA_UnRegister(GCM_RING, sa.handle, DMABuf_NULLHandle,
			      DMABuf_NULLHandle) != PEC_STATUS_OK) {
		/* Fail closed. One bounded quarantine until reboot. No subsequent
		 * request may touch the ring, or tear down its underlying DDK.
		 */
		__module_get(THIS_MODULE);
		pr_err("EIP GCM: ring 1 quarantined, reboot required\n");
		kfree_sensitive(context);
		return -ETIMEDOUT;
	}
	if (!ret)
		memcpy(buf, packet.host.p, dst);
free:
	kfree_sensitive(context);
	dma_drop(&packet);
	dma_drop(&token);
	dma_drop(&sa);
	return ret;
}
