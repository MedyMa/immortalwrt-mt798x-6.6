// SPDX-License-Identifier: GPL-2.0-only
/* Explicit opt-in record AEAD. Never compete for generic gcm(aes). */
#include <crypto/aes.h>
#include <crypto/internal/aead.h>
#include <linux/module.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include "crypto-eip/lookaside-gcm.h"

#define MAX_RECORD 16384
#define MAX_AAD 1024
#define TAG_SIZE 16
#define QUEUE_DEPTH 32

enum state { OFF, TESTING, READY, FAILED, RESET, QUARANTINE };
static atomic_t state = ATOMIC_INIT(OFF);
static atomic_t pending;
static atomic64_t enc, dec, bytes, bad_tag, faults, rejected;
static struct workqueue_struct *queue;
static bool registered;
static bool lookaside;
module_param(lookaside, bool, 0444);
MODULE_PARM_DESC(lookaside, "Test and enable dedicated ring 1 AES-GCM");

static int show_stats(char *buf, const struct kernel_param *kp)
{
	static const char * const names[] = {
		"off", "testing", "ready", "failed", "reset", "quarantine",
	};

	return sysfs_emit(buf, "%s %lld %lld %lld %lld %lld %lld %d\n",
			  names[atomic_read(&state)], atomic64_read(&enc),
			  atomic64_read(&dec), atomic64_read(&bytes),
			  atomic64_read(&bad_tag), atomic64_read(&faults),
			  atomic64_read(&rejected), atomic_read(&pending));
}

static const struct kernel_param_ops stats_ops = { .get = show_stats };
module_param_cb(gcm_stats, &stats_ops, NULL, 0444);

struct gcm_request {
	struct work_struct work;
	struct aead_request *req;
	bool decrypt;
};

static int expand(struct mtk_gcm_key *k, const u8 *key, unsigned int len)
{
	struct crypto_aes_ctx aes;
	u8 zero[16] = {};
	int i, err;

	memzero_explicit(k, sizeof(*k));
	err = aes_expandkey(&aes, key, len);
	if (!err) {
		memcpy(k->key, key, len);
		k->size = len;
		aes_encrypt(&aes, k->h, zero);
		/* DDK expects GHASH H in reversed byte order within each word. */
		for (i = 0; i < 16; i += 4) {
			swap(k->h[i], k->h[i + 3]);
			swap(k->h[i + 1], k->h[i + 2]);
		}
	}
	memzero_explicit(&aes, sizeof(aes));
	return err;
}

static int setkey(struct crypto_aead *tfm, const u8 *key, unsigned int len)
{
	return expand(crypto_aead_ctx(tfm), key, len);
}

static int setauthsize(struct crypto_aead *tfm, unsigned int size)
{
	return size == TAG_SIZE ? 0 : -EINVAL;
}

/* Serialize only record management and ring operations with XFRM SA
 * setup/retirement. Inline packets never take this mutex.
 */
static int run_record(struct mtk_gcm_key *key, const u8 *iv, u8 *buf,
		      unsigned int aad, unsigned int len, bool decrypt)
{
	int ret = -EIO;

	mutex_lock(&mtk_eip_sa_lock);
	if (atomic_read(&state) == READY || atomic_read(&state) == TESTING)
		ret = mtk_gcm_hw(key, iv, buf, aad, len, decrypt);
	mutex_unlock(&mtk_eip_sa_lock);
	return ret;
}

static int transform(struct aead_request *req, bool decrypt)
{
	struct mtk_gcm_key *key = crypto_aead_ctx(crypto_aead_reqtfm(req));
	unsigned int aad = req->assoclen, src = aad + req->cryptlen;
	unsigned int len = req->cryptlen - (decrypt ? TAG_SIZE : 0);
	unsigned int dst = aad + len + (decrypt ? 0 : TAG_SIZE);
	int ns = sg_nents_for_len(req->src, src);
	int nd = sg_nents_for_len(req->dst, dst);
	u8 *buf;
	int ret;

	if (ns < 0 || nd < 0 || !key->size)
		return -EINVAL;
	buf = kmalloc(max(src, dst), GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	ret = -EINVAL;
	if (sg_copy_to_buffer(req->src, ns, buf, src) != src)
		goto out;
	ret = run_record(key, req->iv, buf, aad, len, decrypt);
	if (ret == -EBADMSG) {
		atomic64_inc(&bad_tag);
	} else if (ret && ret != -ENOMEM) {
		atomic64_inc(&faults);
		if (ret == -ETIMEDOUT)
			atomic_set(&state, QUARANTINE);
		else
			atomic_cmpxchg(&state, READY, FAILED);
	} else if (!ret) {
		/* No unauthenticated plaintext, even for an in-place request. */
		if (atomic_read(&state) != READY)
			ret = -EIO;
		else if (sg_pcopy_from_buffer(req->dst, nd, buf + aad, dst - aad,
					     aad) != dst - aad)
			ret = -EINVAL;
		else {
			atomic64_inc(decrypt ? &dec : &enc);
			atomic64_add(len, &bytes);
		}
	}
out:
	kfree_sensitive(buf);
	return ret;
}

static void process(struct work_struct *work)
{
	struct gcm_request *r = container_of(work, struct gcm_request, work);
	int ret = atomic_read(&state) == READY ? transform(r->req, r->decrypt) : -EIO;

	atomic_dec(&pending);
	aead_request_complete(r->req, ret);
}

static int submit(struct aead_request *req, bool decrypt)
{
	struct gcm_request *r = aead_request_ctx(req);
	unsigned int tag = decrypt ? TAG_SIZE : 0;

	if (atomic_read(&state) != READY)
		return -EIO;
	if (!req->src || !req->dst || !req->iv || req->assoclen > MAX_AAD ||
	    req->cryptlen <= tag || req->cryptlen > MAX_RECORD + tag)
		return -EINVAL;
	if (atomic_inc_return(&pending) > QUEUE_DEPTH) {
		atomic_dec(&pending);
		atomic64_inc(&rejected);
		return -ENOSPC;
	}
	r->req = req;
	r->decrypt = decrypt;
	INIT_WORK(&r->work, process);
	queue_work(queue, &r->work);
	return -EINPROGRESS;
}

static int encrypt(struct aead_request *req)
{
	return submit(req, false);
}

static int decrypt(struct aead_request *req)
{
	return submit(req, true);
}

static int init_tfm(struct crypto_aead *tfm)
{
	if (atomic_read(&state) != READY)
		return -ENODEV;
	crypto_aead_set_reqsize(tfm, sizeof(struct gcm_request));
	return 0;
}

static void exit_tfm(struct crypto_aead *tfm)
{
	memzero_explicit(crypto_aead_ctx(tfm), sizeof(struct mtk_gcm_key));
}

static struct aead_alg alg = {
	.setkey = setkey, .setauthsize = setauthsize,
	.encrypt = encrypt, .decrypt = decrypt, .init = init_tfm, .exit = exit_tfm,
	.ivsize = 12, .maxauthsize = TAG_SIZE,
	.base = {
		.cra_name = "mtk-gcm-aes",
		.cra_driver_name = "crypto-eip-gcm-aes",
		.cra_module = THIS_MODULE, .cra_flags = CRYPTO_ALG_ASYNC,
		.cra_blocksize = 1, .cra_ctxsize = sizeof(struct mtk_gcm_key),
	},
};

/* Independent vectors. Key, IV, AAD and plaintext each count from zero. */
static int selftest(void)
{
	static const u8 expect[][33] = {
		"\x93\x6d\xa5\xcd\x62\x1e\xf1\x53\x43\xdb\x6b\x81\x3a\xae\x7e\x07"
		"\xa3\xf8\xa8\x54\xf0\x36\x26\x8e\x98\x00\x56\x83\xba\xf4\x56\xd0\x51",
		"\xe6\xf8\x20\x98\x9d\xbc\xcf\x09\xd8\x3a\xd6\x89\xf3\xa4\xd2\x7f"
		"\x1e\x08\xbb\x90\x88\xe4\x38\x0a\x3b\x77\x23\x4b\x60\x38\x79\xac\x0a",
		"\x47\x03\xd4\x18\xc1\xe0\xc4\x1c\x85\x48\x9d\x80\xbd\xe4\x76\x62"
		"\x93\x31\x84\xfa\xb6\xa5\xca\x32\x59\xcb\x01\x83\x34\x0e\x85\x24\xe6"
	};
	struct mtk_gcm_key key;
	u8 seq[32], buf[13 + 33];
	int i, ret;

	for (i = 0; i < sizeof(seq); i++)
		seq[i] = i;
	for (i = 0; i < ARRAY_SIZE(expect); i++) {
		if (expand(&key, seq, 16 + 8 * i))
			return -EINVAL;
		memcpy(buf, seq, 13);
		memcpy(buf + 13, seq, 17);
		ret = run_record(&key, seq, buf, 13, 17, false);
		if (ret || memcmp(buf, seq, 13) || memcmp(buf + 13, expect[i], 33))
			return ret ?: -EIO;
		ret = run_record(&key, seq, buf, 13, 17, true);
		if (ret || memcmp(buf + 13, seq, 17))
			return ret ?: -EIO;
		memcpy(buf + 13, expect[i], 33);
		buf[45] ^= 1;
		ret = run_record(&key, seq, buf, 13, 17, true);
		if (ret != -EBADMSG)
			return ret ?: -EIO;
	}
	return 0;
}

void mtk_gcm_start(void)
{
	int ret;

	if (!lookaside || atomic_cmpxchg(&state, OFF, TESTING) != OFF)
		return;
	queue = alloc_ordered_workqueue("eip-gcm", 0);
	ret = queue ? selftest() : -ENOMEM;
	if (!ret && atomic_cmpxchg(&state, TESTING, READY) == TESTING) {
		ret = crypto_register_aead(&alg);
		if (!ret) {
			registered = true;
			return;
		}
	}
	atomic64_inc(&faults);
	if (ret == -ETIMEDOUT)
		atomic_set(&state, QUARANTINE);
	else {
		atomic_cmpxchg(&state, TESTING, FAILED);
		atomic_cmpxchg(&state, READY, FAILED);
	}
	pr_warn("EIP GCM unavailable (%d)\n", ret);
}

void mtk_gcm_reset(void)
{
	if (!lookaside)
		return;
	atomic_cmpxchg(&state, OFF, RESET);
	atomic_cmpxchg(&state, TESTING, RESET);
	atomic_cmpxchg(&state, READY, RESET);
}

void mtk_gcm_stop(void)
{
	mtk_gcm_reset();
	if (registered)
		crypto_unregister_aead(&alg);
	if (queue)
		destroy_workqueue(queue);
}
