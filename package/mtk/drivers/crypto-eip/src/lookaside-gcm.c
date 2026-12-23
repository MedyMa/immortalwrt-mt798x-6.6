// SPDX-License-Identifier: GPL-2.0-only
/* Explicit opt-in record AEAD. Never compete for generic gcm(aes). */
#include <crypto/aes.h>
#include <crypto/internal/aead.h>
#include <linux/delay.h>
#include <linux/module.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include "crypto-eip/lookaside-gcm.h"

#define MAX_RECORD 16384
#define MAX_AAD 1024
#define TAG_SIZE 16
#define QUEUE_DEPTH 32

enum state { OFF, TESTING, READY, FAILED, RESET, QUARANTINE, DRAINING };
static atomic_t state = ATOMIC_INIT(OFF);
static atomic_t pending;
static atomic64_t enc, dec, bytes, bad_tag, faults, rejected;
static struct workqueue_struct *queue, *drain_queue;
static bool registered, managed_registered, tls_registered;
static atomic64_t tls_records, tls_bytes, tls_cpu, tls_busy;
static bool tls_rx_registered;
static atomic64_t tls_rx_records, tls_rx_bytes, tls_rx_cpu, tls_rx_busy;
static atomic64_t tls_rx_inline, tls_rx_bad;
static atomic64_t dma_timeouts, quarantines, rx_queue_full;
static bool tls_rx_shared;
module_param(tls_rx_shared, bool, 0444);
MODULE_PARM_DESC(tls_rx_shared, "One private packet DMA buffer for TLS 1.3 RX (off by default)");
static atomic64_t shared_records, shared_bytes;

static int show_shared(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%lld %lld\n", atomic64_read(&shared_records),
			  atomic64_read(&shared_bytes));
}

static const struct kernel_param_ops shared_ops = { .get = show_shared };
module_param_cb(tls_rx_shared_stats, &shared_ops, NULL, 0444);
MODULE_PARM_DESC(tls_rx_shared_stats, "Successful shared TLS RX records and payload bytes");

static bool late_rx_drain;
module_param(late_rx_drain, bool, 0444);
MODULE_PARM_DESC(late_rx_drain, "Validate and drain an overdue TLS RX completion (off by default)");
static atomic_t late_active;
static atomic64_t late_attempts, late_restored, late_failed, late_bad;

static bool prefer_hw;
static atomic64_t tx_bytes, rx_bytes, software, recovered, sw_bad_tag, sw_errors;
module_param(prefer_hw, bool, 0600);
MODULE_PARM_DESC(prefer_hw, "Prefer ring 1 for managed AEAD and opted-in TLS TX/RX");
MODULE_INFO(eip_managed, "1");

struct managed_ctx {
	struct mtk_gcm_key key;
	struct crypto_aead *cpu;
};
static bool lookaside;
module_param(lookaside, bool, 0444);
MODULE_PARM_DESC(lookaside, "Test and enable dedicated ring 1 AES-GCM");

static int show_stats(char *buf, const struct kernel_param *kp)
{
	static const char * const names[] = {
		"off", "testing", "ready", "failed", "reset", "quarantine",
		/* Keep old readers fail-closed while the ring is isolated. */
		[DRAINING] = "quarantine",
	};

	return sysfs_emit(buf, "%s %lld %lld %lld %lld %lld %lld %d\n",
			  names[atomic_read(&state)], atomic64_read(&enc),
			  atomic64_read(&dec), atomic64_read(&bytes),
			  atomic64_read(&bad_tag), atomic64_read(&faults),
			  atomic64_read(&rejected), atomic_read(&pending));
}

static const struct kernel_param_ops stats_ops = { .get = show_stats };
module_param_cb(gcm_stats, &stats_ops, NULL, 0444);

static int show_managed(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%u %lld %lld %lld %lld %lld %lld\n",
			  READ_ONCE(managed_registered), atomic64_read(&tx_bytes),
			  atomic64_read(&rx_bytes), atomic64_read(&software),
			  atomic64_read(&recovered), atomic64_read(&sw_bad_tag),
			  atomic64_read(&sw_errors));
}

static const struct kernel_param_ops managed_ops = { .get = show_managed };
module_param_cb(managed_stats, &managed_ops, NULL, 0444);

static int show_tls(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%u %lld %lld %lld %lld\n",
			  READ_ONCE(tls_registered), atomic64_read(&tls_records),
			  atomic64_read(&tls_bytes), atomic64_read(&tls_cpu),
			  atomic64_read(&tls_busy));
}

static const struct kernel_param_ops tls_ops = { .get = show_tls };
module_param_cb(tls_tx_stats, &tls_ops, NULL, 0444);

static int show_tls_rx(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%u %lld %lld %lld %lld %lld %lld\n",
			  READ_ONCE(tls_rx_registered), atomic64_read(&tls_rx_records),
			  atomic64_read(&tls_rx_bytes), atomic64_read(&tls_rx_cpu),
			  atomic64_read(&tls_rx_busy), atomic64_read(&tls_rx_inline),
			  atomic64_read(&tls_rx_bad));
}

static const struct kernel_param_ops rx_ops = { .get = show_tls_rx };
module_param_cb(tls_rx_stats, &rx_ops, NULL, 0444);

/* Preserve the field order and lengths of all existing status files. */
static int show_queue(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%lld %lld %lld\n", atomic64_read(&dma_timeouts),
			  atomic64_read(&quarantines), atomic64_read(&rx_queue_full));
}

static const struct kernel_param_ops queue_ops = { .get = show_queue };
module_param_cb(gcm_queue_stats, &queue_ops, NULL, 0444);
MODULE_PARM_DESC(gcm_queue_stats, "Completion timeouts, quarantines, TLS RX queue full");

struct gcm_request {
	struct work_struct work;
	struct aead_request *req;
	bool decrypt;
};

bool mtk_gcm_draining(void)
{
	return atomic_read(&state) == DRAINING;
}

static int show_late(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%u %lld %lld %lld %lld\n", atomic_read(&late_active),
			  atomic64_read(&late_attempts), atomic64_read(&late_restored),
			  atomic64_read(&late_failed), atomic64_read(&late_bad));
}

static const struct kernel_param_ops late_ops = { .get = show_late };
module_param_cb(gcm_late_stats, &late_ops, NULL, 0444);
MODULE_PARM_DESC(gcm_late_stats, "Active, attempts, restored, failed, late RX hardware tag failures");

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

bool mtk_gcm_ready(void)
{
	return atomic_read(&state) == READY;
}

static struct aead_alg tls_alg, tls_rx_alg;

static bool tls_tx(struct aead_request *req)
{
	return crypto_aead_alg(crypto_aead_reqtfm(req)) == &tls_alg;
}

static bool tls_rx(struct aead_request *req)
{
	return crypto_aead_alg(crypto_aead_reqtfm(req)) == &tls_rx_alg;
}

/* Serialize only record management and ring operations with XFRM SA
 * setup/retirement. Inline packets never take this mutex.
 */
static int run_sg(struct mtk_gcm_key *key, const u8 *iv, u8 *buf,
		  unsigned int aad, unsigned int len, bool decrypt,
		  struct mtk_gcm_sg *sg, bool tls_reader, bool *drain)
{
	struct mtk_gcm_completion done = {
		/* Only the internal TLS reader and the TLS known-answer tests.
		 * A generic AEAD with a five-byte AAD must stay out of this path.
		 */
		.shared_rx = tls_rx_shared && decrypt && aad == 5 && (tls_reader || !sg),
		.allow_drain = drain_queue && tls_reader && drain && decrypt,
	};
	int ret = -EIO;

	/* Avoid queuing TCP readers behind XFRM, TX or another reader. */
	if (tls_reader && !mutex_trylock(&mtk_eip_sa_lock))
		return -EAGAIN;
	if (!tls_reader)
		mutex_lock(&mtk_eip_sa_lock);
	if (mtk_gcm_ready() || (!sg && atomic_read(&state) == TESTING)) {
		ret = mtk_gcm_hw(key, iv, buf, aad, len, decrypt, sg, &done);
		if (!ret && sg && done.shared_rx) {
			atomic64_inc(&shared_records);
			atomic64_add(len, &shared_bytes);
		}
		/* Concurrent submitters must see quarantine before we unlock.
		 * Preserve a tag rejection even when retiring the SA also fails.
		 */
		if (done.quarantine || ret == -ETIMEDOUT) {
			if (done.allow_drain && done.drainable && done.timeout &&
			    ret == -ETIMEDOUT &&
			    atomic_cmpxchg(&state, READY, DRAINING) == READY) {
				*drain = true;
				atomic_inc(&late_active);
				atomic64_inc(&late_attempts);
			} else {
				atomic_cmpxchg(&state, READY, QUARANTINE);
				atomic_cmpxchg(&state, TESTING, QUARANTINE);
			}
			atomic64_inc(&quarantines);
			if (done.timeout)
				atomic64_inc(&dma_timeouts);
			/* transform() accounts other hard errors once. */
			if (sg && (!ret || ret == -EBADMSG || ret == -ENOMEM || ret == -EAGAIN))
				atomic64_inc(&faults);
		} else if (ret && ret != -EBADMSG && ret != -ENOMEM && ret != -EAGAIN) {
			atomic_cmpxchg(&state, READY, FAILED);
		}
	}
	mutex_unlock(&mtk_eip_sa_lock);
	return ret;
}

static int run_record(struct mtk_gcm_key *key, const u8 *iv, u8 *buf,
		      unsigned int aad, unsigned int len, bool decrypt)
{
	return run_sg(key, iv, buf, aad, len, decrypt, NULL, false, NULL);
}

static int transform(struct aead_request *req, bool decrypt, bool *drain)
{
	struct mtk_gcm_key *key = crypto_aead_ctx(crypto_aead_reqtfm(req));
	unsigned int aad = req->assoclen, src = aad + req->cryptlen;
	unsigned int len = req->cryptlen - (decrypt ? TAG_SIZE : 0);
	unsigned int dst = aad + len + (decrypt ? 0 : TAG_SIZE);
	struct mtk_gcm_sg sg = {
		.src = req->src, .dst = req->dst,
		.ns = sg_nents_for_len(req->src, src),
		.nd = sg_nents_for_len(req->dst, dst),
	};
	int ret;

	if (sg.ns < 0 || sg.nd < 0 || !key->size)
		return -EINVAL;
	ret = run_sg(key, req->iv, NULL, aad, len, decrypt, &sg, tls_rx(req), drain);
	if (ret == -EBADMSG) {
		atomic64_inc(&bad_tag);
	} else if (ret && ret != -ENOMEM && ret != -EAGAIN) {
		atomic64_inc(&faults);
	} else if (!ret) {
		atomic64_inc(decrypt ? &dec : &enc);
		atomic64_add(len, &bytes);
		atomic64_add(len, decrypt ? &rx_bytes : &tx_bytes);
	}
	return ret;
}

static int managed_init(struct crypto_aead *tfm)
{
	struct managed_ctx *ctx = crypto_aead_ctx(tfm);

	/* A synchronous, separate implementation, never our asynchronous rings. */
	ctx->cpu = crypto_alloc_aead("gcm(aes)", 0, CRYPTO_ALG_ASYNC);
	if (IS_ERR(ctx->cpu))
		return PTR_ERR(ctx->cpu);
	crypto_aead_set_reqsize(tfm, sizeof(struct gcm_request));
	return 0;
}

static void managed_exit(struct crypto_aead *tfm)
{
	struct managed_ctx *ctx = crypto_aead_ctx(tfm);

	crypto_free_aead(ctx->cpu);
	memzero_explicit(ctx, sizeof(*ctx));
}

static int managed_key(struct crypto_aead *tfm, const u8 *key, unsigned int len)
{
	struct managed_ctx *ctx = crypto_aead_ctx(tfm);
	int ret = crypto_aead_setkey(ctx->cpu, key, len);

	return ret ?: expand(&ctx->key, key, len);
}

/* Internal AEAD only. A TLS 1.3 record has a 5-byte AAD and one
 * additional encrypted content-type byte after up to 16 KiB of data.
 * Keep room in the request for a synchronous CPU child so a full ring
 * cannot abort an otherwise healthy TLS stream. */
static int tls_init(struct crypto_aead *tfm)
{
	struct managed_ctx *ctx = crypto_aead_ctx(tfm);
	int ret;

	if (!READ_ONCE(prefer_hw) || atomic_read(&state) != READY)
		return -ENODEV;
	ret = managed_init(tfm);
	if (ret)
		return ret;
	crypto_aead_set_reqsize(tfm, max_t(unsigned int, sizeof(struct gcm_request),
				sizeof(struct aead_request) + crypto_aead_reqsize(ctx->cpu)));
	return 0;
}

static int tls_cpu_now(struct aead_request *req)
{
	struct managed_ctx *ctx = crypto_aead_ctx(crypto_aead_reqtfm(req));
	struct aead_request *child = aead_request_ctx(req);
	u8 iv[12];
	int ret;

	memcpy(iv, req->iv, sizeof(iv));
	aead_request_set_tfm(child, ctx->cpu);
	aead_request_set_callback(child, 0, NULL, NULL);
	aead_request_set_ad(child, req->assoclen);
	aead_request_set_crypt(child, req->src, req->dst, req->cryptlen, iv);
	ret = crypto_aead_encrypt(child);
	memzero_explicit(child, sizeof(*child) + crypto_aead_reqsize(ctx->cpu));
	if (ret)
		atomic64_inc(&sw_errors);
	else {
		atomic64_inc(&software);
		atomic64_inc(&tls_cpu);
		if (READ_ONCE(prefer_hw))
			atomic64_inc(&recovered);
	}
	return ret;
}

static bool managed(struct aead_request *req)
{
	return tls_tx(req) || tls_rx(req) ||
	       crypto_aead_alg(crypto_aead_reqtfm(req))->init == managed_init;
}

/* Never publish unverified plaintext. Hardware only touches private DMA
 * buffers, so a ring failure leaves the original request intact for retry. */
static int cpu_record(struct aead_request *req, bool decrypt, bool may_sleep,
		      u8 **verified)
{
	struct managed_ctx *ctx = crypto_aead_ctx(crypto_aead_reqtfm(req));
	unsigned int aad = req->assoclen, src = aad + req->cryptlen;
	unsigned int dst = decrypt ? src - TAG_SIZE : src + TAG_SIZE;
	int ns = sg_nents_for_len(req->src, src);
	int nd = sg_nents_for_len(req->dst, dst);
	struct aead_request *child;
	struct scatterlist sg;
	u8 iv[12], *buf;
	gfp_t gfp = may_sleep ? GFP_KERNEL : GFP_NOWAIT | __GFP_NOWARN;
	int ret = -ENOMEM;

	if (ns < 0 || nd < 0)
		return -EINVAL;
	child = aead_request_alloc(ctx->cpu, gfp);
	if (!child)
		return -ENOMEM;
	buf = kmalloc(max(src, dst), gfp);
	if (!buf)
		goto free;
	ret = -EINVAL;
	if (sg_copy_to_buffer(req->src, ns, buf, src) != src)
		goto free;
	memcpy(iv, req->iv, sizeof(iv));
	sg_init_one(&sg, buf, max(src, dst));
	aead_request_set_callback(child, may_sleep ? CRYPTO_TFM_REQ_MAY_SLEEP : 0,
				  NULL, NULL);
	aead_request_set_ad(child, aad);
	aead_request_set_crypt(child, &sg, &sg, req->cryptlen, iv);
	ret = decrypt ? crypto_aead_decrypt(child) : crypto_aead_encrypt(child);
	if (!ret && sg_pcopy_from_buffer(req->dst, nd, buf + aad, dst - aad,
					  aad) != dst - aad)
		ret = -EINVAL;
	/* Transfer the private authenticated record to the late checker.
	 * Do not read the caller's SG again or retain a caller page.
	 */
	if (!ret && verified) {
		*verified = buf;
		buf = NULL;
	}
free:
	kfree_sensitive(buf);
	aead_request_free(child);
	return ret;
}

static int software_record(struct aead_request *req, bool decrypt,
			   bool wanted, bool may_sleep, u8 **verified)
{
	int ret;

	/* The async worker still owns a work_struct in the parent request.
	 * Do not reuse its storage for a child until the callback.
	 */
	ret = cpu_record(req, decrypt, may_sleep, verified);
	if (!ret && tls_tx(req))
		atomic64_inc(&tls_cpu);
	if (!ret && tls_rx(req))
		atomic64_inc(&tls_rx_cpu);
	if (ret == -EBADMSG && tls_rx(req))
		atomic64_inc(&tls_rx_bad);
	if (ret == -EBADMSG)
		atomic64_inc(&sw_bad_tag);
	else if (ret)
		atomic64_inc(&sw_errors);
	else {
		atomic64_inc(&software);
		if (wanted)
			atomic64_inc(&recovered);
	}
	return ret;
}

struct late_check {
	struct work_struct work;
	unsigned int len;
	u8 *record;
};

static int selftest(void);

static void late_failure(int ret)
{
	atomic_cmpxchg(&state, DRAINING, QUARANTINE);
	atomic_cmpxchg(&state, TESTING, QUARANTINE);
	atomic64_inc(&late_failed);
	atomic_dec(&late_active);
	pr_err("EIP GCM: late RX recovery failed (%d), ring remains unavailable\n", ret);
}

static void drain_rx(struct work_struct *work)
{
	struct late_check *check = container_of(work, struct late_check, work);
	ktime_t deadline = ktime_add_ms(ktime_get(), 200);
	bool released = false;
	int ret = -EAGAIN;

	/* Never wait for the late packet with the shared XFRM lock held.
	 * Keep the main ordered queue available to software callbacks.
	 */
	while (mtk_gcm_draining() && ktime_before(ktime_get(), deadline)) {
		if (mutex_trylock(&mtk_eip_sa_lock)) {
			ret = mtk_gcm_drain_late(check->record + 5, check->len);
			mutex_unlock(&mtk_eip_sa_lock);
			if (ret != -EAGAIN)
				break;
		}
		usleep_range(1000, 2000);
	}
	kfree_sensitive(check->record);
	kfree(check);
	if (ret == -EBADMSG)
		atomic64_inc(&late_bad);
	if (ret == -ETIMEDOUT)
		atomic64_inc(&dma_timeouts);
	if (!ret) {
		released = true;
		/* A concurrent FE reset always wins, including during KAT. */
		if (atomic_cmpxchg(&state, DRAINING, TESTING) == DRAINING) {
			ret = selftest();
			if (!ret && atomic_cmpxchg(&state, TESTING, READY) == TESTING) {
				atomic64_inc(&late_restored);
				atomic_dec(&late_active);
				pr_info("EIP GCM: late RX drained and ring retested\n");
				goto out;
			}
		}
	}
	late_failure(ret ?: -EIO);
out:
	/* Release the timeout pin only after every DMA object is retired.
	 * Module exit drains this private queue before tearing down PEC.
	 */
	if (released)
		module_put(THIS_MODULE);
}

/* Only TLS 1.3 RX with a verified five-byte header reaches drain. */
static void queue_late_check(u8 *record, unsigned int len, int ret)
{
	struct late_check *check;

	if (ret || !record || !mtk_gcm_draining())
		goto fail;
	check = kmalloc(sizeof(*check), GFP_KERNEL);
	if (!check) {
		ret = -ENOMEM;
		goto fail;
	}
	check->len = len;
	check->record = record;
	INIT_WORK(&check->work, drain_rx);
	if (queue_work(drain_queue, &check->work))
		return;
	kfree(check);
fail:
	kfree_sensitive(record);
	late_failure(ret ?: -EIO);
}

static int managed_record(struct aead_request *req, bool decrypt)
{
	bool wanted = READ_ONCE(prefer_hw);
	bool drain = false;
	u8 *verified = NULL;
	int ret;

	if (wanted && atomic_read(&state) == READY) {
		ret = transform(req, decrypt, &drain);
		if (!ret && tls_tx(req)) {
			atomic64_inc(&tls_records);
			atomic64_add(req->cryptlen, &tls_bytes);
		}
		if (!ret && tls_rx(req)) {
			atomic64_inc(&tls_rx_records);
			atomic64_add(req->cryptlen - TAG_SIZE, &tls_rx_bytes);
		}
		if (ret == -EBADMSG && tls_rx(req))
			atomic64_inc(&tls_rx_bad);
		if (ret == -EAGAIN && tls_rx(req))
			atomic64_inc(&tls_rx_busy);
		if (!ret || ret == -EBADMSG || ret == -EINVAL)
			return ret;
	}
	ret = software_record(req, decrypt, wanted, true, drain ? &verified : NULL);
	if (drain)
		queue_late_check(verified, req->cryptlen - TAG_SIZE, ret);
	return ret;
}

static void process(struct work_struct *work)
{
	struct gcm_request *r = container_of(work, struct gcm_request, work);
	int ret;

	if (managed(r->req))
		ret = managed_record(r->req, r->decrypt);
	else
		ret = atomic_read(&state) == READY ? transform(r->req, r->decrypt, NULL) : -EIO;

	/* The callback may release or reuse the request. Touch only the
	 * queue counter afterwards, and never advertise drain before it exits.
	 */
	aead_request_complete(r->req, ret);
	atomic_dec(&pending);
}

static int submit(struct aead_request *req, bool decrypt)
{
	struct gcm_request *r = aead_request_ctx(req);
	unsigned int tag = decrypt ? TAG_SIZE : 0;

	if (atomic_read(&state) != READY && !managed(req))
		return -EIO;
	if (!req->src || !req->dst || !req->iv || req->assoclen > MAX_AAD ||
	    req->cryptlen <= tag || req->cryptlen > MAX_RECORD + tag +
	    (tls_tx(req) || tls_rx(req)))
		return -EINVAL;
	if (tls_tx(req)) {
		if (decrypt || req->assoclen != 5)
			return -EINVAL;
		if (!READ_ONCE(prefer_hw) || atomic_read(&state) != READY)
			return tls_cpu_now(req);
	}
	if (tls_rx(req)) {
		if (!decrypt || req->assoclen != 5)
			return -EINVAL;
		/* TLS 1.3 recvmsg waits synchronously on both target kernels.
		 * Avoid the workqueue round trip only where sleeping is legal.
		 */
		if ((req->base.flags & CRYPTO_TFM_REQ_MAY_SLEEP) &&
		    in_task() && !irqs_disabled() && !in_atomic()) {
			int ret;

			atomic_inc(&pending);
			atomic64_inc(&tls_rx_inline);
			ret = managed_record(req, true);
			atomic_dec(&pending);
			return ret;
		}
	}
	if (atomic_inc_return(&pending) > QUEUE_DEPTH) {
		if (tls_rx(req)) {
			int ret;

			/* No sleeping here. Publish only authenticated plaintext,
			 * including when the ordered workqueue is saturated.
			 */
			atomic64_inc(&rx_queue_full);
			ret = software_record(req, true, READ_ONCE(prefer_hw), false, NULL);
			atomic_dec(&pending);
			return ret;
		}
		atomic_dec(&pending);
		if (tls_tx(req)) {
			atomic64_inc(&tls_busy);
			return tls_cpu_now(req);
		}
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

static struct aead_alg managed_alg = {
	.setkey = managed_key, .setauthsize = setauthsize,
	.encrypt = encrypt, .decrypt = decrypt, .init = managed_init, .exit = managed_exit,
	.ivsize = 12, .maxauthsize = TAG_SIZE,
	.base = {
		.cra_name = "mtk-managed-gcm",
		.cra_driver_name = "crypto-eip-managed-gcm",
		.cra_module = THIS_MODULE, .cra_flags = CRYPTO_ALG_ASYNC,
		.cra_blocksize = 1, .cra_ctxsize = sizeof(struct managed_ctx),
	},
};

static struct aead_alg tls_alg = {
	.setkey = managed_key, .setauthsize = setauthsize,
	.encrypt = encrypt, .decrypt = decrypt, .init = tls_init, .exit = managed_exit,
	.ivsize = 12, .maxauthsize = TAG_SIZE,
	.base = {
		.cra_name = "mtk-tls13-tx-gcm",
		.cra_driver_name = "crypto-eip-tls13-tx-gcm",
		.cra_module = THIS_MODULE,
		.cra_flags = CRYPTO_ALG_ASYNC | CRYPTO_ALG_INTERNAL,
		.cra_blocksize = 1, .cra_ctxsize = sizeof(struct managed_ctx),
	},
};

static struct aead_alg tls_rx_alg = {
	.setkey = managed_key, .setauthsize = setauthsize,
	.encrypt = encrypt, .decrypt = decrypt, .init = tls_init, .exit = managed_exit,
	.ivsize = 12, .maxauthsize = TAG_SIZE,
	.base = {
		.cra_name = "mtk-tls13-rx-gcm",
		.cra_driver_name = "crypto-eip-tls13-rx-gcm",
		.cra_module = THIS_MODULE,
		.cra_flags = CRYPTO_ALG_ASYNC | CRYPTO_ALG_INTERNAL,
		.cra_blocksize = 1, .cra_ctxsize = sizeof(struct managed_ctx),
	},
};

static int kat_failed(const struct mtk_gcm_key *key, const char *stage, int err)
{
	pr_warn("EIP GCM: selftest AES-%u stage=%s error=%d\n",
		key->size * 8, stage, err ?: -EIO);
	return err ?: -EIO;
}

static int kat_encrypt(struct mtk_gcm_key *key, const u8 *seq, u8 *buf,
		       unsigned int aad, const u8 *expected, bool tls)
{
	int ret = run_record(key, seq, buf, aad, 17, false);

	if (ret)
		return kat_failed(key, tls ? "tls-encrypt" : "encrypt", ret);
	if (memcmp(buf + aad, expected, 17))
		return kat_failed(key, tls ? "tls-ciphertext" : "ciphertext", -EIO);
	if (memcmp(buf + aad + 17, expected + 17, TAG_SIZE))
		return kat_failed(key, tls ? "tls-tag" : "tag", -EIO);
	return 0;
}

/* Exercise DMA boundaries in both directions before registration and after
 * a drain. The independent TLS vectors below also cover both key sizes.
 */
static int shared_selftest(struct mtk_gcm_key *key)
{
	static const unsigned int lengths[] = { 1, 63, 64, 65, 4095, 4096, 4097,
						MAX_RECORD + 1 };
	u8 iv[12] = { 0x52, 0x58 };
	u8 *buf, *p;
	unsigned int i, j, len;
	int ret = 0;

	buf = kmalloc(5 + MAX_RECORD + 1 + TAG_SIZE, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	p = buf + 5;
	for (i = 0; i < ARRAY_SIZE(lengths); i++) {
		len = lengths[i];
		iv[11] = i;
		buf[0] = 0x17;
		buf[1] = buf[2] = 3;
		buf[3] = (len + TAG_SIZE) >> 8;
		buf[4] = (len + TAG_SIZE) & 0xff;
		for (j = 0; j < len; j++)
			p[j] = (u8)(j ^ (j >> 8) ^ i);
		ret = run_record(key, iv, buf, 5, len, false);
		if (!ret)
			ret = run_record(key, iv, buf, 5, len, true);
		if (ret)
			break;
		for (j = 0; j < len; j++)
			if (p[j] != (u8)(j ^ (j >> 8) ^ i)) {
				ret = -EIO;
				break;
			}
		if (ret)
			break;
	}
	kfree_sensitive(buf);
	return ret ? kat_failed(key, "shared-rx-boundary", ret) : 0;
}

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
	static const u8 tls_expected[][33] = {
		"\x93\x6d\xa5\xcd\x62\x1e\xf1\x53\x43\xdb\x6b\x81\x3a\xae\x7e\x07"
		"\xa4\xad\xaa\xa6\xbb\xf8\x2c\x5d\xcc\x26\xa6\x88\x3f\x0a\x8f\x24"
		"\x36",
		"\x47\x03\xd4\x18\xc1\xe0\xc4\x1c\x85\x48\x9d\x80\xbd\xe4\x76\x62"
		"\x94\x73\xbe\x13\xf3\x46\x7d\xe7\x45\x66\xa5\x03\x71\x99\x74\x6d"
		"\x3b",
	};
	static const u8 tls_aad[] = { 0x17, 3, 3, 0, 33 };
	struct mtk_gcm_key key;
	u8 seq[32], buf[13 + 33];
	int i, ret;

	for (i = 0; i < sizeof(seq); i++)
		seq[i] = i;
	for (i = 0; i < ARRAY_SIZE(expect); i++) {
		ret = expand(&key, seq, 16 + 8 * i);
		if (ret) {
			pr_warn("EIP GCM: selftest AES-%d key expansion failed (%d)\n",
				128 + 64 * i, ret);
			return ret;
		}
		memcpy(buf, seq, 13);
		memcpy(buf + 13, seq, 17);
		ret = kat_encrypt(&key, seq, buf, 13, expect[i], false);
		if (ret)
			return ret;
		if (memcmp(buf, seq, 13))
			return kat_failed(&key, "aad", -EIO);
		ret = run_record(&key, seq, buf, 13, 17, true);
		if (ret)
			return kat_failed(&key, "decrypt", ret);
		if (memcmp(buf, seq, 13) || memcmp(buf + 13, seq, 17))
			return kat_failed(&key, "plaintext", -EIO);
		memcpy(buf + 13, expect[i], 33);
		buf[45] ^= 1;
		ret = run_record(&key, seq, buf, 13, 17, true);
		if (ret != -EBADMSG)
			return kat_failed(&key, ret ? "bad-tag-error" : "bad-tag-accepted", ret);
		/* AAD is authenticated even though the engine no longer echoes
		 * it in the output. A valid tag for a different header must fail.
		 */
		memcpy(buf + 13, expect[i], 33);
		buf[0] ^= 1;
		ret = run_record(&key, seq, buf, 13, 17, true);
		if (ret != -EBADMSG)
			return kat_failed(&key, ret ? "bad-aad-error" : "bad-aad-accepted", ret);
		if (i == 1)
			continue;
		memcpy(buf, tls_aad, sizeof(tls_aad));
		memcpy(buf + 5, seq, 16);
		buf[21] = 0x17;
		ret = kat_encrypt(&key, seq, buf, sizeof(tls_aad), tls_expected[i / 2], true);
		if (ret)
			return ret;
		if (memcmp(buf, tls_aad, sizeof(tls_aad)))
			return kat_failed(&key, "tls-aad", -EIO);
		ret = run_record(&key, seq, buf, 5, 17, true);
		if (ret || memcmp(buf + 5, seq, 16) || buf[21] != 0x17)
			return kat_failed(&key, "tls-decrypt", ret ?: -EIO);
		if (tls_rx_shared) {
			memcpy(buf + 5, tls_expected[i / 2], 33);
			buf[37] ^= 1;
			ret = run_record(&key, seq, buf, 5, 17, true);
			if (ret != -EBADMSG)
				return kat_failed(&key, "shared-rx-reject", ret);
			if (memcmp(buf, tls_aad, sizeof(tls_aad)) ||
			    memcmp(buf + 5, tls_expected[i / 2], 32) ||
			    buf[37] != (tls_expected[i / 2][32] ^ 1))
				return kat_failed(&key, "shared-rx-write", -EIO);
		}
	}
	return tls_rx_shared ? shared_selftest(&key) : 0;
}

void mtk_gcm_start(void)
{
	int ret;

	if (!lookaside || atomic_cmpxchg(&state, OFF, TESTING) != OFF)
		return;
	queue = alloc_ordered_workqueue("eip-gcm", 0);
	if (!queue) {
		pr_warn("EIP GCM: workqueue allocation failed\n");
		ret = -ENOMEM;
	} else {
		if (late_rx_drain) {
			drain_queue = alloc_ordered_workqueue("eip-late-rx", 0);
			if (!drain_queue)
				pr_warn("EIP GCM: late RX recovery unavailable\n");
		}
		ret = selftest();
	}
	if (!ret && atomic_cmpxchg(&state, TESTING, READY) == TESTING) {
		ret = crypto_register_aead(&alg);
		if (!ret) {
			registered = true;
			goto setup_managed;
		}
		pr_warn("EIP GCM: hardware AEAD registration failed (%d)\n", ret);
	} else if (!ret) {
		ret = -EIO;
		pr_warn("EIP GCM: device reset during selftest\n");
	}
	atomic64_inc(&faults);
	if (ret == -ETIMEDOUT)
		atomic_cmpxchg(&state, TESTING, QUARANTINE);
	else {
		atomic_cmpxchg(&state, TESTING, FAILED);
		atomic_cmpxchg(&state, READY, FAILED);
	}
	pr_warn("EIP GCM unavailable (%d)\n", ret);
setup_managed:
	if (!queue)
		return;
	ret = crypto_register_aead(&managed_alg);
	if (ret) {
		pr_warn("EIP GCM: managed AEAD registration failed (%d)\n", ret);
		return;
	}
	WRITE_ONCE(managed_registered, true);
	if (atomic_read(&state) != READY)
		return;
	ret = crypto_register_aead(&tls_alg);
	if (ret)
		pr_warn("EIP GCM: TLS TX registration failed (%d)\n", ret);
	else
		WRITE_ONCE(tls_registered, true);
	ret = crypto_register_aead(&tls_rx_alg);
	if (ret)
		pr_warn("EIP GCM: TLS RX registration failed (%d)\n", ret);
	else
		WRITE_ONCE(tls_rx_registered, true);
}

void mtk_gcm_reset(void)
{
	int old;

	if (!lookaside)
		return;
	/* Retry on transitions in either direction, including READY to
	 * DRAINING and DRAINING to TESTING. Never revive a reset device.
	 */
	old = atomic_read(&state);
	while (old == OFF || old == DRAINING || old == TESTING || old == READY)
		if (atomic_try_cmpxchg(&state, &old, RESET))
			break;
}

void mtk_gcm_stop(void)
{
	mtk_gcm_reset();
	if (tls_rx_registered)
		crypto_unregister_aead(&tls_rx_alg);
	if (tls_registered)
		crypto_unregister_aead(&tls_alg);
	if (managed_registered)
		crypto_unregister_aead(&managed_alg);
	if (registered)
		crypto_unregister_aead(&alg);
	if (queue)
		destroy_workqueue(queue);
	if (drain_queue)
		destroy_workqueue(drain_queue);
}
