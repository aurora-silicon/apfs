// SPDX-License-Identifier: GPL-2.0-only
/*
 * Keys for encrypted volumes, and reading and writing an encrypted file
 * through iomap.
 *
 * The engine decides everything about a key but how Linux holds it: which
 * keybag record unlocks it, which key each extent and each metadata block is
 * read with, and how its data units are numbered. What is here is the
 * mechanism. A volume protected only by a passphrase (a disk image, an
 * external disk) has a raw key, which the engine unwraps; APFS encrypts it
 * with AES-XTS over 512-byte units, which the block layer's inline encryption
 * does not offer, so it is decrypted on the CPU. On Apple silicon the Secure
 * Enclave unwraps every key into a form only the NVMe controller can use,
 * and the controller decrypts inline, from the key and DUN each bio carries.
 */
#include <crypto/skcipher.h>
#include <linux/apple-sep-fv.h>
#include <linux/bio.h>
#include <linux/iomap.h>
#include <linux/log2.h>
#include <linux/mempool.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#include "apfs.h"

static struct apfs_key *apfs_key_alloc(struct apfs_dev *dev, u32 unit)
{
	struct apfs_key *key;

	if (!is_power_of_2(unit) || unit < SECTOR_SIZE || unit > PAGE_SIZE)
		return ERR_PTR(-EINVAL);
	key = kzalloc_obj(*key, GFP_KERNEL);
	if (!key)
		return ERR_PTR(-ENOMEM);
	key->bdev = dev->bdev;
	key->unit_bits = ilog2(unit);
	return key;
}

int apfs_key_raw(struct apfs_dev *dev, const u8 *bytes, size_t len, u32 unit,
		 struct apfs_key **out)
{
	struct apfs_key *key = apfs_key_alloc(dev, unit);
	int err;

	if (IS_ERR(key))
		return PTR_ERR(key);
	key->tfm = crypto_alloc_sync_skcipher("xts(aes)", 0, 0);
	if (IS_ERR(key->tfm)) {
		err = PTR_ERR(key->tfm);
		kfree(key);
		return err;
	}
	err = crypto_sync_skcipher_setkey(key->tfm, bytes, len);
	if (err) {
		apfs_key_free(key);
		return err;
	}
	*out = key;
	return 0;
}

#if IS_REACHABLE(CONFIG_APPLE_SEP_FV_INTERFACE)
/* A key the Secure Enclave unwrapped, made ready for the controller. */
static int apfs_key_inline(struct apfs_dev *dev,
			   const struct apple_sep_fv_key *sep, u32 unit,
			   struct apfs_key **out)
{
	struct apfs_key *key = apfs_key_alloc(dev, unit);
	int err;

	if (IS_ERR(key))
		return PTR_ERR(key);
	err = blk_crypto_init_key(&key->blk, sep->opaque, sizeof(sep->opaque),
				  BLK_CRYPTO_KEY_TYPE_HW_WRAPPED,
				  BLK_ENCRYPTION_MODE_AES_256_XTS, sizeof(u64),
				  unit, BLK_CRYPTO_CFG_ALLOW_HW);
	if (!err)
		err = blk_crypto_start_using_key(dev->bdev, &key->blk);
	if (err) {
		kfree_sensitive(key);
		return err;
	}
	*out = key;
	return 0;
}
#endif

/* Wiped as it goes: the crypto API frees a transform's key schedule so. */
void apfs_key_free(struct apfs_key *key)
{
	if (key->tfm)
		crypto_free_sync_skcipher(key->tfm);
	else
		blk_crypto_evict_key(key->bdev, &key->blk);
	kfree_sensitive(key);
}

/*
 * Cipher @len bytes at @buf in place with a raw key, a data unit at a time:
 * XTS starts each unit afresh from its number, little-endian, the first
 * @dun. A unit never spans pages, so a vmalloc() buffer is as good as any.
 */
static int apfs_key_crypt(const struct apfs_key *key, void *buf, size_t len,
			  u64 dun, bool encrypt)
{
	SYNC_SKCIPHER_REQUEST_ON_STACK(req, key->tfm);
	unsigned int unit = 1U << key->unit_bits;
	struct scatterlist sg;
	size_t done;
	int err = 0;

	if (WARN_ON_ONCE(!IS_ALIGNED((unsigned long)buf | len, unit)))
		return -EINVAL;
	skcipher_request_set_callback(req, 0, NULL, NULL);
	for (done = 0; done < len && !err; done += unit, dun++) {
		void *at = buf + done;
		__le64 iv[2] = { cpu_to_le64(dun) };

		sg_init_table(&sg, 1);
		sg_set_page(&sg, is_vmalloc_addr(at) ? vmalloc_to_page(at) :
						      virt_to_page(at),
			    unit, offset_in_page(at));
		skcipher_request_set_crypt(req, &sg, &sg, unit, iv);
		err = encrypt ? crypto_skcipher_encrypt(req) :
				crypto_skcipher_decrypt(req);
	}
	skcipher_request_zero(req);
	return err;
}

int apfs_key_decrypt(const struct apfs_key *key, void *buf, size_t len,
		     u64 dun)
{
	return apfs_key_crypt(key, buf, len, dun, false);
}

int apfs_key_encrypt(const struct apfs_key *key, void *buf, size_t len,
		     u64 dun)
{
	return apfs_key_crypt(key, buf, len, dun, true);
}

#if IS_REACHABLE(CONFIG_APPLE_SEP_FV_INTERFACE)
int apfs_sep_media_key(struct apfs_dev *dev, const u8 *wrapped, size_t len,
		       u32 class, u32 unit, struct apfs_key **out)
{
	struct apple_sep_fv_key sep;
	int err;

	err = apple_sep_fv_unwrap_media_key(wrapped, len, class, &sep);
	if (!err)
		err = apfs_key_inline(dev, &sep, unit, out);
	memzero_explicit(&sep, sizeof(sep));
	return err;
}

int apfs_sep_volume_key(struct apfs_dev *dev, const u8 *secret,
			size_t secret_len, const u8 *record, size_t record_len,
			const u8 *wrapped, size_t wrapped_len, u32 unit,
			struct apfs_key **out)
{
	struct apple_sep_fv_key sep;
	int err;

	err = apple_sep_fv_unwrap_volume_key(secret, secret_len, record,
					     record_len, wrapped, wrapped_len,
					     &sep);
	if (!err)
		err = apfs_key_inline(dev, &sep, unit, out);
	memzero_explicit(&sep, sizeof(sep));
	return err;
}

int apfs_sep_file_key(struct apfs_dev *dev, const u8 *volume_uuid, u32 class,
		      const u8 *ekwk, size_t ekwk_len, const u8 *ek,
		      size_t ek_len, u32 unit, struct apfs_key **out)
{
	struct apple_sep_fv_key sep;
	int err;

	err = apple_sep_fv_unwrap_file_key(volume_uuid, class, ekwk, ekwk_len,
					   ek, ek_len, &sep);
	if (!err)
		err = apfs_key_inline(dev, &sep, unit, out);
	memzero_explicit(&sep, sizeof(sep));
	return err;
}

/*
 * A key for a new file of a volume with a key for each file: SEP makes it
 * while the volume's class keys are loaded, and hands back the key the
 * controller uses, which becomes an inline key here, and the same key
 * wrapped twice, which the engine keeps in the file's crypto state record.
 */
int apfs_sep_new_file_key(struct apfs_dev *dev, const u8 *volume_uuid,
			  u32 class, u64 crypto_id, u16 key_revision, u32 unit,
			  u8 *ekwk, size_t *ekwk_len, u8 *ek, size_t *ek_len,
			  struct apfs_key **out)
{
	struct apple_sep_fv_new_file_key made = {};
	int err;

	err = apple_sep_fv_new_file_key_v2(volume_uuid, class, crypto_id,
					   key_revision, &made);
	if (!err && (!made.wrapped_ekwk_len || !made.wrapped_ek_len ||
		     made.wrapped_ekwk_len > *ekwk_len ||
		     made.wrapped_ek_len > *ek_len))
		err = -EMSGSIZE;
	if (!err)
		err = apfs_key_inline(dev, &made.key, unit, out);
	if (!err) {
		memcpy(ekwk, made.wrapped_ekwk, made.wrapped_ekwk_len);
		*ekwk_len = made.wrapped_ekwk_len;
		memcpy(ek, made.wrapped_ek, made.wrapped_ek_len);
		*ek_len = made.wrapped_ek_len;
	}
	memzero_explicit(&made, sizeof(made));
	return err;
}

int apfs_sep_load_class_keys(const u8 *volume_uuid, const u8 *secret,
			     size_t secret_len, const u8 *record,
			     size_t record_len, const u8 *wrapped,
			     size_t wrapped_len)
{
	return apple_sep_fv_load_class_keys_v2(volume_uuid, secret, secret_len,
					       record, record_len, wrapped,
					       wrapped_len);
}

int apfs_sep_unload_class_keys(const u8 *volume_uuid, const u8 *wrapped,
			       size_t wrapped_len)
{
	return apple_sep_fv_unload_class_keys_v2(volume_uuid, wrapped,
						 wrapped_len);
}
#else
int apfs_sep_media_key(struct apfs_dev *dev, const u8 *wrapped, size_t len,
		       u32 class, u32 unit, struct apfs_key **out)
{
	return -EOPNOTSUPP;
}

int apfs_sep_volume_key(struct apfs_dev *dev, const u8 *secret,
			size_t secret_len, const u8 *record, size_t record_len,
			const u8 *wrapped, size_t wrapped_len, u32 unit,
			struct apfs_key **out)
{
	return -EOPNOTSUPP;
}

int apfs_sep_file_key(struct apfs_dev *dev, const u8 *volume_uuid, u32 class,
		      const u8 *ekwk, size_t ekwk_len, const u8 *ek,
		      size_t ek_len, u32 unit, struct apfs_key **out)
{
	return -EOPNOTSUPP;
}

int apfs_sep_new_file_key(struct apfs_dev *dev, const u8 *volume_uuid,
			  u32 class, u64 crypto_id, u16 key_revision, u32 unit,
			  u8 *ekwk, size_t *ekwk_len, u8 *ek, size_t *ek_len,
			  struct apfs_key **out)
{
	return -EOPNOTSUPP;
}

int apfs_sep_load_class_keys(const u8 *volume_uuid, const u8 *secret,
			     size_t secret_len, const u8 *record,
			     size_t record_len, const u8 *wrapped,
			     size_t wrapped_len)
{
	return -EOPNOTSUPP;
}

int apfs_sep_unload_class_keys(const u8 *volume_uuid, const u8 *wrapped,
			       size_t wrapped_len)
{
	return -EOPNOTSUPP;
}
#endif

/*
 * A bio reading an encrypted file: its key, and the DUN of its first byte.
 * It completes in a worker, where a raw key decrypts it, and where a failed
 * read may be reported, which takes locks an interrupt must not.
 */
struct apfs_crypt_bio {
	const struct apfs_key *key;
	u64 dun;
	struct work_struct work;
	struct bio *source;	/* for a bounced write, the page cache's bio */
	struct bio bio;		/* last: the bio_set's front pad ends here */
};

#define APFS_CRYPT_WRITE_BIOS	32
#define APFS_CRYPT_BOUNCE_PAGES	32

static struct bio_set apfs_crypt_bioset;
static struct bio_set apfs_crypt_write_bioset;
static mempool_t *apfs_crypt_bounce_pool;
static struct workqueue_struct *apfs_crypt_wq;

static struct apfs_crypt_bio *apfs_crypt_bio(struct bio *bio)
{
	return container_of(bio, struct apfs_crypt_bio, bio);
}

/*
 * Once the last folio is done, nothing holds the inode, and the key may be
 * freed with the engine: take from it only what the loop still needs.
 */
static void apfs_crypt_read_done(struct work_struct *work)
{
	struct apfs_crypt_bio *cb = container_of(work, struct apfs_crypt_bio,
						 work);
	int err = blk_status_to_errno(cb->bio.bi_status);
	unsigned int bits = cb->key->unit_bits;
	bool raw = cb->key->tfm;
	u64 dun = cb->dun;
	struct folio_iter fi;

	bio_for_each_folio_all(fi, &cb->bio) {
		if (!err && raw)
			err = apfs_key_decrypt(cb->key,
					       folio_address(fi.folio) + fi.offset,
					       fi.length, dun);
		dun += fi.length >> bits;
		iomap_finish_folio_read(fi.folio, fi.offset, fi.length, err);
	}
	bio_put(&cb->bio);
}

static void apfs_crypt_read_end_io(struct bio *bio)
{
	struct apfs_crypt_bio *cb = apfs_crypt_bio(bio);

	INIT_WORK(&cb->work, apfs_crypt_read_done);
	queue_work(apfs_crypt_wq, &cb->work);
}

static void apfs_crypt_submit_read(const struct iomap_iter *iter,
				   struct iomap_read_folio_ctx *ctx)
{
	struct bio *bio = ctx->read_ctx;

	bio->bi_end_io = apfs_crypt_read_end_io;
	submit_bio(bio);
	ctx->read_ctx = NULL;
}

/*
 * Read part of a folio. A bio carries one key and data units numbered one
 * after another, so a range that does not continue the bio being built
 * starts a new one.
 */
static int apfs_crypt_read_range(const struct iomap_iter *iter,
				 struct iomap_read_folio_ctx *ctx, size_t len)
{
	const struct apfs_crypt_map *map = iter->private;
	const struct apfs_key *key = map->key;
	struct folio *folio = ctx->cur_folio;
	size_t off = offset_in_folio(folio, iter->pos);
	sector_t sector = iomap_sector(&iter->iomap, iter->pos);
	struct bio *bio = ctx->read_ctx;
	struct apfs_crypt_bio *cb;
	u64 dun;

	if (WARN_ON_ONCE(!key))
		return -EIO;
	dun = map->dun + ((iter->pos - iter->iomap.offset) >> key->unit_bits);
	if (bio) {
		cb = apfs_crypt_bio(bio);
		if (bio_end_sector(bio) == sector && cb->key == key &&
		    cb->dun + (bio->bi_iter.bi_size >> key->unit_bits) == dun &&
		    bio_add_folio(bio, folio, len, off))
			return 0;
		apfs_crypt_submit_read(iter, ctx);
	}
	bio = bio_alloc_bioset(iter->iomap.bdev,
			       bio_max_segs(DIV_ROUND_UP(iomap_length(iter),
							 PAGE_SIZE)),
			       REQ_OP_READ, GFP_NOFS, &apfs_crypt_bioset);
	if (ctx->rac)
		bio->bi_opf |= REQ_RAHEAD;
	bio->bi_iter.bi_sector = sector;
	bio_add_folio_nofail(bio, folio, len, off);
	cb = apfs_crypt_bio(bio);
	cb->key = key;
	cb->dun = dun;
	if (!key->tfm) {
		u64 duns[BLK_CRYPTO_DUN_ARRAY_SIZE] = { dun };

		bio_crypt_set_ctx(bio, &key->blk, duns, GFP_NOFS);
	}
	ctx->read_ctx = bio;
	return 0;
}

static const struct iomap_read_ops apfs_crypt_read_ops = {
	.read_folio_range	= apfs_crypt_read_range,
	.submit_read		= apfs_crypt_submit_read,
};

/*
 * Note what the mapping @iomap of an encrypted file is read with. Only the
 * reads below map one, and they pass a struct apfs_crypt_map to fill in.
 */
int apfs_crypt_map(struct iomap *iomap, const struct apfs_key *key, u64 dun)
{
	struct apfs_crypt_map *map =
		container_of(iomap, struct iomap_iter, iomap)->private;

	if (WARN_ON_ONCE(!map))
		return -EIO;
	map->key = key;
	map->dun = dun;
	return 0;
}

void apfs_crypt_read_folio(struct folio *folio, const struct iomap_ops *ops)
{
	struct apfs_crypt_map map = {};
	struct iomap_read_folio_ctx ctx = {
		.ops		= &apfs_crypt_read_ops,
		.cur_folio	= folio,
	};

	iomap_read_folio(ops, &ctx, &map);
}

void apfs_crypt_readahead(struct readahead_control *rac,
			  const struct iomap_ops *ops)
{
	struct apfs_crypt_map map = {};
	struct iomap_read_folio_ctx ctx = {
		.ops	= &apfs_crypt_read_ops,
		.rac	= rac,
	};

	iomap_readahead(ops, &ctx, &map);
}

/*
 * A partial block, read before a write fills in the rest: synchronously, and
 * on an encrypted volume through the key the mapping names. iomap's own
 * synchronous read is not exported, so this is that read for every volume.
 */
int apfs_crypt_read_range_sync(const struct iomap_iter *iter,
			       struct folio *folio, loff_t pos, size_t len)
{
	const struct apfs_crypt_map *map = iter->private;
	const struct iomap *srcmap = iomap_iter_srcmap(iter);
	const struct apfs_key *key = map ? map->key : NULL;
	size_t off = offset_in_folio(folio, pos);
	struct bio_vec bvec;
	struct bio bio;
	u64 dun;
	int err;

	bio_init(&bio, srcmap->bdev, &bvec, 1, REQ_OP_READ);
	bio.bi_iter.bi_sector = iomap_sector(srcmap, pos);
	bio_add_folio_nofail(&bio, folio, len, off);
	if (!key) {
		err = submit_bio_wait(&bio);
		bio_uninit(&bio);
		return err;
	}
	dun = map->dun + ((pos - srcmap->offset) >> key->unit_bits);
	if (!key->tfm) {
		u64 duns[BLK_CRYPTO_DUN_ARRAY_SIZE] = { dun };

		bio_crypt_set_ctx(&bio, &key->blk, duns, GFP_NOFS);
	}
	err = submit_bio_wait(&bio);
	bio_uninit(&bio);
	if (!err && key->tfm)
		err = apfs_key_decrypt(key, folio_address(folio) + off, len, dun);
	return err;
}

static void apfs_crypt_free_write_pages(struct bio *bio)
{
	struct bio_vec *bv;
	unsigned int i;

	bio_for_each_bvec_all(bv, bio, i)
		mempool_free(bv->bv_page, apfs_crypt_bounce_pool);
}

/* The bounce pages have gone to the device: finish the page cache's bio. */
static void apfs_crypt_write_end_io(struct bio *bio)
{
	struct apfs_crypt_bio *cb = apfs_crypt_bio(bio);
	struct bio *source = cb->source;

	apfs_crypt_free_write_pages(bio);
	if (bio->bi_status && !READ_ONCE(source->bi_status))
		WRITE_ONCE(source->bi_status, bio->bi_status);
	bio_put(bio);
	bio_endio(source);
}

static struct bio *apfs_crypt_alloc_write_bio(struct bio *source,
					      const struct apfs_key *key,
					      u64 dun, sector_t sector,
					      unsigned int nr_vecs)
{
	struct apfs_crypt_bio *cb;
	struct bio *bio;

	bio = bio_alloc_bioset(source->bi_bdev, nr_vecs, source->bi_opf,
			       GFP_NOFS, &apfs_crypt_write_bioset);
	bio->bi_iter.bi_sector = sector;
	bio->bi_write_hint = source->bi_write_hint;
	bio->bi_end_io = apfs_crypt_write_end_io;
	bio_clone_blkg_association(bio, source);
	cb = apfs_crypt_bio(bio);
	cb->key = key;
	cb->dun = dun;
	cb->source = source;
	return bio;
}

/*
 * Send an ioend's data to the device encrypted, with the volume's key, at
 * the DUN of where it lands: APFS numbers each block of a run by where it
 * sits. An inline key travels with the bio itself. A raw one encrypts a copy
 * of the data into order-0 bounce pages, so the page cache keeps the plaintext
 * and large coalesced folios never trigger high-order allocations. The first
 * page of each bio comes from a mempool so writeback always makes forward
 * progress under memory reclaim; additional pages are allocated without
 * blocking and flush the partial bio immediately when memory is tight.
 */
int apfs_crypt_submit_write(struct iomap_writepage_ctx *wpc,
			    const struct apfs_key *key, u64 base_dun)
{
	struct iomap_ioend *ioend = wpc->wb_ctx;
	struct bio *source = &ioend->io_bio;
	u64 dun = base_dun + ((ioend->io_offset - wpc->iomap.offset) >> key->unit_bits);
	sector_t sector = source->bi_iter.bi_sector;
	struct bio *bio = NULL;
	struct bio_vec bv;
	struct bvec_iter iter;
	unsigned int left = 0, nr_vecs = 0;
	int err = 0;

	if (!key->tfm) {
		u64 duns[BLK_CRYPTO_DUN_ARRAY_SIZE] = { dun };

		bio_crypt_set_ctx(source, &key->blk, duns, GFP_NOFS);
		return iomap_ioend_writeback_submit(wpc, 0);
	}
	wpc->wb_ctx = NULL;
	bio_for_each_segment(bv, source, iter)
		left++;
	bio_for_each_segment(bv, source, iter) {
		struct page *copy = NULL;
		void *to;

		if (bio) {
			copy = alloc_page(GFP_NOWAIT | __GFP_NOWARN);
			if (!copy) {
				sector += bio->bi_iter.bi_size >> SECTOR_SHIFT;
				bio_inc_remaining(source);
				submit_bio(bio);
				bio = NULL;
			}
		}
		if (!bio) {
			nr_vecs = min_t(unsigned int, left, BIO_MAX_VECS);
			bio = apfs_crypt_alloc_write_bio(source, key, dun,
							 sector, nr_vecs);
			copy = mempool_alloc(apfs_crypt_bounce_pool, GFP_NOFS);
		}
		to = page_address(copy);
		memcpy(to, page_address(bv.bv_page) + bv.bv_offset, bv.bv_len);
		err = apfs_key_encrypt(key, to, bv.bv_len, dun);
		if (err) {
			memzero_explicit(to, bv.bv_len);
			mempool_free(copy, apfs_crypt_bounce_pool);
			break;
		}
		__bio_add_page(bio, copy, bv.bv_len, 0);
		dun += bv.bv_len >> key->unit_bits;
		left--;
		if (bio->bi_vcnt == nr_vecs) {
			sector += bio->bi_iter.bi_size >> SECTOR_SHIFT;
			bio_inc_remaining(source);
			submit_bio(bio);
			bio = NULL;
		}
	}
	if (bio) {
		apfs_crypt_free_write_pages(bio);
		bio_put(bio);
	}
	if (err && !READ_ONCE(source->bi_status))
		WRITE_ONCE(source->bi_status, errno_to_blk_status(err));
	bio_endio(source);
	return err;
}

/* Reads and writeback must finish while memory is short, as reclaim needs them. */
int apfs_crypto_init(void)
{
	int err;

	err = bioset_init(&apfs_crypt_bioset, BIO_POOL_SIZE,
			  offsetof(struct apfs_crypt_bio, bio),
			  BIOSET_NEED_BVECS | BIOSET_NEED_RESCUER);
	if (err)
		return err;
	err = bioset_init(&apfs_crypt_write_bioset, APFS_CRYPT_WRITE_BIOS,
			  offsetof(struct apfs_crypt_bio, bio),
			  BIOSET_NEED_BVECS | BIOSET_NEED_RESCUER);
	if (err)
		goto err_read_bioset;
	apfs_crypt_bounce_pool =
		mempool_create_page_pool(APFS_CRYPT_BOUNCE_PAGES, 0);
	if (!apfs_crypt_bounce_pool) {
		err = -ENOMEM;
		goto err_write_bioset;
	}
	apfs_crypt_wq = alloc_workqueue("apfs_crypt",
					WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM,
					0);
	if (!apfs_crypt_wq) {
		err = -ENOMEM;
		goto err_bounce_pool;
	}
	return 0;

err_bounce_pool:
	mempool_destroy(apfs_crypt_bounce_pool);
err_write_bioset:
	bioset_exit(&apfs_crypt_write_bioset);
err_read_bioset:
	bioset_exit(&apfs_crypt_bioset);
	return err;
}

void apfs_crypto_exit(void)
{
	destroy_workqueue(apfs_crypt_wq);
	mempool_destroy(apfs_crypt_bounce_pool);
	bioset_exit(&apfs_crypt_write_bioset);
	bioset_exit(&apfs_crypt_bioset);
}
