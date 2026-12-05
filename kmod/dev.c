// SPDX-License-Identifier: GPL-2.0-only
/*
 * The engine's block device: synchronous byte-addressed reads and writes.
 *
 * The engine reads metadata a block at a time and attribute streams at any
 * offset, so a request that does not fall on sector boundaries, or whose
 * buffer the device cannot DMA into, goes through a bounce buffer; so does a
 * write from a buffer the device cannot DMA from. Reads of an encrypted
 * volume's blocks are whole data units of their key.
 *
 * A checkpoint is published by one block, its superblock, which has to reach
 * stable storage after everything the checkpoint names: a write with
 * REQ_PREFLUSH and REQ_FUA, which the block layer makes into flushes where
 * the device cannot do it in one request.
 */
#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/slab.h>

#include "apfs.h"

/* The most one bio carries from a buffer that may start mid-page. */
#define APFS_DEV_CHUNK	((BIO_MAX_VECS - 1) * PAGE_SIZE)

/* With @crypt, the controller decrypts each data unit, the first @dun. */
static int apfs_dev_rw(struct block_device *bdev, u64 offset, void *buf,
		       size_t len, blk_opf_t opf,
		       const struct blk_crypto_key *crypt, u64 dun)
{
	while (len) {
		unsigned int chunk = min_t(size_t, len, APFS_DEV_CHUNK);
		bool vmapped = is_vmalloc_addr(buf);
		struct bio *bio;
		int err;

		bio = bio_alloc(bdev, bio_add_max_vecs(buf, chunk), opf, GFP_NOFS);
		bio->bi_iter.bi_sector = offset >> SECTOR_SHIFT;
		if (vmapped)
			bio_add_vmalloc(bio, buf, chunk);
		else
			bio_add_virt_nofail(bio, buf, chunk);
		if (crypt) {
			u64 duns[BLK_CRYPTO_DUN_ARRAY_SIZE] = { dun };

			bio_crypt_set_ctx(bio, crypt, duns, GFP_NOFS);
			dun += chunk >> crypt->data_unit_size_bits;
		}
		err = submit_bio_wait(bio);
		bio_put(bio);
		if (err)
			return err;
		if (vmapped && !op_is_write(opf))
			invalidate_kernel_vmap_range(buf, chunk);
		offset += chunk;
		buf += chunk;
		len -= chunk;
	}
	return 0;
}

static bool apfs_dev_direct(struct block_device *bdev, u64 offset,
			    const void *buf, size_t len)
{
	return IS_ALIGNED(offset | len, bdev_logical_block_size(bdev)) &&
	       !((unsigned long)buf & bdev_dma_alignment(bdev));
}

/*
 * Allocate a bounce buffer large enough to satisfy both @len and @bdev's DMA
 * alignment requirement (via kmalloc's power-of-two alignment or vmalloc's
 * page alignment).
 */
static void *apfs_dev_alloc_bounce(struct block_device *bdev, size_t len,
				   size_t *alloc_len)
{
	size_t min_align = bdev_dma_alignment(bdev) + 1;
	size_t size = max(len, min_align);

	if (alloc_len)
		*alloc_len = size;
	return kvmalloc(size, GFP_NOFS);
}

int apfs_dev_read(struct apfs_dev *dev, u64 offset, void *buf, size_t len)
{
	unsigned int lbs = bdev_logical_block_size(dev->bdev);
	u64 start, end;
	size_t span;
	void *bounce;
	int err;

	if (!len)
		return 0;
	if (apfs_dev_direct(dev->bdev, offset, buf, len))
		return apfs_dev_rw(dev->bdev, offset, buf, len, REQ_OP_READ,
				   NULL, 0);
	if (check_add_overflow(offset, (u64)len, &end))
		return -EIO;
	start = round_down(offset, lbs);
	end = round_up(end, lbs);
	if (end < start || end - start > SIZE_MAX)
		return -EIO;
	span = end - start;
	bounce = apfs_dev_alloc_bounce(dev->bdev, span, NULL);
	if (!bounce)
		return -ENOMEM;
	err = apfs_dev_rw(dev->bdev, start, bounce, span, REQ_OP_READ, NULL, 0);
	if (!err)
		memcpy(buf, bounce + (offset - start), len);
	kvfree(bounce);
	return err;
}

/*
 * The engine reads encrypted blocks whole, into buffers of its own: inline,
 * the controller decrypts them; with a raw key, they are read as they lie
 * and decrypted where they landed.
 */
int apfs_dev_read_crypt(struct apfs_dev *dev, const struct apfs_key *key,
			u64 offset, void *buf, size_t len, u64 dun)
{
	unsigned long unit = 1UL << key->unit_bits;
	int err;

	if (WARN_ON_ONCE(!apfs_dev_direct(dev->bdev, offset, buf, len) ||
			 !IS_ALIGNED(offset | len | (unsigned long)buf, unit)))
		return -EINVAL;
	if (!key->tfm)
		return apfs_dev_rw(dev->bdev, offset, buf, len, REQ_OP_READ,
				   &key->blk, dun);
	err = apfs_dev_rw(dev->bdev, offset, buf, len, REQ_OP_READ, NULL, 0);
	return err ?: apfs_key_decrypt(key, buf, len, dun);
}

/*
 * Whole data units through @key, the first under @dun: an encrypted node, or
 * file data the engine writes itself. The engine's buffer is left as it was:
 * a raw key encrypts a copy, and an inline one is the controller's to apply.
 */
int apfs_dev_write_crypt(struct apfs_dev *dev, const struct apfs_key *key,
			 u64 offset, const void *buf, size_t len, u64 dun)
{
	unsigned long unit = 1UL << key->unit_bits;
	size_t copy_len;
	void *copy;
	int err;

	if (WARN_ON_ONCE(!IS_ALIGNED(offset | len, unit) ||
			 !IS_ALIGNED(offset | len,
				     bdev_logical_block_size(dev->bdev))))
		return -EINVAL;
	if (!key->tfm && apfs_dev_direct(dev->bdev, offset, buf, len))
		return apfs_dev_rw(dev->bdev, offset, (void *)buf, len,
				   REQ_OP_WRITE, &key->blk, dun);
	copy = apfs_dev_alloc_bounce(dev->bdev, len, &copy_len);
	if (!copy)
		return -ENOMEM;
	memcpy(copy, buf, len);
	if (key->tfm) {
		err = apfs_key_encrypt(key, copy, len, dun);
		if (!err)
			err = apfs_dev_rw(dev->bdev, offset, copy, len,
					  REQ_OP_WRITE, NULL, 0);
	} else {
		err = apfs_dev_rw(dev->bdev, offset, copy, len, REQ_OP_WRITE,
				  &key->blk, dun);
	}
	kvfree_sensitive(copy, copy_len);
	return err;
}

/*
 * Only whole blocks are ever written, but from wherever the engine holds
 * them: a buffer the device cannot DMA from is copied to one it can.
 */
static int apfs_dev_write_as(struct apfs_dev *dev, u64 offset, const void *buf,
			     size_t len, blk_opf_t opf)
{
	void *bounce;
	int err;

	if (WARN_ON_ONCE(!IS_ALIGNED(offset | len,
				     bdev_logical_block_size(dev->bdev))))
		return -EINVAL;
	if (apfs_dev_direct(dev->bdev, offset, buf, len))
		return apfs_dev_rw(dev->bdev, offset, (void *)buf, len, opf,
				   NULL, 0);
	bounce = apfs_dev_alloc_bounce(dev->bdev, len, NULL);
	if (!bounce)
		return -ENOMEM;
	memcpy(bounce, buf, len);
	err = apfs_dev_rw(dev->bdev, offset, bounce, len, opf, NULL, 0);
	kvfree(bounce);
	return err;
}

int apfs_dev_write(struct apfs_dev *dev, u64 offset, const void *buf, size_t len)
{
	return apfs_dev_write_as(dev, offset, buf, len, REQ_OP_WRITE);
}

/* One request, so that the flush and FUA bracket all of it. */
int apfs_dev_write_durable(struct apfs_dev *dev, u64 offset, const void *buf,
			   size_t len)
{
	if (WARN_ON_ONCE(len > APFS_DEV_CHUNK))
		return -EINVAL;
	return apfs_dev_write_as(dev, offset, buf, len,
				 REQ_OP_WRITE | REQ_SYNC | REQ_PREFLUSH | REQ_FUA);
}

struct apfs_dev_batch {
	atomic_t pending;
	int error;
	struct completion done;
};

static void apfs_dev_batch_put(struct apfs_dev_batch *batch)
{
	if (atomic_dec_and_test(&batch->pending))
		complete(&batch->done);
}

static void apfs_dev_batch_end_io(struct bio *bio)
{
	struct apfs_dev_batch *batch = bio->bi_private;

	if (bio->bi_status)
		cmpxchg(&batch->error, 0, blk_status_to_errno(bio->bi_status));
	bio_put(bio);
	apfs_dev_batch_put(batch);
}

/*
 * A checkpoint's blocks need no order among themselves, only to have landed
 * before its superblock is written: each goes out as a bio of its own, all
 * before any is waited for, and the plug lets the block layer join
 * neighbours into one request. A piece the device cannot DMA from, which
 * the engine's own blocks never are, is written through a bounce buffer.
 */
int apfs_dev_write_many(struct apfs_dev *dev, const struct apfs_dev_seg *segs,
			size_t n)
{
	struct apfs_dev_batch batch = { .pending = ATOMIC_INIT(1) };
	struct blk_plug plug;
	int err = 0;
	size_t i;

	init_completion(&batch.done);
	blk_start_plug(&plug);
	for (i = 0; i < n && !err; i++) {
		const struct apfs_dev_seg *seg = &segs[i];
		struct bio *bio;

		if (seg->len > APFS_DEV_CHUNK ||
		    !apfs_dev_direct(dev->bdev, seg->offset, seg->buf, seg->len)) {
			err = apfs_dev_write(dev, seg->offset, seg->buf, seg->len);
			continue;
		}
		bio = bio_alloc(dev->bdev, bio_add_max_vecs((void *)seg->buf, seg->len),
				REQ_OP_WRITE, GFP_NOFS);
		bio->bi_iter.bi_sector = seg->offset >> SECTOR_SHIFT;
		if (is_vmalloc_addr(seg->buf))
			bio_add_vmalloc(bio, (void *)seg->buf, seg->len);
		else
			bio_add_virt_nofail(bio, (void *)seg->buf, seg->len);
		bio->bi_private = &batch;
		bio->bi_end_io = apfs_dev_batch_end_io;
		atomic_inc(&batch.pending);
		submit_bio(bio);
	}
	blk_finish_plug(&plug);
	apfs_dev_batch_put(&batch);
	wait_for_completion_io(&batch.done);
	return err ?: batch.error;
}

int apfs_dev_flush(struct apfs_dev *dev)
{
	return blkdev_issue_flush(dev->bdev);
}
