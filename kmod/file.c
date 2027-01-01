// SPDX-License-Identifier: GPL-2.0-only
/*
 * File contents.
 *
 * An ordinary file is mapped: the engine says where each stretch of it lies
 * on the device, and iomap reads it from there into the page cache, in
 * folios as large as the page cache will make them. iomap also tracks which
 * blocks of a folio are read, so 4 KiB APFS blocks in 16 KiB pages need
 * nothing more. On an encrypted volume each extent also names its key, and
 * crypto.c reads it decrypted. Two kinds of file are copied instead, through
 * an engine reader: one macOS compressed into an attribute, and every file on
 * a sealed volume, whose contents are checked against the seal before the
 * page cache sees them. A compressed file is expanded before it is first
 * written, and is mapped from then on.
 *
 * Writes are delayed. write() and a fault on a shared mapping promise the
 * engine room for the blocks they dirty, or fail with ENOSPC then, and the
 * page cache holds the data. Writeback asks the engine where each dirty run
 * goes: to blocks this transaction gave the file itself, rewritten where they
 * lie, or to blocks the engine holds for the write and no checkpoint names.
 * A write that lands is recorded from the mount's workqueue, which is when
 * the file comes to name the blocks; one that fails gives them back and the
 * file keeps what it had.
 */
#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/falloc.h>
#include <linux/fiemap.h>
#include <linux/iomap.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uio.h>
#include <linux/writeback.h>

#include "apfs.h"

/*
 * Where in a hole the page cache holds data still on its way to the disk,
 * which FIEMAP and SEEK_DATA count as data. The hole stops short of the
 * first such folio, or that folio is reported as data waiting for blocks.
 */
static void apfs_report_hole(struct inode *inode, struct iomap *iomap,
			     u64 hole_end)
{
	static const xa_mark_t tags[] = { PAGECACHE_TAG_DIRTY, PAGECACHE_TAG_WRITEBACK };
	pgoff_t last = (iomap->offset + iomap->length - 1) >> PAGE_SHIFT;
	loff_t first = LLONG_MAX, end = 0;
	struct folio_batch fbatch;
	int i;

	for (i = 0; i < ARRAY_SIZE(tags); i++) {
		pgoff_t index = iomap->offset >> PAGE_SHIFT;

		folio_batch_init(&fbatch);
		if (filemap_get_folios_tag(inode->i_mapping, &index, last, tags[i],
					   &fbatch) &&
		    folio_pos(fbatch.folios[0]) < first) {
			first = folio_pos(fbatch.folios[0]);
			end = folio_next_pos(fbatch.folios[0]);
		}
		folio_batch_release(&fbatch);
	}
	iomap->type = IOMAP_HOLE;
	if (first == LLONG_MAX)
		return;
	if (first > iomap->offset) {
		iomap->length = first - iomap->offset;
		return;
	}
	iomap->type = IOMAP_DELALLOC;
	iomap->length = min_t(u64, hole_end - iomap->offset,
			      end - iomap->offset);
}

static int apfs_iomap_begin(struct inode *inode, loff_t pos, loff_t length,
			    unsigned int flags, struct iomap *iomap,
			    struct iomap *srcmap)
{
	struct apfs_inode_info *ai = APFS_I(inode);
	struct apfs_extent ext;
	u64 seq;
	int err;

	seq = atomic64_read_acquire(&ai->extent_seq);
	scoped_guard(apfs_nofs)
		err = apfs_engine_map(APFS_ENGINE(inode), inode->i_ino, pos,
				      flags & IOMAP_REPORT, &ext);
	if (err)
		return err;
	iomap->bdev = inode->i_sb->s_bdev;
	iomap->validity_cookie = seq;
	if (ext.flags & APFS_EXTENT_SHARED)
		iomap->flags |= IOMAP_F_SHARED;
	if (ext.addr) {
mapped:
		iomap->type = IOMAP_MAPPED;
		iomap->offset = ext.logical;
		iomap->length = ext.len;
		iomap->addr = ext.addr;
		if (ext.key)
			return apfs_crypt_map(iomap, ext.key, ext.dun);
		return 0;
	}
	/*
	 * A hole starts where it was asked about, which is where the page cache
	 * is searched from for data still on its way to it. The hole after the
	 * last extent goes on for ever; take what was asked.
	 */
	iomap->offset = pos;
	iomap->length = min_t(u64, ext.logical + ext.len - pos, length);
	iomap->addr = IOMAP_NULL_ADDR;
	if (flags & IOMAP_WRITE) {
		/* Blocks come at writeback; until then the data is cached. */
		iomap->type = IOMAP_DELALLOC;
		iomap->flags |= IOMAP_F_NEW;
	} else if (flags & IOMAP_ZERO) {
		/*
		 * iomap_zero_range() skips IOMAP_HOLE, so dirty or in-flight
		 * folios over an unallocated block must be reported as
		 * delalloc. If writeback recorded the block and cleared the
		 * tag between the engine lookup above and the page-cache
		 * check, re-read the mapping.
		 */
		apfs_report_hole(inode, iomap, ext.logical + ext.len);
		smp_rmb();
		if (iomap->type == IOMAP_HOLE &&
		    atomic64_read(&ai->extent_seq) != seq) {
			seq = atomic64_read_acquire(&ai->extent_seq);
			scoped_guard(apfs_nofs)
				err = apfs_engine_map(APFS_ENGINE(inode),
						      inode->i_ino, pos, false,
						      &ext);
			if (err)
				return err;
			iomap->validity_cookie = seq;
			if (ext.flags & APFS_EXTENT_SHARED)
				iomap->flags |= IOMAP_F_SHARED;
			if (ext.addr)
				goto mapped;
		}
	} else if (flags & IOMAP_REPORT) {
		apfs_report_hole(inode, iomap, ext.logical + ext.len);
	} else {
		iomap->type = IOMAP_HOLE;
	}
	return 0;
}

APFS_DEFINE_IOMAP(apfs_iomap_next, apfs_iomap_begin, NULL)

static bool apfs_iomap_valid(struct inode *inode, const struct iomap *iomap)
{
	return iomap->validity_cookie ==
	       atomic64_read(&APFS_I(inode)->extent_seq);
}

/*
 * A write into part of a block reads the rest first, through the block's key
 * on an encrypted volume. Every write passes a struct apfs_crypt_map for the
 * mapping to say which key that is; on any other volume it stays empty.
 */
static const struct iomap_write_ops apfs_write_ops = {
	.iomap_valid		= apfs_iomap_valid,
	.read_folio_range	= apfs_crypt_read_range_sync,
};

static int apfs_reserve(struct inode *inode, loff_t pos, u64 len)
{
	return apfs_retry_nospc(inode->i_sb,
				apfs_engine_reserve(APFS_ENGINE(inode),
						    inode->i_ino, pos, len));
}

struct apfs_resv_hold {
	struct list_head list;
	loff_t first;
	loff_t end;
};

static int apfs_reserve_hold(struct inode *inode, struct apfs_resv_hold *hold,
			     loff_t pos, u64 len)
{
	struct apfs_inode_info *ai = APFS_I(inode);
	loff_t bs = i_blocksize(inode);
	int err;

	hold->first = round_down(pos, bs);
	hold->end = round_up(pos + len, bs);
	down_read(&ai->resv_rwsem);
	spin_lock(&ai->resv_lock);
	list_add(&hold->list, &ai->resv_list);
	spin_unlock(&ai->resv_lock);
	err = apfs_reserve(inode, pos, len);
	if (err) {
		spin_lock(&ai->resv_lock);
		list_del(&hold->list);
		spin_unlock(&ai->resv_lock);
	}
	up_read(&ai->resv_rwsem);
	return err;
}

static void apfs_unreserve_clean(struct inode *inode, loff_t from, loff_t end)
{
	struct address_space *mapping = inode->i_mapping;
	loff_t bs = i_blocksize(inode);
	loff_t eof_end = round_up(i_size_read(inode), bs);
	loff_t in_end, cur;
	pgoff_t index, last;
	struct folio_batch fbatch;

	if (end <= from)
		return;
	if (end > eof_end) {
		loff_t past = max(from, eof_end);

		scoped_guard(apfs_nofs)
			apfs_engine_unreserve(APFS_ENGINE(inode), inode->i_ino,
					      past, end - past);
	}
	in_end = min(end, eof_end);
	if (in_end <= from)
		return;
	if (!filemap_range_needs_writeback(mapping, from, in_end - 1)) {
		scoped_guard(apfs_nofs)
			apfs_engine_unreserve(APFS_ENGINE(inode), inode->i_ino,
					      from, in_end - from);
		return;
	}
	cur = from;
	index = from >> PAGE_SHIFT;
	last = (in_end - 1) >> PAGE_SHIFT;
	folio_batch_init(&fbatch);
	while (cur < in_end && index <= last) {
		unsigned int i, nr = filemap_get_folios_tag(mapping, &index, last,
							    PAGECACHE_TAG_DIRTY,
							    &fbatch);
		if (!nr)
			break;
		for (i = 0; i < nr && cur < in_end; i++) {
			struct folio *folio = fbatch.folios[i];
			loff_t fstart = folio_pos(folio);
			loff_t fend = fstart + folio_size(folio);

			if (fstart > cur) {
				loff_t gap_end = min(fstart, in_end);

				scoped_guard(apfs_nofs)
					apfs_engine_unreserve(APFS_ENGINE(inode),
							      inode->i_ino, cur,
							      gap_end - cur);
			}
			if (fend > cur)
				cur = fend;
		}
		folio_batch_release(&fbatch);
	}
	if (cur < in_end) {
		scoped_guard(apfs_nofs)
			apfs_engine_unreserve(APFS_ENGINE(inode), inode->i_ino,
					      cur, in_end - cur);
	}
}

/*
 * Release this caller's reservation hold and, when [unres_from, unres_end) is
 * non-empty, return any blocks in that range that are neither covered by
 * another active reservation holder nor dirty in the page cache.
 *
 * Lock order: wb_lock -> resv_rwsem -> resv_lock. Holding wb_lock prevents
 * racing with apfs_writepages() between folio_clear_dirty_for_io() and
 * writeback_target(); holding resv_rwsem exclusively prevents racing with a
 * concurrent apfs_reserve_hold() that has not yet registered its hold.
 */
static void apfs_unreserve_release(struct inode *inode,
				   struct apfs_resv_hold *hold,
				   loff_t unres_from, loff_t unres_end)
{
	struct apfs_inode_info *ai = APFS_I(inode);
	loff_t cur = unres_from;

	spin_lock(&ai->resv_lock);
	list_del(&hold->list);
	spin_unlock(&ai->resv_lock);
	if (unres_end <= unres_from)
		return;

	mutex_lock(&ai->wb_lock);
	down_write(&ai->resv_rwsem);
	while (cur < unres_end) {
		loff_t stop = unres_end;
		struct apfs_resv_hold *other;

		spin_lock(&ai->resv_lock);
		list_for_each_entry(other, &ai->resv_list, list) {
			if (other->end <= cur || other->first >= stop)
				continue;
			if (other->first <= cur) {
				cur = other->end;
				stop = cur;
				break;
			}
			stop = other->first;
		}
		spin_unlock(&ai->resv_lock);
		if (cur < stop) {
			apfs_unreserve_clean(inode, cur, stop);
			cur = stop;
		}
	}
	up_write(&ai->resv_rwsem);
	mutex_unlock(&ai->wb_lock);
}

/*
 * Clear [from, to) through the page cache, as far as the block holding
 * `from` reaches: what lies there past the end of the file may be what a
 * shorter length left behind, and is about to become readable. Whole blocks
 * past the end need nothing, as the engine reports none of them as data.
 */
int apfs_zero_tail(struct inode *inode, loff_t from, loff_t to)
{
	loff_t bs = i_blocksize(inode);
	loff_t end = min(to, round_up(from, bs));
	struct apfs_resv_hold hold;
	bool did_zero = false;
	int err;

	if (end <= from)
		return 0;
	err = apfs_reserve_hold(inode, &hold, from, end - from);
	if (err)
		return err;
	err = iomap_zero_range(inode, from, end - from, &did_zero, apfs_iomap_next,
			       &apfs_write_ops, &(struct apfs_crypt_map){});
	if (err || !did_zero) {
		apfs_unreserve_release(inode, &hold, round_down(from, bs), end);
		return err;
	}
	apfs_unreserve_release(inode, &hold, 0, 0);
	return filemap_write_and_wait_range(inode->i_mapping,
					    round_down(from, bs), end - 1);
}

static bool apfs_encrypted(const struct inode *inode)
{
	return APFS_SB(inode->i_sb)->flags & APFS_VOL_ENCRYPTED;
}

static bool apfs_compressed(const struct inode *inode);

static int apfs_read_folio(struct file *file, struct folio *folio)
{
	if (apfs_encrypted(folio->mapping->host))
		apfs_crypt_read_folio(folio, apfs_iomap_next);
	else
		iomap_bio_read_folio(folio, apfs_iomap_next);
	return 0;
}

static void apfs_readahead(struct readahead_control *rac)
{
	if (apfs_encrypted(rac->mapping->host))
		apfs_crypt_readahead(rac, apfs_iomap_next);
	else
		iomap_bio_readahead(rac, apfs_iomap_next);
}

/* An encrypted file's blocks are of no use to anything that reads them raw. */
static sector_t apfs_bmap(struct address_space *mapping, sector_t block)
{
	if (apfs_encrypted(mapping->host))
		return 0;
	return iomap_bmap(mapping, block, apfs_iomap_next);
}

/*
 * Writeback. A mapping of held blocks serves every folio it reaches; held
 * blocks writeback never got to are let go when the mapping is. A block
 * rewritten where it lies is the file's own only while the transaction that
 * gave it is open, so that mapping serves one folio and is asked for again.
 */
#define APFS_IOMAP_HELD		IOMAP_F_PRIVATE

struct apfs_writepage_ctx {
	struct iomap_writepage_ctx ctx;
	/* How far bios built from a held mapping reach. */
	loff_t used;
	/* On an encrypted volume, what the data is written with. */
	const struct apfs_key *key;
	u64 dun;
};

static int apfs_writeback_submit(struct iomap_writepage_ctx *ctx, int error);

static void apfs_release_span(struct inode *inode, struct iomap *map,
			      loff_t pos, loff_t len, bool restore)
{
	if (len <= 0)
		return;
	scoped_guard(apfs_nofs)
		apfs_engine_release_unused(APFS_ENGINE(inode), inode->i_ino,
					   pos, map->addr + (pos - map->offset),
					   len, restore);
}

/*
 * Let go of the held blocks of the mapping from where bios reach to `upto`.
 * Any subrange that still has dirty page-cache folios (for example when
 * background writeback stops at wbc->nr_to_write or skips a locked folio)
 * atomically returns its logical range to the session's promised reservations
 * so subsequent writes cannot overcommit the container.
 */
static void apfs_release_unused(struct apfs_writepage_ctx *wpc, loff_t upto)
{
	struct inode *inode = wpc->ctx.inode;
	struct iomap *map = &wpc->ctx.iomap;
	loff_t bs = i_blocksize(inode);
	loff_t cur, dirty_start, dirty_end;
	pgoff_t index, end_index;
	struct folio_batch fbatch;

	if (!(map->flags & APFS_IOMAP_HELD) || upto <= wpc->used)
		return;

	cur = wpc->used;
	dirty_start = 0;
	dirty_end = 0;
	index = cur >> PAGE_SHIFT;
	end_index = (upto - 1) >> PAGE_SHIFT;
	folio_batch_init(&fbatch);

	while (index <= end_index) {
		unsigned int nr, i;

		nr = filemap_get_folios_tag(inode->i_mapping, &index, end_index,
					    PAGECACHE_TAG_DIRTY, &fbatch);
		if (!nr)
			break;
		for (i = 0; i < nr; i++) {
			struct folio *folio = fbatch.folios[i];
			loff_t fstart = round_down(folio_pos(folio), bs);
			loff_t fend = round_up(folio_pos(folio) +
					       folio_size(folio), bs);

			fstart = max(fstart, wpc->used);
			fend = min(fend, upto);
			if (fstart >= fend)
				continue;
			if (dirty_end > dirty_start && fstart <= dirty_end) {
				dirty_end = max(dirty_end, fend);
				continue;
			}
			if (dirty_end > dirty_start) {
				apfs_release_span(inode, map, cur,
						  dirty_start - cur, false);
				apfs_release_span(inode, map, dirty_start,
						  dirty_end - dirty_start,
						  true);
				cur = dirty_end;
			}
			dirty_start = fstart;
			dirty_end = fend;
		}
		folio_batch_release(&fbatch);
		if (!index)
			break;
	}
	if (dirty_end > dirty_start) {
		apfs_release_span(inode, map, cur, dirty_start - cur, false);
		apfs_release_span(inode, map, dirty_start,
				  dirty_end - dirty_start, true);
		cur = dirty_end;
	}
	apfs_release_span(inode, map, cur, upto - cur, false);
	wpc->used = upto;
}

static int apfs_map_writeback(struct apfs_writepage_ctx *wpc, u64 pos,
			      unsigned int len)
{
	struct inode *inode = wpc->ctx.inode;
	struct writeback_control *wbc = wpc->ctx.wbc;
	struct iomap *map = &wpc->ctx.iomap;
	struct apfs_extent ext;
	u64 limit = i_size_read(inode);
	int err;

	if (wbc->range_end != LLONG_MAX)
		limit = min_t(u64, limit,
			      round_up((u64)wbc->range_end + 1,
				       i_blocksize(inode)));
	if (wbc->sync_mode == WB_SYNC_NONE && wbc->nr_to_write > 0) {
		u64 budget = max_t(u64, len,
				   (u64)wbc->nr_to_write << PAGE_SHIFT);

		if (pos <= limit && limit - pos > budget)
			limit = pos + budget;
	}
	if (limit < pos + len)
		limit = pos + len;

	if (wpc->ctx.wb_ctx) {
		err = apfs_writeback_submit(&wpc->ctx, 0);
		wpc->ctx.wb_ctx = NULL;
		if (err)
			return err;
	}
	apfs_release_unused(wpc, map->offset + map->length);
	scoped_guard(apfs_nofs) {
		err = apfs_engine_writeback_map(APFS_ENGINE(inode), inode->i_ino,
						pos, len, limit, &ext);
		/* The data is lost; so is what was promised for it. */
		if (err)
			apfs_engine_unreserve(APFS_ENGINE(inode), inode->i_ino,
					      pos, len);
	}
	if (err) {
		map->length = 0;
		return err;
	}
	*map = (struct iomap){
		.offset	= ext.logical,
		.length	= ext.len,
		.addr	= ext.addr,
		.type	= IOMAP_MAPPED,
		.flags	= ext.flags & APFS_EXTENT_HELD ? APFS_IOMAP_HELD : 0,
		.bdev	= inode->i_sb->s_bdev,
	};
	wpc->used = map->offset;
	wpc->key = ext.key;
	wpc->dun = ext.dun;
	return 0;
}

static ssize_t apfs_writeback_range(struct iomap_writepage_ctx *ctx,
				    struct folio *folio, u64 pos,
				    unsigned int len, u64 end_pos)
{
	struct apfs_writepage_ctx *wpc =
		container_of(ctx, struct apfs_writepage_ctx, ctx);
	struct iomap *map = &ctx->iomap;
	ssize_t ret;

	if (pos < map->offset || pos >= map->offset + map->length) {
		ret = apfs_map_writeback(wpc, pos, len);
		if (ret)
			return ret;
	}
	/* Clean blocks between dirty ones are never written. */
	apfs_release_unused(wpc, pos);
	ret = iomap_add_to_ioend(ctx, folio, pos, end_pos, len);
	if (ret > 0)
		wpc->used = pos + ret;
	if (!(map->flags & APFS_IOMAP_HELD))
		map->length = 0;
	return ret;
}

/*
 * A write that lands is recorded in task context, from the inode's work on
 * the mount's workqueue: recording it edits the volume's trees.
 */
static void apfs_end_bio(struct bio *bio)
{
	struct iomap_ioend *ioend = iomap_ioend_from_bio(bio);
	struct inode *inode = ioend->io_inode;
	struct apfs_inode_info *ai = APFS_I(inode);
	struct apfs_sb_info *sbi = APFS_SB(inode->i_sb);
	unsigned long flags;

	spin_lock_irqsave(&ai->ioend_lock, flags);
	if (list_empty(&ai->ioends))
		queue_work(sbi->wq, &ai->ioend_work);
	list_add_tail(&ioend->io_list, &ai->ioends);
	spin_unlock_irqrestore(&ai->ioend_lock, flags);
	if (atomic_dec_and_test(&sbi->inflight_wb))
		wake_up(&sbi->inflight_wq);
}

static int apfs_writeback_submit(struct iomap_writepage_ctx *ctx, int error)
{
	struct apfs_writepage_ctx *wpc =
		container_of(ctx, struct apfs_writepage_ctx, ctx);
	struct apfs_sb_info *sbi = APFS_SB(ctx->inode->i_sb);
	struct iomap_ioend *ioend = ctx->wb_ctx;

	ioend->io_bio.bi_end_io = apfs_end_bio;
	bio_clear_flag(&ioend->io_bio, BIO_COMPLETE_IN_TASK);
	atomic_inc(&sbi->inflight_wb);
	if (!error && wpc->key)
		return apfs_crypt_submit_write(ctx, wpc->key, wpc->dun);
	return iomap_ioend_writeback_submit(ctx, error);
}

static const struct iomap_writeback_ops apfs_writeback_ops = {
	.writeback_range	= apfs_writeback_range,
	.writeback_submit	= apfs_writeback_submit,
};

static int apfs_writepages(struct address_space *mapping,
			   struct writeback_control *wbc)
{
	struct apfs_sb_info *sbi = APFS_SB(mapping->host->i_sb);
	struct apfs_writepage_ctx wpc = {
		.ctx = {
			.inode	= mapping->host,
			.wbc	= wbc,
			.ops	= &apfs_writeback_ops,
		},
	};
	int err;

	down_read(&sbi->snap_rwsem);
	mutex_lock(&APFS_I(mapping->host)->wb_lock);
	err = iomap_writepages(&wpc.ctx);
	apfs_release_unused(&wpc, wpc.ctx.iomap.offset + wpc.ctx.iomap.length);
	mutex_unlock(&APFS_I(mapping->host)->wb_lock);
	up_read(&sbi->snap_rwsem);
	return err;
}

/*
 * What an ioend and those merged into it wrote: whole blocks, where its size
 * stops at the end of the file.
 */
static u64 apfs_ioend_bytes(struct iomap_ioend *ioend)
{
	struct iomap_ioend *next;
	struct folio_iter fi;
	u64 bytes = 0;

	bio_for_each_folio_all(fi, &ioend->io_bio)
		bytes += fi.length;
	list_for_each_entry(next, &ioend->io_list, io_list)
		bio_for_each_folio_all(fi, &next->io_bio)
			bytes += fi.length;
	return bytes;
}

static void apfs_finish_ioend(struct iomap_ioend *ioend)
{
	struct inode *inode = ioend->io_inode;
	const struct apfs_engine *engine = APFS_ENGINE(inode);
	u64 addr = (u64)ioend->io_sector << SECTOR_SHIFT;
	u64 bytes = apfs_ioend_bytes(ioend);
	int err = blk_status_to_errno(ioend->io_bio.bi_status);
	struct apfs_inode_attr attr;

	scoped_guard(apfs_nofs) {
		if (err)
			apfs_engine_release(engine, addr, bytes);
		else
			err = apfs_engine_written(engine, inode->i_ino,
						  ioend->io_offset, bytes, addr,
						  min_t(loff_t,
							i_size_read(inode),
							ioend->io_offset +
							ioend->io_size),
						  &attr);
	}
	if (!err) {
		atomic64_inc_return(&APFS_I(inode)->extent_seq);
		apfs_refresh_blocks(inode, &attr);
	}
	iomap_finish_ioends(ioend, err);
}

void apfs_end_io(struct work_struct *work)
{
	struct apfs_inode_info *ai = container_of(work, struct apfs_inode_info,
						  ioend_work);
	struct super_block *sb = ai->vfs_inode.i_sb;
	struct iomap_ioend *ioend;
	LIST_HEAD(ioends);

	spin_lock_irq(&ai->ioend_lock);
	list_splice_init(&ai->ioends, &ioends);
	spin_unlock_irq(&ai->ioend_lock);

	/* The inode may be evicted once its last ioend is finished. */
	iomap_sort_ioends(&ioends);
	while ((ioend = list_first_entry_or_null(&ioends, struct iomap_ioend,
						 io_list))) {
		list_del_init(&ioend->io_list);
		iomap_ioend_try_merge(ioend, &ioends);
		apfs_finish_ioend(ioend);
		cond_resched();
	}
	apfs_changed(sb);
}

/*
 * Swap activation passes IOMAP_REPORT and accumulates raw iomap->length values
 * directly in iomap_swapfile_iter(), so bound each reported extent to the
 * requested range (the page-aligned EOF) rather than including any allocated
 * blocks past i_size.
 */
static int apfs_swap_iomap_begin(struct inode *inode, loff_t pos, loff_t length,
				 unsigned int flags, struct iomap *iomap,
				 struct iomap *srcmap)
{
	u64 end = pos + length;
	int ret;

	ret = apfs_iomap_begin(inode, pos, length, flags, iomap, srcmap);
	if (!ret && iomap->offset <= end && iomap->length > end - iomap->offset)
		iomap->length = end - iomap->offset;
	return ret;
}

APFS_DEFINE_IOMAP(apfs_swap_iomap_next, apfs_swap_iomap_begin, NULL)

/*
 * Swap writes directly to the block device, bypassing APFS encryption and
 * CoW. Refuse encrypted, sealed, or compressed files, flush pending orphan
 * reaps so recently unlinked clones release their block refs, and validate
 * every extent via iomap_swapfile_activate() (which rejects holes, delalloc,
 * and shared/cloned/snapshot-referenced extents via IOMAP_F_SHARED).
 */
static int apfs_swap_activate(struct swap_info_struct *sis, struct file *file,
			      sector_t *span)
{
	struct inode *inode = file_inode(file);
	struct apfs_sb_info *sbi = APFS_SB(inode->i_sb);
	int ret;

	if ((sbi->flags & (APFS_VOL_ENCRYPTED | APFS_VOL_SEALED)) ||
	    apfs_compressed(inode))
		return -EINVAL;
	apfs_flush_reaps(inode->i_sb);
	guard(rwsem_read)(&sbi->swap_lock);
	ret = iomap_swapfile_activate(sis, file, span, apfs_swap_iomap_next);
	if (ret >= 0)
		atomic_inc(&sbi->swapfiles);
	return ret;
}

static void apfs_swap_deactivate(struct file *file)
{
	atomic_dec(&APFS_SB(file_inode(file)->i_sb)->swapfiles);
}

const struct address_space_operations apfs_aops = {
	.read_folio		= apfs_read_folio,
	.readahead		= apfs_readahead,
	.writepages		= apfs_writepages,
	.dirty_folio		= iomap_dirty_folio,
	.bmap			= apfs_bmap,
	.swap_activate		= apfs_swap_activate,
	.swap_deactivate	= apfs_swap_deactivate,
	.release_folio		= iomap_release_folio,
	.invalidate_folio	= iomap_invalidate_folio,
	.is_partially_uptodate	= iomap_is_partially_uptodate,
	.migrate_folio		= filemap_migrate_folio,
	.error_remove_folio	= generic_error_remove_folio,
};

/*
 * Fill a folio through the file's engine reader. The reader keeps the piece
 * of a compressed file it expanded last, which the next folio usually wants
 * again, so the file's readers take turns with it. arm64 has no highmem, so
 * a folio of any size is one stretch of the kernel's address space.
 */
static int apfs_copy_folio(struct inode *inode, struct folio *folio)
{
	struct apfs_inode_info *ai = APFS_I(inode);
	size_t len = folio_size(folio);
	ssize_t n = 0;

	guard(mutex)(&ai->reader_lock);
	scoped_guard(apfs_nofs) {
		if (!ai->reader)
			n = apfs_engine_reader_open(APFS_ENGINE(inode),
						    inode->i_ino, &ai->reader);
		if (!n)
			n = apfs_engine_reader_read(APFS_ENGINE(inode),
						    ai->reader, folio_pos(folio),
						    folio_address(folio), len);
	}
	if (n < 0)
		return n;
	folio_zero_segment(folio, n, len);
	return 0;
}

static int apfs_copy_read_folio(struct file *file, struct folio *folio)
{
	int err = apfs_copy_folio(folio->mapping->host, folio);

	folio_end_read(folio, !err);
	return err;
}

static void apfs_copy_readahead(struct readahead_control *rac)
{
	struct folio *folio;

	while ((folio = readahead_folio(rac)))
		folio_end_read(folio, !apfs_copy_folio(rac->mapping->host, folio));
}

const struct address_space_operations apfs_copy_aops = {
	.read_folio		= apfs_copy_read_folio,
	.readahead		= apfs_copy_readahead,
	.migrate_folio		= filemap_migrate_folio,
	.error_remove_folio	= generic_error_remove_folio,
};

/*
 * Keep a file's readers off while the engine may expand it: until then a
 * compressed file is read through its engine reader, and after it, mapped.
 */
void apfs_hold_readers(struct inode *inode)
{
	filemap_invalidate_lock(inode->i_mapping);
	mutex_lock(&APFS_I(inode)->reader_lock);
}

void apfs_release_readers(struct inode *inode)
{
	mutex_unlock(&APFS_I(inode)->reader_lock);
	filemap_invalidate_unlock(inode->i_mapping);
}

/*
 * The engine changed the file; if that expanded it, map it like any other
 * file from now on. The folios already cached hold its expanded contents.
 * Called with the readers held off.
 *
 * May be reached from apfs_mmap_prepare() without the exclusive inode lock,
 * so only clear the compression flags that expansion dropped and update the
 * block count rather than overwriting all inode flags. Callers that hold the
 * inode lock and need a full flag refresh call apfs_refresh() themselves.
 */
void apfs_after_expand(struct inode *inode, const struct apfs_inode_attr *attr)
{
	struct apfs_inode_info *ai = APFS_I(inode);
	u32 clear = 0;

	if (!(attr->flags & APFS_INODE_COMPRESSED) &&
	    ((READ_ONCE(ai->flags) & APFS_INODE_COMPRESSED) ||
	     (inode->i_mapping->a_ops == &apfs_copy_aops &&
	      !(APFS_SB(inode->i_sb)->flags & APFS_VOL_SEALED)))) {
		inode->i_mapping->a_ops = &apfs_aops;
		if (ai->reader) {
			scoped_guard(apfs_nofs)
				apfs_engine_reader_close(ai->reader);
			ai->reader = NULL;
		}
	}
	if (!(attr->flags & APFS_INODE_COMPRESSED))
		clear |= APFS_INODE_COMPRESSED;
	if (!(attr->flags & APFS_INODE_HIDES_CONTENTS))
		clear |= APFS_INODE_HIDES_CONTENTS;
	spin_lock(&inode->i_lock);
	if (clear)
		WRITE_ONCE(ai->flags, ai->flags & ~clear);
	inode->i_blocks = attr->blocks;
	spin_unlock(&inode->i_lock);
}

/*
 * The engine compressed the file into decmpfs form: route future page reads
 * through the engine decoder and require expansion before any future write.
 * Called with the readers held off.
 */
void apfs_after_compress(struct inode *inode, const struct apfs_inode_attr *attr)
{
	struct apfs_inode_info *ai = APFS_I(inode);

	if (!(attr->flags & APFS_INODE_COMPRESSED))
		return;
	if (ai->reader) {
		scoped_guard(apfs_nofs)
			apfs_engine_reader_close(ai->reader);
		ai->reader = NULL;
	}
	inode->i_mapping->a_ops = &apfs_copy_aops;
	WRITE_ONCE(ai->writable, false);
}

/*
 * Ready a file for the page cache to write: the engine expands one macOS
 * compressed, and gives one sharing a data stream with a clone a stream of
 * its own. Nothing makes a file need either again, so it is asked once for
 * each inode in memory.
 */
int apfs_make_writable(struct inode *inode)
{
	struct apfs_inode_info *ai = APFS_I(inode);
	struct apfs_inode_attr attr;
	int err = 0;

	if (READ_ONCE(ai->writable))
		return 0;
	apfs_hold_readers(inode);
	if (!ai->writable) {
		scoped_guard(apfs_nofs)
			err = apfs_engine_make_writable(APFS_ENGINE(inode),
							inode->i_ino, &attr);
		if (!err) {
			atomic64_inc_return(&ai->extent_seq);
			apfs_changed(inode->i_sb);
			apfs_after_expand(inode, &attr);
			WRITE_ONCE(ai->writable, true);
		}
	}
	apfs_release_readers(inode);
	return err;
}

/*
 * Promise room for what is about to be dirtied, as much of it as there is
 * room for. A write that does not all fit is a short one, as POSIX lets a
 * write be; one that cannot fit a block fails with ENOSPC.
 */
static ssize_t apfs_buffered_write(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	loff_t start = iocb->ki_pos;
	loff_t bs = i_blocksize(inode);
	size_t count = iov_iter_count(from), len = count;
	struct apfs_resv_hold hold;
	ssize_t ret;
	int err;

	while (((err = apfs_reserve_hold(inode, &hold, start, len)) == -ENOSPC ||
		err == -EDQUOT) &&
	       len > bs)
		len /= 2;
	if (err)
		return err;
	iov_iter_truncate(from, len);
	ret = iomap_file_buffered_write(iocb, from, apfs_iomap_next, &apfs_write_ops,
					&(struct apfs_crypt_map){});
	iov_iter_reexpand(from, iov_iter_count(from) + count - len);
	if (ret < 0 || (size_t)ret < len) {
		loff_t done = ret > 0 ? ret : 0;
		loff_t unres_from = done ? round_up(start + done, bs) :
					   round_down(start, bs);

		apfs_unreserve_release(inode, &hold, unres_from,
				       round_up(start + len, bs));
	} else {
		apfs_unreserve_release(inode, &hold, 0, 0);
	}
	return ret;
}

static bool apfs_can_direct_io(const struct inode *inode)
{
	return !(APFS_SB(inode->i_sb)->flags &
		 (APFS_VOL_ENCRYPTED | APFS_VOL_SEALED)) &&
	       !apfs_compressed(inode);
}

static bool apfs_dio_aligned(struct inode *inode, loff_t pos,
			     const struct iov_iter *iter)
{
	struct block_device *bdev = inode->i_sb->s_bdev;
	unsigned int blk_mask = bdev_logical_block_size(bdev) - 1;

	if ((pos | iov_iter_count(iter)) & blk_mask)
		return false;
	if (iov_iter_alignment(iter) & bdev_dma_alignment(bdev))
		return false;
	return true;
}

struct apfs_dio_ext {
	struct list_head list;
	u64 logical;
	u64 len;
	u64 addr;
	bool held;
};

struct apfs_dio_ctx {
	struct list_head extents;
	loff_t start_pos;
	u64 mapped;
	bool finished;
	bool inflight;
};

static void apfs_dio_release_all(struct inode *inode, struct apfs_dio_ctx *ctx)
{
	const struct apfs_engine *engine = APFS_ENGINE(inode);
	struct apfs_dio_ext *ext, *tmp;

	list_for_each_entry_safe(ext, tmp, &ctx->extents, list) {
		if (ext->held && ext->len) {
			scoped_guard(apfs_nofs)
				apfs_engine_release(engine, ext->addr, ext->len);
		}
		list_del(&ext->list);
		kfree(ext);
	}
}

static int apfs_dio_write_begin(struct inode *inode, loff_t pos, loff_t length,
				unsigned int flags, struct iomap *iomap,
				struct iomap *srcmap)
{
	struct apfs_dio_ctx *ctx = APFS_I(inode)->dio_ctx;
	struct apfs_sb_info *sbi = APFS_SB(inode->i_sb);
	const struct apfs_engine *engine = APFS_ENGINE(inode);
	struct apfs_extent ext;
	struct apfs_dio_ext *node;
	u64 mapped;
	int err;

	node = kmalloc(sizeof(*node), GFP_NOFS);
	if (!node)
		return -ENOMEM;

	/*
	 * Register this DIO write as in-flight before the first extent map
	 * (after iomap_dio_rw() has already flushed dirty pages via
	 * kiocb_invalidate_pages() -> apfs_writepages()) and drop snap_rwsem
	 * immediately so multi-extent DIO never re-acquires snap_rwsem while
	 * holding an inflight_wb reference.
	 */
	if (!ctx->inflight) {
		down_read(&sbi->snap_rwsem);
		atomic_inc(&sbi->inflight_wb);
		ctx->inflight = true;
		up_read(&sbi->snap_rwsem);
	}

	length = min_t(loff_t, length, SZ_16M);
	err = apfs_retry_nospc(inode->i_sb,
			       apfs_engine_writeback_map(engine, inode->i_ino,
							 pos, length,
							 pos + length, &ext));
	if (err) {
		kfree(node);
		return err;
	}
	mapped = min_t(u64, ext.len, length);
	if (ext.len > mapped && (ext.flags & APFS_EXTENT_HELD)) {
		scoped_guard(apfs_nofs)
			apfs_engine_release(engine, ext.addr + mapped,
					    ext.len - mapped);
	}
	node->logical = ext.logical;
	node->len = mapped;
	node->addr = ext.addr;
	node->held = !!(ext.flags & APFS_EXTENT_HELD);
	list_add_tail(&node->list, &ctx->extents);
	ctx->mapped += mapped;

	iomap->offset = ext.logical;
	iomap->length = mapped;
	iomap->addr = ext.addr;
	iomap->type = IOMAP_MAPPED;
	iomap->flags = IOMAP_F_DIRTY;
	iomap->bdev = inode->i_sb->s_bdev;
	return 0;
}

static int apfs_dio_write_end(struct inode *inode, loff_t pos, loff_t length,
			      ssize_t written, unsigned int flags,
			      struct iomap *iomap)
{
	struct apfs_dio_ctx *ctx = APFS_I(inode)->dio_ctx;
	const struct apfs_engine *engine = APFS_ENGINE(inode);
	struct apfs_dio_ext *node;
	u64 used;

	if (list_empty(&ctx->extents))
		return 0;
	node = list_last_entry(&ctx->extents, struct apfs_dio_ext, list);
	if (node->logical != iomap->offset || node->addr != iomap->addr)
		return 0;
	used = written > 0 ? round_up(written, i_blocksize(inode)) : 0;
	if (used < node->len) {
		if (node->held) {
			scoped_guard(apfs_nofs)
				apfs_engine_release(engine, node->addr + used,
						    node->len - used);
		}
		ctx->mapped -= node->len - used;
		node->len = used;
		if (!used) {
			list_del(&node->list);
			kfree(node);
		}
	}
	return 0;
}

APFS_DEFINE_IOMAP(apfs_dio_write_iomap_next, apfs_dio_write_begin, apfs_dio_write_end)

static void apfs_dio_finish_inflight(struct super_block *sb,
				     struct apfs_dio_ctx *ctx)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);

	if (ctx->inflight) {
		ctx->inflight = false;
		if (atomic_dec_and_test(&sbi->inflight_wb))
			wake_up(&sbi->inflight_wq);
	}
}

static int apfs_dio_end_io(struct kiocb *iocb, ssize_t size, int error,
			   unsigned int flags)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct apfs_dio_ctx *ctx = APFS_I(inode)->dio_ctx;
	const struct apfs_engine *engine = APFS_ENGINE(inode);
	struct apfs_dio_ext *ext, *tmp;
	struct apfs_inode_attr attr;
	loff_t new_size;
	bool recorded = false;
	int err = error;

	ctx->finished = true;
	if (err || size <= 0) {
		apfs_dio_release_all(inode, ctx);
		apfs_dio_finish_inflight(inode->i_sb, ctx);
		return err;
	}

	new_size = max_t(loff_t, i_size_read(inode), ctx->start_pos + size);
	list_for_each_entry_safe(ext, tmp, &ctx->extents, list) {
		u64 end_pos = ctx->start_pos + size;

		if (err || ext->logical >= end_pos || !ext->len) {
			if (ext->held && ext->len) {
				scoped_guard(apfs_nofs)
					apfs_engine_release(engine, ext->addr,
							    ext->len);
			}
		} else {
			u64 len = min_t(u64, ext->len, end_pos - ext->logical);
			u64 used = round_up(len, i_blocksize(inode));

			if (used < ext->len && ext->held) {
				scoped_guard(apfs_nofs)
					apfs_engine_release(engine,
							    ext->addr + used,
							    ext->len - used);
			}
			scoped_guard(apfs_nofs)
				err = apfs_engine_written(engine, inode->i_ino,
							  ext->logical, used,
							  ext->addr, new_size,
							  &attr);
			if (!err)
				recorded = true;
		}
		list_del(&ext->list);
		kfree(ext);
	}
	if (!err && recorded) {
		loff_t old_size = i_size_read(inode);

		atomic64_inc_return(&APFS_I(inode)->extent_seq);
		if (new_size > old_size) {
			i_size_write(inode, new_size);
			pagecache_isize_extended(inode, old_size, new_size);
		}
		apfs_refresh_blocks(inode, &attr);
		apfs_changed(inode->i_sb);
	}
	apfs_dio_finish_inflight(inode->i_sb, ctx);
	return err;
}

static const struct iomap_dio_ops apfs_dio_ops = {
	.end_io		= apfs_dio_end_io,
};

static ssize_t apfs_direct_write(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct apfs_inode_info *ai = APFS_I(inode);
	loff_t start_pos = iocb->ki_pos;
	size_t count = iov_iter_count(from), len = count;
	struct apfs_resv_hold hold;
	struct apfs_dio_ctx ctx = {
		.start_pos	= start_pos,
	};
	ssize_t ret;
	int err;

	INIT_LIST_HEAD(&ctx.extents);
	while (((err = apfs_reserve_hold(inode, &hold, start_pos, len)) == -ENOSPC ||
		err == -EDQUOT) &&
	       len > i_blocksize(inode))
		len = round_down(len / 2, i_blocksize(inode));
	if (err)
		return err;

	iov_iter_truncate(from, len);
	ai->dio_ctx = &ctx;
	ret = iomap_dio_rw(iocb, from, apfs_dio_write_iomap_next,
			   &apfs_dio_ops,
			   IOMAP_DIO_FORCE_WAIT | IOMAP_DIO_FSBLOCK_ALIGNED,
			   NULL, 0);
	ai->dio_ctx = NULL;
	iov_iter_reexpand(from, iov_iter_count(from) + count - len);

	if (!ctx.finished)
		apfs_dio_release_all(inode, &ctx);
	apfs_dio_finish_inflight(inode->i_sb, &ctx);
	if (ctx.mapped < len)
		apfs_unreserve_release(inode, &hold, start_pos + ctx.mapped,
				       start_pos + len);
	else
		apfs_unreserve_release(inode, &hold, 0, 0);
	return ret;
}

static ssize_t apfs_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	ssize_t ret;

	if (!(iocb->ki_flags & IOCB_DIRECT))
		return generic_file_read_iter(iocb, to);
	if (!iov_iter_count(to))
		return 0;
	if (iocb->ki_flags & IOCB_NOWAIT)
		return -EAGAIN;
	if (!apfs_dio_aligned(inode, iocb->ki_pos, to))
		return -EINVAL;
	if (apfs_can_direct_io(inode)) {
		file_accessed(iocb->ki_filp);
		inode_lock_shared(inode);
		if (apfs_can_direct_io(inode)) {
			ret = iomap_dio_rw(iocb, to, apfs_iomap_next, NULL,
					   IOMAP_DIO_FORCE_WAIT, NULL, 0);
			inode_unlock_shared(inode);
			return ret;
		}
		inode_unlock_shared(inode);
	}
	/* Encrypted, compressed or sealed: flush dirty data and read cached. */
	ret = filemap_write_and_wait_range(inode->i_mapping, iocb->ki_pos,
					   iocb->ki_pos + iov_iter_count(to) - 1);
	if (ret)
		return ret;
	return filemap_read(iocb, to, 0);
}

static ssize_t apfs_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct apfs_sb_info *sbi = APFS_SB(inode->i_sb);
	bool direct = !!(iocb->ki_flags & IOCB_DIRECT);
	bool dio_done = false;
	loff_t start_pos;
	ssize_t ret;

	if (iocb->ki_flags & IOCB_NOWAIT)
		return -EAGAIN;
	inode_lock(inode);
	percpu_down_read(&sbi->dirty_write_sem);
	ret = generic_write_checks(iocb, from);
	if (ret <= 0)
		goto out;
	if (direct && !apfs_dio_aligned(inode, iocb->ki_pos, from)) {
		ret = -EINVAL;
		goto out;
	}
	ret = file_modified(iocb->ki_filp);
	if (!ret)
		ret = apfs_make_writable(inode);
	if (!ret)
		ret = apfs_zero_tail(inode, i_size_read(inode), iocb->ki_pos);
	if (ret)
		goto out;

	start_pos = iocb->ki_pos;
	if (direct && apfs_can_direct_io(inode) &&
	    IS_ALIGNED(start_pos, i_blocksize(inode)) &&
	    IS_ALIGNED(iov_iter_count(from), i_blocksize(inode))) {
		ret = apfs_direct_write(iocb, from);
		if (ret != -ENOTBLK) {
			dio_done = true;
			goto out;
		}
	}

	ret = apfs_buffered_write(iocb, from);
	if (direct && ret > 0) {
		loff_t end = start_pos + ret - 1;
		int err;

		err = filemap_write_and_wait_range(inode->i_mapping,
						   start_pos, end);
		if (err) {
			ret = err;
			goto out;
		}
		invalidate_inode_pages2_range(inode->i_mapping,
					      start_pos >> PAGE_SHIFT,
					      end >> PAGE_SHIFT);
	}
out:
	percpu_up_read(&sbi->dirty_write_sem);
	inode_unlock(inode);
	if (ret > 0 && !dio_done)
		ret = generic_write_sync(iocb, ret);
	return ret;
}

static int apfs_file_open(struct inode *inode, struct file *file)
{
	int err = generic_file_open(inode, file);

	if (!err)
		file->f_mode |= FMODE_CAN_ODIRECT;
	return err;
}

static vm_fault_t apfs_page_mkwrite(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct apfs_sb_info *sbi = APFS_SB(inode->i_sb);
	struct folio *folio = page_folio(vmf->page);
	struct apfs_resv_hold hold;
	loff_t pos, size, rlen = 0;
	bool excl = false;
	vm_fault_t ret;
	int err = 0;

	sb_start_pagefault(inode->i_sb);
	file_update_time(vmf->vma->vm_file);
	percpu_down_read(&sbi->dirty_fault_sem);
	filemap_invalidate_lock_shared(inode->i_mapping);
	if (unlikely(atomic_read(&APFS_I(inode)->remapping))) {
		filemap_invalidate_unlock_shared(inode->i_mapping);
		filemap_invalidate_lock(inode->i_mapping);
		excl = true;
	}
	pos = folio_pos(folio);
	size = i_size_read(inode);
	if (pos < size) {
		rlen = min_t(loff_t, folio_size(folio),
			     round_up(size, i_blocksize(inode)) - pos);
		err = apfs_reserve_hold(inode, &hold, pos, rlen);
	}
	ret = err ? vmf_fs_error(err) : iomap_page_mkwrite(vmf, apfs_iomap_next,
							    &(struct apfs_crypt_map){});
	if (!err && rlen) {
		if (ret != VM_FAULT_LOCKED)
			apfs_unreserve_release(inode, &hold, pos, pos + rlen);
		else
			apfs_unreserve_release(inode, &hold, 0, 0);
	}
	if (excl)
		filemap_invalidate_unlock(inode->i_mapping);
	else
		filemap_invalidate_unlock_shared(inode->i_mapping);
	percpu_up_read(&sbi->dirty_fault_sem);
	sb_end_pagefault(inode->i_sb);
	return ret;
}

static const struct vm_operations_struct apfs_vm_ops = {
	.fault		= filemap_fault,
	.map_pages	= filemap_map_pages,
	.page_mkwrite	= apfs_page_mkwrite,
};

/* A shared mapping that may be written is a write to come. */
static int apfs_mmap_prepare(struct vm_area_desc *desc)
{
	int err;

	if (vma_desc_test(desc, VMA_SHARED_BIT) &&
	    vma_desc_test(desc, VMA_MAYWRITE_BIT)) {
		err = apfs_make_writable(file_inode(desc->file));
		if (err)
			return err;
	}
	file_accessed(desc->file);
	desc->vm_ops = &apfs_vm_ops;
	return 0;
}

/*
 * The file's data is written and recorded, and its times; then everything
 * the open transaction holds is published, which is the only way APFS makes
 * anything durable.
 */
int apfs_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct inode *inode = file->f_mapping->host;
	int err;

	err = file_write_and_wait_range(file, start, end);
	if (err || sb_rdonly(inode->i_sb))
		return err;
	if (!datasync) {
		err = sync_inode_metadata(inode, 1);
		if (err)
			return err;
	}
	guard(apfs_nofs)();
	return apfs_engine_sync(APFS_ENGINE(inode));
}

/*
 * Preallocate, punch or clear a range. The engine writes and frees the
 * blocks itself, so the page cache first writes back what it holds of the
 * file, and drops what it holds of a range being punched or cleared.
 */
static long apfs_fallocate(struct file *file, int mode, loff_t pos, loff_t len)
{
	struct inode *inode = file_inode(file);
	struct address_space *mapping = inode->i_mapping;
	struct apfs_inode_attr attr;
	struct timespec64 now;
	pgoff_t tail;
	int err;

	if (mode & ~(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE))
		return -EOPNOTSUPP;
	inode_lock(inode);
	if (!(mode & FALLOC_FL_KEEP_SIZE) && pos + len > i_size_read(inode)) {
		err = inode_newsize_ok(inode, pos + len);
		if (err)
			goto unlock;
	}
	err = file_modified(file);
	if (!err)
		err = apfs_make_writable(inode);
	if (err)
		goto unlock;
	filemap_invalidate_lock(mapping);
	err = filemap_write_and_wait(mapping);
	if (err)
		goto out;
	/*
	 * The engine clears the tail of the last block on the disk before the
	 * file grows over it. The page cache may still hold what was there.
	 */
	tail = i_size_read(inode) >> PAGE_SHIFT;
	if (!(mode & FALLOC_FL_KEEP_SIZE) && pos + len > i_size_read(inode)) {
		err = invalidate_inode_pages2_range(mapping, tail, tail);
		if (err)
			goto out;
	}
	now = current_time(inode);
	err = apfs_retry_nospc(inode->i_sb,
			       apfs_engine_fallocate(APFS_ENGINE(inode),
						     inode->i_ino, mode, pos, len,
						     apfs_time(now), &attr));
	if (err) {
		/* Whole blocks may be gone already: read the range again. */
		if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) {
			atomic64_inc_return(&APFS_I(inode)->extent_seq);
			invalidate_inode_pages2_range(mapping, pos >> PAGE_SHIFT,
						      (pos + len - 1) >> PAGE_SHIFT);
			apfs_changed(inode->i_sb);
		}
		goto out;
	}
	atomic64_inc_return(&APFS_I(inode)->extent_seq);
	if (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE))
		truncate_pagecache_range(inode, pos, pos + len - 1);
	apfs_changed(inode->i_sb);
	if (attr.size > i_size_read(inode)) {
		loff_t old_size = i_size_read(inode);

		i_size_write(inode, attr.size);
		pagecache_isize_extended(inode, old_size, attr.size);
	}
	inode_set_mtime_to_ts(inode, inode_set_ctime_to_ts(inode, now));
	apfs_refresh(inode, &attr);
out:
	filemap_invalidate_unlock(mapping);
unlock:
	inode_unlock(inode);
	return err;
}

/*
 * FICLONE, FICLONERANGE and copy_file_range: share whole blocks of one file
 * with another. Both files' cached data in the range is written back first,
 * and the destination's dropped, since the engine changes what it maps.
 */
static loff_t apfs_remap_file_range(struct file *src_file, loff_t src_pos,
				    struct file *dst_file, loff_t dst_pos,
				    loff_t len, unsigned int remap_flags)
{
	struct inode *src = file_inode(src_file), *dst = file_inode(dst_file);
	struct apfs_inode_attr attr;
	struct timespec64 now;
	loff_t cur_src, cur_dst, rem, done = 0;
	loff_t rounding, start, end;
	pgoff_t first, last;
	bool src_demoted = false;
	loff_t ret;

	if (remap_flags & REMAP_FILE_DEDUP)
		return -EOPNOTSUPP;
	if (remap_flags & ~(REMAP_FILE_CAN_SHORTEN | REMAP_FILE_ADVISORY))
		return -EINVAL;
	lock_two_nondirectories(src, dst);
	ret = apfs_make_writable(dst);
	if (ret)
		goto unlock;
	filemap_invalidate_lock_two(src->i_mapping, dst->i_mapping);
	ret = generic_remap_file_range_prep(src_file, src_pos, dst_file, dst_pos,
					    &len, remap_flags);
	if (ret < 0 || !len)
		goto out;
	if (src != dst) {
		ret = filemap_write_and_wait(src->i_mapping);
		if (ret)
			goto out;
	}
	rounding = max_t(loff_t, i_blocksize(dst), PAGE_SIZE);
	/* From the old end of the file, whose tail the engine clears. */
	start = round_down(min(dst_pos, i_size_read(dst)), rounding);
	end = round_up(dst_pos + len, rounding) - 1;
	first = start >> PAGE_SHIFT;
	last = end >> PAGE_SHIFT;
	unmap_mapping_pages(dst->i_mapping, first, last - first + 1, false);
	ret = filemap_write_and_wait(dst->i_mapping);
	if (ret)
		goto out;
	/*
	 * Evict destination folios instead of calling truncate_inode_pages_range():
	 * truncate_inode_partial_folio() zeroes straddling large folios in place
	 * before splitting/unmapping (and filemap_map_pages() can re-map them
	 * without taking invalidate_lock), exposing transient zeroes to
	 * concurrent mmap readers. invalidate_inode_pages2_range() unmaps each
	 * folio under folio_lock and drops it cleanly without zeroing.
	 */
	ret = invalidate_inode_pages2_range(dst->i_mapping, first, last);
	if (ret)
		goto out;
	/*
	 * Source dirty pages have been flushed and pending DIO drained. When
	 * cloning between distinct inodes, demote the source locks to shared
	 * so concurrent buffered and direct reads can proceed while the clone
	 * runs; writers, truncates, and page_mkwrite faults still wait.
	 */
	if (src != dst) {
		atomic_inc(&APFS_I(src)->remapping);
		downgrade_write(&src->i_mapping->invalidate_lock);
		downgrade_write(&src->i_rwsem);
		src_demoted = true;
	}
	now = current_time(dst);
	/*
	 * A range the VFS let end short of a block ends at the source's end of
	 * file. The engine shares a bounded batch of whole blocks per call and
	 * returns how many bytes of the source that covered, so large or
	 * fragmented clones checkpoint, yield, and respond to fatal signals.
	 */
	cur_src = src_pos;
	cur_dst = dst_pos;
	rem = len;
	while (rem > 0) {
		ret = apfs_retry_nospc(dst->i_sb,
				       apfs_engine_clone(APFS_ENGINE(dst),
							 src->i_ino, cur_src,
							 dst->i_ino, cur_dst,
							 round_up(rem, i_blocksize(dst)),
							 apfs_time(now), &attr));
		if (ret < 0)
			goto out;
		if (!ret)
			break;
		atomic64_inc_return(&APFS_I(dst)->extent_seq);
		apfs_changed(dst->i_sb);
		cur_src += ret;
		cur_dst += ret;
		done += ret;
		rem -= ret;
		if (cur_dst > i_size_read(dst)) {
			loff_t old_size = i_size_read(dst);

			i_size_write(dst, cur_dst);
			pagecache_isize_extended(dst, old_size, cur_dst);
		}
		inode_set_mtime_to_ts(dst, inode_set_ctime_to_ts(dst, now));
		apfs_refresh(dst, &attr);
		if (rem > 0 && fatal_signal_pending(current)) {
			ret = -EINTR;
			goto out;
		}
		cond_resched();
	}
out:
	ret = done ? done : ret;
	if (src_demoted) {
		atomic_dec(&APFS_I(src)->remapping);
		filemap_invalidate_unlock_shared(src->i_mapping);
		filemap_invalidate_unlock(dst->i_mapping);
		inode_unlock_shared(src);
		inode_unlock(dst);
		return ret;
	}
	filemap_invalidate_unlock_two(src->i_mapping, dst->i_mapping);
unlock:
	unlock_two_nondirectories(src, dst);
	return ret;
}

/* A compressed file's contents are an attribute: it has no extents. */
static bool apfs_compressed(const struct inode *inode)
{
	return READ_ONCE(APFS_I(inode)->flags) & APFS_INODE_COMPRESSED;
}

static int apfs_fiemap(struct inode *inode, struct fiemap_extent_info *fi,
		       u64 start, u64 len)
{
	if (apfs_compressed(inode))
		return -EOPNOTSUPP;
	return iomap_fiemap(inode, fi, start, len, apfs_iomap_next);
}

/*
 * Holes are real: `cp --sparse`, `tar -S` and the like ask where they are
 * rather than read gigabytes of zeroes. A compressed file is data from end to
 * end.
 */
static loff_t apfs_llseek(struct file *file, loff_t offset, int whence)
{
	struct inode *inode = file_inode(file);
	loff_t size = i_size_read(inode);

	if (whence != SEEK_DATA && whence != SEEK_HOLE)
		return generic_file_llseek(file, offset, whence);
	if (apfs_compressed(inode)) {
		if (offset < 0 || offset >= size)
			return -ENXIO;
		if (whence == SEEK_HOLE)
			offset = size;
	} else if (whence == SEEK_HOLE) {
		offset = iomap_seek_hole(inode, offset, apfs_iomap_next);
	} else {
		offset = iomap_seek_data(inode, offset, apfs_iomap_next);
	}
	if (offset < 0)
		return offset;
	return vfs_setpos(file, offset, inode->i_sb->s_maxbytes);
}

const struct file_operations apfs_file_operations = {
	.open			= apfs_file_open,
	.llseek			= apfs_llseek,
	.read_iter		= apfs_read_iter,
	.write_iter		= apfs_write_iter,
	.mmap_prepare		= apfs_mmap_prepare,
	.fsync			= apfs_fsync,
	.unlocked_ioctl		= apfs_ioctl,
	.compat_ioctl		= compat_ptr_ioctl,
	.fallocate		= apfs_fallocate,
	.remap_file_range	= apfs_remap_file_range,
	.splice_read		= filemap_splice_read,
	.splice_write		= iter_file_splice_write,
};

const struct inode_operations apfs_file_inode_operations = {
	.getattr	= apfs_getattr,
	.setattr	= apfs_setattr,
	.listxattr	= apfs_listxattr,
	.get_inode_acl	= apfs_get_acl,
	.set_acl	= apfs_set_acl,
	.fiemap		= apfs_fiemap,
	.fileattr_get	= apfs_fileattr_get,
	.fileattr_set	= apfs_fileattr_set,
};
