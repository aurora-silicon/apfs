#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Parse dm-log-writes v1 logs and generate/apply crash-mutation write subsets."""
import hashlib
from itertools import combinations
import json
import os
from pathlib import Path
import struct
import uuid


LOG_MAGIC = 0x6A736677736872
LOG_VERSION = 1
LOG_FLUSH_FLAG = 1 << 0
LOG_FUA_FLAG = 1 << 1
LOG_DISCARD_FLAG = 1 << 2
LOG_MARK_FLAG = 1 << 3
HEADER = struct.Struct('<QQQI')
ENTRY = struct.Struct('<QQQQ')
APFS_GPT_TYPE = uuid.UUID('7c3457ef-0000-11aa-aa11-00306543ecac')
APFS_NX_MAGIC = b'NXSB'
SECTOR_SIZE = 512


def parse_log(path):
    path = Path(path)
    entries = []
    with path.open('rb') as stream:
        raw = stream.read(HEADER.size)
        if len(raw) != HEADER.size:
            raise ValueError('short dm-log-writes header')
        magic, version, count, sector_size = HEADER.unpack(raw)
        if magic != LOG_MAGIC or version != LOG_VERSION:
            raise ValueError('unexpected dm-log-writes format')
        if sector_size not in (512, 4096):
            raise ValueError(f'unsupported sector size: {sector_size}')
        stream.seek(sector_size)
        for index in range(count):
            header_offset = stream.tell()
            header = stream.read(sector_size)
            if len(header) != sector_size:
                raise ValueError(f'short entry header at index {index}')
            sector, sectors, flags, data_length = ENTRY.unpack(header[:ENTRY.size])
            mark = None
            if flags & LOG_MARK_FLAG:
                end = ENTRY.size + data_length
                if end > len(header):
                    raise ValueError(f'oversized mark at index {index}')
                mark = header[ENTRY.size:end].rstrip(b'\0').decode()
            payload_offset = stream.tell()
            if sectors and not flags & LOG_DISCARD_FLAG:
                stream.seek(sectors * sector_size, os.SEEK_CUR)
            entries.append({
                'index': index,
                'sector': sector,
                'sectors': sectors,
                'flags': flags,
                'mark': mark,
                'header_offset': header_offset,
                'payload_offset': payload_offset,
            })
        if stream.tell() > path.stat().st_size:
            raise ValueError('dm-log-writes payload extends beyond the log')
    return {'sector_size': sector_size, 'entries': entries}


def public_entries(entries):
    return [{key: entry[key] for key in ('index', 'sector', 'sectors', 'flags', 'mark')}
            for entry in entries]


def entry_payload(log_path, parsed, index, size=None):
    entry = parsed['entries'][index]
    available = entry['sectors'] * parsed['sector_size']
    wanted = available if size is None else min(size, available)
    with Path(log_path).open('rb') as stream:
        stream.seek(entry['payload_offset'])
        data = stream.read(wanted)
    if len(data) != wanted:
        raise ValueError(f'short payload at entry {index}')
    return data


def trace_fingerprint(log_path, parsed, replay_end, epoch):
    """Identify the exact recorded prefix and mutation epoch.

    Shard ordinals are composable only when this value and the starting-image
    digest both match.  Include payload digests so equal write geometry with
    different APFS object contents cannot collide at the trace-model level.
    """
    entries = parsed['entries']
    epoch = list(epoch)
    if (not isinstance(replay_end, int) or isinstance(replay_end, bool) or
            replay_end < 0 or replay_end > len(entries)):
        raise ValueError('invalid replay end')
    if (not epoch or len(set(epoch)) != len(epoch) or
            any(not isinstance(index, int) or isinstance(index, bool) or
                index < 0 or index >= replay_end for index in epoch)):
        raise ValueError('invalid fingerprint epoch')
    fingerprint_entries = []
    for entry in entries[:replay_end]:
        row = {key: entry[key]
               for key in ('index', 'sector', 'sectors', 'flags', 'mark')}
        if entry['sectors'] and not entry['flags'] & LOG_DISCARD_FLAG:
            row['payload_sha256'] = hashlib.sha256(
                entry_payload(log_path, parsed, entry['index'])).hexdigest()
        fingerprint_entries.append(row)
    model = {
        'format': 'dm-log-writes-v1-prefix-and-epoch',
        'sector_size': parsed['sector_size'],
        'replay_end_exclusive': replay_end,
        'epoch_write_entries': epoch,
        'entries': fingerprint_entries,
    }
    encoded = json.dumps(model, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(encoded).hexdigest()


def apply_entries(log_path, target, parsed, indices, torn=None, target_offset=0):
    """Apply the requested entries in exactly the supplied order.

    `torn` maps one entry index to the number of leading sectors to persist.
    Flushes and marks intentionally have no effect on the target bytes.
    """
    entries = parsed['entries']
    sector_size = parsed['sector_size']
    torn = torn or {}
    unknown = set(torn).difference(indices)
    if unknown:
        raise ValueError(f'torn entries are not selected: {sorted(unknown)}')
    target_fd = os.open(target, os.O_WRONLY)
    try:
        for index in indices:
            if index < 0 or index >= len(entries):
                raise IndexError(index)
            entry = entries[index]
            sectors = entry['sectors']
            if not sectors:
                continue
            if entry['flags'] & LOG_DISCARD_FLAG:
                raise ValueError('discard mutation is not implemented')
            persisted = torn.get(index, sectors)
            if persisted <= 0 or persisted > sectors:
                raise ValueError(f'invalid persisted sector count for entry {index}')
            size = persisted * sector_size
            data = entry_payload(log_path, parsed, index, size)
            written = os.pwrite(target_fd, data,
                                target_offset + entry['sector'] * sector_size)
            if written != size:
                raise OSError(f'short target write at entry {index}')
        os.fsync(target_fd)
    finally:
        os.close(target_fd)


def find_apfs_partition_range(path, allow_raw=False):
    """Return (offset, length, kind) for a GPT APFS partition or raw container."""
    path = Path(path)
    size = path.stat().st_size
    with path.open('rb') as stream:
        head = stream.read(SECTOR_SIZE * 2)
        if len(head) >= SECTOR_SIZE + 92 and head[SECTOR_SIZE:SECTOR_SIZE + 8] == b'EFI PART':
            header = head[SECTOR_SIZE:SECTOR_SIZE + 92]
            entries_lba, entry_count, entry_size = struct.unpack_from('<QII', header, 72)
            if entry_size < 128 or entry_count > 4096:
                raise ValueError('unreasonable GPT entry table')
            for index in range(entry_count):
                stream.seek(entries_lba * SECTOR_SIZE + index * entry_size)
                entry = stream.read(entry_size)
                if len(entry) != entry_size:
                    raise ValueError('short GPT entry table')
                if uuid.UUID(bytes_le=entry[:16]) == APFS_GPT_TYPE:
                    first_lba, last_lba = struct.unpack_from('<QQ', entry, 32)
                    if last_lba < first_lba:
                        raise ValueError('invalid GPT APFS partition LBA range')
                    offset = first_lba * SECTOR_SIZE
                    length = (last_lba - first_lba + 1) * SECTOR_SIZE
                    if offset + length > size:
                        raise ValueError('APFS partition exceeds image size')
                    return offset, length, 'gpt'
            raise ValueError('image has no APFS GPT partition')
        if allow_raw and len(head) >= 36 and head[32:36] == APFS_NX_MAGIC:
            return 0, size, 'raw'
    raise ValueError('image has no GPT header' + (' or raw APFS NXSB superblock' if allow_raw else ''))


def find_apfs_partition_offset(path):
    """Return the byte offset of the first APFS partition in a GPT image."""
    offset, _, _ = find_apfs_partition_range(path, allow_raw=False)
    return offset


def copy_entry_ranges(source, target, parsed, indices):
    """Restore the union of entry byte ranges from one device or file to another."""
    sector_size = parsed['sector_size']
    ranges = sorted((parsed['entries'][index]['sector'] * sector_size,
                     (parsed['entries'][index]['sector'] +
                      parsed['entries'][index]['sectors']) * sector_size)
                    for index in indices if parsed['entries'][index]['sectors'])
    merged = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    source_fd = os.open(source, os.O_RDONLY)
    target_fd = os.open(target, os.O_WRONLY)
    try:
        for start, end in merged:
            offset = start
            while offset < end:
                wanted = min(1024 * 1024, end - offset)
                data = os.pread(source_fd, wanted, offset)
                if len(data) != wanted:
                    raise OSError(f'short source read at offset {offset}')
                written = os.pwrite(target_fd, data, offset)
                if written != wanted:
                    raise OSError(f'short target write at offset {offset}')
                offset += wanted
        os.fsync(target_fd)
    finally:
        os.close(target_fd)
        os.close(source_fd)


def overlapping_write_pairs(entries, indices):
    """Return every pair whose logged byte ranges overlap."""
    indices = list(indices)
    if len(set(indices)) != len(indices):
        raise ValueError('write-entry indices must be unique')
    ranges = []
    for index in indices:
        if (not isinstance(index, int) or isinstance(index, bool) or
                index < 0 or index >= len(entries)):
            raise ValueError('invalid write-entry index')
        entry = entries[index]
        if not entry['sectors'] or entry['flags'] & LOG_DISCARD_FLAG:
            raise ValueError('overlap analysis requires ordinary writes')
        ranges.append((entry['sector'], entry['sector'] + entry['sectors'], index))
    pairs = []
    for left, right in combinations(ranges, 2):
        if max(left[0], right[0]) < min(left[1], right[1]):
            pairs.append([left[2], right[2]])
    return pairs


def single_write_variants(epoch):
    """Enumerate the two Hamming-distance-one families for an ordered epoch.

    The first family persists exactly one epoch write.  The second persists the
    complete epoch except for exactly one write.  Entry order is retained so
    this changes only persistence membership, not completion order.
    """
    epoch = list(epoch)
    if not epoch or len(set(epoch)) != len(epoch):
        raise ValueError('epoch must contain unique write-entry indices')
    variants = []
    for index in epoch:
        variants.append({
            'name': f'only-entry-{index:04d}',
            'indices': [index],
            'family': 'single-persisted-write',
            'perturbed_entry': index,
        })
    for omitted in epoch:
        variants.append({
            'name': f'omit-entry-{omitted:04d}',
            'indices': [index for index in epoch if index != omitted],
            'family': 'single-omitted-write',
            'perturbed_entry': omitted,
        })
    return variants


def sector_tear_variants(entries, epoch):
    """Tear each epoch write at every internal sector boundary once.

    All other epoch writes remain present and ordered.  This exhausts the
    single-torn-write states representable by `apply_entries` for the trace.
    """
    epoch = list(epoch)
    if not epoch or len(set(epoch)) != len(epoch):
        raise ValueError('epoch must contain unique write-entry indices')
    variants = []
    for index in epoch:
        sectors = entries[index]['sectors']
        if sectors < 1:
            raise ValueError(f'epoch entry {index} is not a write')
        for persisted in range(1, sectors):
            variants.append({
                'name': f'tear-entry-{index:04d}-after-{persisted:02d}-sectors',
                'indices': epoch.copy(),
                'torn': {index: persisted},
                'family': 'single-sector-boundary-tear',
                'perturbed_entry': index,
                'persisted_sectors': persisted,
                'total_sectors': sectors,
            })
    return variants


def tail_subset_variants(epoch, width=8):
    """Exhaust every persistence subset of the final `width` epoch writes."""
    epoch = list(epoch)
    if (not epoch or len(set(epoch)) != len(epoch) or width < 1 or
            width > len(epoch) or width > 16):
        raise ValueError('invalid epoch or tail subset width')
    fixed = epoch[:-width]
    variable = epoch[-width:]
    variants = []
    for mask in range(1 << width):
        selected = [index for bit, index in enumerate(variable)
                    if mask & (1 << bit)]
        variants.append({
            'name': f'tail-{width:02d}-subset-{mask:0{(width + 3) // 4}x}',
            'indices': fixed + selected,
            'family': 'exhaustive-tail-subset',
            'subset_mask': mask,
            'variable_entries': variable,
            'persisted_variable_writes': len(selected),
        })
    return variants


def double_omission_variants(epoch):
    """Exhaust every unordered pair of omitted writes in one ordered epoch."""
    epoch = list(epoch)
    if len(epoch) < 2 or len(set(epoch)) != len(epoch):
        raise ValueError('epoch must contain at least two unique write-entry indices')
    variants = []
    for left, right in combinations(epoch, 2):
        omitted = [left, right]
        variants.append({
            'name': f'omit-pair-{left:04d}-{right:04d}',
            'indices': [index for index in epoch if index not in (left, right)],
            'family': 'double-omitted-write',
            'omitted_entries': omitted,
        })
    return variants


def triple_omission_variants(epoch, shard_index, shard_count):
    """Return one deterministic shard of all unordered three-write omissions."""
    epoch = list(epoch)
    if len(epoch) < 3 or len(set(epoch)) != len(epoch):
        raise ValueError('epoch must contain at least three unique write-entry indices')
    if (not isinstance(shard_index, int) or not isinstance(shard_count, int) or
            isinstance(shard_index, bool) or isinstance(shard_count, bool) or
            shard_count < 1 or shard_index < 0 or shard_index >= shard_count):
        raise ValueError('invalid triple-omission shard')
    variants = []
    for ordinal, omitted_tuple in enumerate(combinations(epoch, 3)):
        if ordinal % shard_count != shard_index:
            continue
        omitted = list(omitted_tuple)
        omitted_set = set(omitted)
        variants.append({
            'name': 'omit-triple-' + '-'.join(f'{index:04d}' for index in omitted),
            'indices': [index for index in epoch if index not in omitted_set],
            'family': 'triple-omitted-write',
            'omitted_entries': omitted,
            'combination_ordinal': ordinal,
            'shard_index': shard_index,
            'shard_count': shard_count,
        })
    return variants


def post_flush_write_loss_variants(entries, stable_prefix_end):
    """Lose each write once despite a later acknowledged FLUSH/FUA boundary.

    This deliberately violates the block-device persistence contract.  It is
    a recovery-containment model, not evidence about fsync durability.
    """
    if (not isinstance(stable_prefix_end, int) or
            isinstance(stable_prefix_end, bool) or stable_prefix_end < 1 or
            stable_prefix_end > len(entries)):
        raise ValueError('invalid stable prefix end')
    prefix = list(range(stable_prefix_end))
    if any(entries[index]['flags'] & LOG_DISCARD_FLAG for index in prefix):
        raise ValueError('post-flush loss does not support discard entries')
    boundaries = [index for index in prefix
                  if entries[index]['flags'] & (LOG_FLUSH_FLAG | LOG_FUA_FLAG)]
    if not boundaries:
        raise ValueError('stable prefix has no FLUSH/FUA boundary')
    final_boundary = boundaries[-1]
    candidates = [index for index in prefix
                  if index <= final_boundary and entries[index]['sectors']]
    if not candidates:
        raise ValueError('stable prefix has no acknowledged writes')
    return [{
        'name': f'post-flush-lose-entry-{omitted:04d}',
        'indices': [],
        'replay_prefix_entries': [index for index in prefix if index != omitted],
        'family': 'post-flush-single-write-loss',
        'omitted_entries': [omitted],
        'acknowledging_boundary_entry': final_boundary,
        'contract_violation': True,
        'required_durable_files': {},
    } for omitted in candidates]


def double_sector_tear_variants(entries, epoch, shard_index, shard_count):
    """Shard all internal tear-boundary pairs on two distinct epoch writes."""
    epoch = list(epoch)
    if len(epoch) < 2 or len(set(epoch)) != len(epoch):
        raise ValueError('epoch must contain at least two unique write-entry indices')
    if (not isinstance(shard_index, int) or not isinstance(shard_count, int) or
            isinstance(shard_index, bool) or isinstance(shard_count, bool) or
            shard_count < 1 or shard_index < 0 or shard_index >= shard_count):
        raise ValueError('invalid double-tear shard')
    for index in epoch:
        if index < 0 or index >= len(entries) or entries[index]['sectors'] < 2:
            raise ValueError('every double-tear epoch write needs an internal boundary')
    variants = []
    ordinal = 0
    for left, right in combinations(epoch, 2):
        for left_persisted in range(1, entries[left]['sectors']):
            for right_persisted in range(1, entries[right]['sectors']):
                if ordinal % shard_count == shard_index:
                    variants.append({
                        'name': (f'tear-pair-{left:04d}-after-{left_persisted:02d}-'
                                 f'{right:04d}-after-{right_persisted:02d}'),
                        'indices': epoch.copy(),
                        'torn': {left: left_persisted, right: right_persisted},
                        'family': 'double-sector-boundary-tear',
                        'torn_entries': [left, right],
                        'torn_total_sectors': {
                            left: entries[left]['sectors'],
                            right: entries[right]['sectors'],
                        },
                        'combination_ordinal': ordinal,
                        'shard_index': shard_index,
                        'shard_count': shard_count,
                    })
                ordinal += 1
    return variants


def omission_plus_tear_variants(entries, epoch, shard_index, shard_count):
    """Shard every one-write omission plus one distinct torn write."""
    epoch = list(epoch)
    if len(epoch) < 2 or len(set(epoch)) != len(epoch):
        raise ValueError('epoch must contain at least two unique write-entry indices')
    if (not isinstance(shard_index, int) or not isinstance(shard_count, int) or
            isinstance(shard_index, bool) or isinstance(shard_count, bool) or
            shard_count < 1 or shard_index < 0 or shard_index >= shard_count):
        raise ValueError('invalid omission-plus-tear shard')
    for index in epoch:
        if index < 0 or index >= len(entries) or entries[index]['sectors'] < 2:
            raise ValueError('every torn candidate needs an internal boundary')
    variants = []
    ordinal = 0
    for omitted in epoch:
        for torn in epoch:
            if torn == omitted:
                continue
            for persisted in range(1, entries[torn]['sectors']):
                if ordinal % shard_count == shard_index:
                    variants.append({
                        'name': (f'omit-{omitted:04d}-tear-{torn:04d}-'
                                 f'after-{persisted:02d}'),
                        'indices': [index for index in epoch if index != omitted],
                        'torn': {torn: persisted},
                        'family': 'single-omission-plus-single-tear',
                        'omitted_entries': [omitted],
                        'torn_entries': [torn],
                        'torn_total_sectors': {torn: entries[torn]['sectors']},
                        'combination_ordinal': ordinal,
                        'shard_index': shard_index,
                        'shard_count': shard_count,
                    })
                ordinal += 1
    return variants
