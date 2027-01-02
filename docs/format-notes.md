# Format notes

Places where observed macOS behaviour differs from, or is not stated by, the
public documentation. Each entry names the image that demonstrates it.

## `j_inode_val` is 92 bytes, packed

The fixed part of an inode record ends with

    uint16_t mode;              // 80
    uint16_t pad1;              // 82
    uint64_t uncompressed_size; // 84

with *no* alignment padding before `uncompressed_size`, so extended fields
begin at offset 92. A C compiler laying the structure out naturally would put
`uncompressed_size` at 88 and start the extended fields at 96.

Confirmed on `probe.img`: every inode's extended-field blob parses to exactly
the record length only when the fixed part is 92 bytes.

## Inode timestamps use signed Unix nanoseconds

The reference declares the four inode timestamp fields as `uint64_t`.
Apple-created files show how to interpret those bits. A file dated one
nanosecond before 1970 has the word `0xffffffffffffffff`. Native macOS
reports seconds `-1` and nanoseconds `999999999`. The minimum instant is
`(-9223372037, 145224192)` and the maximum is `(9223372036, 854775807)`.
Both endpoint seconds contain representable fractions. Native `utimensat`
preserved those fractions and saturated requests outside the range to the
nearest endpoint. The shared Rust conversion applies to the kernel, FUSE
and CLI listings. [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) ·
Native images and timestamp checks (private archive)

## Keys and values inside B-tree nodes are not 8-byte aligned

Node table-of-contents offsets place records back to back. A record's key may
land on any byte boundary, so structures read out of a node must be copied
rather than reinterpreted in place.

## `nx_max_file_systems` scales with container size

A 512 MiB container reports 1, not the 100-entry array bound. The `nx_fs_oid`
array must be iterated up to this value, not `NX_MAX_FILE_SYSTEMS`.

## Directory entry name hash

    hash = crc32c(UTF-32LE(NFD(casefold(NFD(name))))) & 0x3FFFFF

with the CRC-32C register initialised to `0xFFFFFFFF` and **no** final
complement. Case folding is full Unicode folding (status C + F) and is applied
only on case-insensitive volumes; case-sensitive volumes normalise but do not
fold.

The second NFD pass is required, not cosmetic: folding U+0345 COMBINING GREEK
YPOGEGRAMMENI (combining class 240) produces U+03B9 GREEK SMALL LETTER IOTA
(class 0), which starts a new combining run and changes how the marks around
it sort.

Verified against 23,553 directory entries written by macOS 27, including one
file per code point that normalisation or folding transforms (15,384 of them)
and 6,000 randomly generated multi-code-point sequences. Zero mismatches, so
macOS's tables agree with Unicode 16.0 over the whole transforming set.

## Hashed keys are used on case-insensitive volumes

A volume with only `APFS_INCOMPAT_CASE_INSENSITIVE` set — no
`NORMALIZATION_INSENSITIVE` — still writes `j_drec_hashed_key`. Deciding on
normalisation insensitivity alone misses every default macOS volume, which is
formatted case-insensitive. Case-sensitive volumes are formatted with
`NORMALIZATION_INSENSITIVE` instead, so both forms hash.

### Filename length and accepted characters

Native macOS APFS limits a new component to 255 UTF-16 code units in its
original spelling. The directory key stores UTF-8 bytes. A name containing
255 copies of 界 occupies 765 bytes and round-trips unchanged. A component
with 127 supplementary-plane emoji fits, while 128 returns `ENAMETOOLONG`.
The same length rule held on the legacy normalization-sensitive image.
Native hashed volume probes (private archive)
· Native legacy volume probe (private archive)

Hashed volumes rejected unassigned characters, noncharacters, and a starter
followed by 32 acute accents. They accepted 31 accents, private-use characters,
and the tested Unicode 16 emoji. The raw layout accepted the unassigned
character and the 100-accent run while still rejecting malformed UTF-8.
The Rust writer checks the destination before changing an inode or a link.
Readers continue to resolve existing names by the volume's key order.

Apple's checker accepted all three Linux FUSE images, and native read-only
mounts verified long names, hard links, symlinks and file contents. The Linux
`apfsck` used in the harness reports “name is too long” on the Linux outputs
and on both untouched Apple-created inputs.
Native verification of returned images (private archive)

## Catalog object identifiers

The next object ID in a volume superblock is 64 bits, but only the low
60 bits of a catalog key belong to its ID. An exhausted counter can name
the first integer beyond the mask. No allocation may use that integer.
In a unified volume group, Data and System have distinct inode ranges.
The first 16 numbers of each range are reserved.
[Apple File System Reference, Volume Superblock and Inode Numbers](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)

Writers check the rightmost catalog key before accepting a persisted
counter. A counter at or behind that key could overwrite an existing record.
The shared Rust bounds check also runs when reserving IDs. The first
hard link can need two sibling IDs. Cloning a file with streamed attributes
needs an inode ID and one ID per new attribute stream. Checking the complete
request before the first edit lets a smaller subsequent operation use the
remaining ID.

Apple checked a Linux-written volume whose final two IDs went to hard-link
siblings and verified the link identity and count on a read-only mount.
A separate FUSE fixture used the last ID for an inode, wrote its contents
after exhaustion, and renamed a neighboring file. Independent Linux
`apfsck` accepted both results. A sole refused create followed by unmount
left the exhausted FUSE image byte-identical.
Apple hard-link verification (private archive) ·
[Linux boundary workload](../harness/linux/catalog-ids.py)

## Symbolic link targets

APFS stores the target in `com.apple.fs.symlink`. macOS counted the
trailing NUL in the stored value and excluded it from `st_size` and
`readlink`. Its creation syscall accepted 1,023 bytes and returned
`ENAMETOOLONG` at 1,024. Its reader also recovered longer Linux-created
embedded targets when the caller supplied a large enough buffer.

Storing a symlink target in a separate attribute stream passed Apple's
filesystem checker but changed the path visible to macOS. On targets of
4,094 and 4,095 bytes, native `lstat` reported 47 bytes and `readlink`
returned bytes from the stream descriptor. Linux therefore creates targets
of at most 3,803 bytes, leaving space for the NUL within APFS's 3,804-byte
embedded attribute limit. A refusal happens before creating the inode.
Linux can still read targets that earlier writers stored in streams.
Native creation and readlink probe (private archive)

Apple's checker and the independent Linux checker accepted the Linux-written
4 KiB images in all three name modes. Native read-only mounts verified the
full 3,803-byte target, its size, and the inode identity of a hard link to
the symlink. Final native boundary checks (private archive)

## Extended attributes macOS never shows

`listxattr` on macOS omits, and `getxattr` refuses:

* `com.apple.fs.symlink` — the symbolic link target, reported as `ENOATTR`.
  `readlink` is the only way to reach it.
* `com.apple.system.*` — access control lists, reported as `EPERM`.

Everything else, including `com.apple.provenance` and `com.apple.ResourceFork`,
is visible. Reproducing this exactly matters for parity: a listing that
includes either family differs from macOS on almost every file.

## Directory link counts include non-directory children

macOS reports `st_nlink` for an APFS directory as its total child count plus
two, not the traditional "two plus subdirectory count". A directory holding
2,000 regular files and no subdirectories reports 2,002.

## An undocumented extended attribute flag

`user.big`, an 8 KiB attribute written through `setxattr`, carries flags
`0x11`: `XATTR_DATA_STREAM` plus an undocumented `0x10`. A resource fork of the
same shape carries plain `0x01`, so the bit is not simply "has a stream". It is
preserved on write but not otherwise interpreted.

## Sealed volumes: child object ids are relative to the tree root

A sealed volume's filesystem tree is hashed (`BTREE_HASHED`), and its index
entries store `binv_child_oid` as an **offset from the tree's own root object
id**, not as an absolute object id. The root is node zero.

Reading the field as an absolute id sends every lookup to an object the map
does not contain. Confirmed on the iOS, tvOS and visionOS 26.5 simulator
runtime images that ship with Xcode: on each, the difference between the object
id whose block content matches the stored child hash and the stored value is
exactly `apfs_root_tree_oid`, at every level of the tree.

The accompanying hash is SHA-256 over the whole 4 KiB block, zeroed object
header included.

When macOS stages a software update on a live sealed System volume
(`com.apple.os.update-MSUPrepareUpdate`), APFS sets `APFS_SEAL_BROKEN`
(`0x1`) and `broken_xid` in `IntegrityMetaPhys` while leaving the previous
booted `com.apple.os.update-<digest>` snapshot intact and sealed. The live
volume keeps its `SEALED_VOLUME` layout (`BTNODE_HASHED | BTNODE_NOHEADER`,
`OMAP_VAL_NOHEADER`, relative child object IDs, and physical `fext_tree`), but
APFS stops updating cryptographic hashes on blocks modified after `broken_xid`:
`root_tree` no longer matches `root_hash`, index entries for modified children
carry zeroed or stale digests, and newly staged files omit `FILE_INFO` hash
records. Readers therefore treat `APFS_SEAL_BROKEN` as an unverified read-only
view — checking Fletcher-64 metadata/omap/`fext_tree` checksums and B-tree
node structure, never treating the broken seal as a verified digest.

## `BTNODE_NOHEADER` keeps the header bytes, it just leaves them empty

The documentation reads as though a headerless node begins directly with
`btn_flags`. It does not: macOS still reserves the thirty-two `obj_phys_t`
bytes and writes zeros into them, so the node layout is unchanged and only the
checksum and object identity are missing. Objects reach the driver flagged
`OMAP_VAL_NOHEADER`, and their integrity comes from the hash their parent index
entry carries instead.

## Index nodes store an eight-byte child pointer, not a record-sized value

In a fixed-layout tree, `bt_val_size` describes leaf records only. An index
node's value is a bare `oid_t`. Using the record width instead runs the last
entry of every index node past the end of the block, which only shows up once a
tree grows past a single node.

## Hashed directory entries sort by hash and then by name

The key of a hashed directory entry packs a 22-bit hash and a 10-bit name
length into one word, but the tree does **not** order entries by that word.
Within a hash, entries are ordered by their name bytes, so the length bits play
no part. Two entries under the same hash, with names `01026_…` (19 bytes) and
`02178_…` (16 bytes), appear in that order on disk even though the second has
the smaller packed word.

This matters wherever the packed word is treated as the sort key. A search is
only valid when the target's length field is zero, which reduces the comparison
to a hash comparison; and a resumable directory cursor must be keyed on the
hash, not on the word, or it moves backwards and the kernel drops entries.

## Everything a checkpoint holds is sized by the node's table of contents

`btn_table_space` is not simply `nkeys` entries wide. macOS rounds the count up
to a multiple of eight entries, and a root node reserves room for the tree
description at the end of the block, so a node that would otherwise fit does
not. `fsck_apfs` checks the value exactly.

Confirmed by `fsck_apfs` rejecting three different sizings before this one.

## An encrypted volume encrypts only its filesystem tree

Surveying a volume `newfs_apfs -E` made, and decrypting every block that did
not check out: the encrypted objects are exactly the nodes of the filesystem
tree, which carry `OBJ_ENCRYPTED` in their own header. The volume superblock,
its object map (header and tree), the extent reference tree, the snapshot
metadata tree, the space manager and everything the container owns are all
stored in the clear. File data is encrypted, and has no header to say so.

## Blocks are numbered for the cipher in 512-byte units from the start of the device

Both keybags and every encrypted block use AES-XTS with the tweak of a unit set
to that unit's index counted from block zero — `paddr * (block_size / 512)` for
the first unit of a block. The keybags are keyed by the UUID of what they
belong to, used as both halves of the XTS key.

## A keybag block is an object like any other

`kb_locker` does not start at the beginning of the block: the block carries a
32-byte `obj_phys` first, whose type is `keys` in ASCII (`0x6b657973`) for a
container's keybag and `recs` (`0x72656373`) for a volume's. Its checksum is
computed over the plaintext.

## Wrapped keys are held in a small DER structure

A keybag entry's value is `30 <len>` wrapping an outer sequence — a digest and
some flags — and then `a3 <len>` wrapping the part that matters: `81` the
volume UUID, `82` eight bytes of flags, `83` the wrapped key (40 bytes for a
32-byte key), and, for a key wrapped by a password rather than by another key,
`84` the iteration count and `85` a 16-byte salt. The iteration count is a
big-endian integer of whatever width it needs.

## An extent's `crypto_id` is the block it starts at

On an encrypted volume macOS sets `crypto_id` to the extent's own first
physical block, and sets the low bit of the extent's flags. A piece cut from an
extent — by an overwrite, a truncation or a clone — is numbered from where the
piece starts, not from where the original did. `fsck_apfs` checks both, and
also that an extent on an *unencrypted* volume is numbered not at all.

## Every data stream on an encrypted volume names a key state

`j_dstream.default_crypto_id` is `4` on a volume with a single key — the object
id of its `crypto_state` record — and a stream that leaves it zero is rejected.

## The object map says which of its objects are encrypted

`OMAP_VAL_ENCRYPTED` on the map entry, not just `OBJ_ENCRYPTED` on the object.
Without it macOS reads the block as it lies and reports the object as corrupt.

## macOS does not always write extended fields in ascending order

A file created normally has `INO_EXT_TYPE_NAME` before `INO_EXT_TYPE_DSTREAM`;
a clone has them the other way round. Readers must look fields up by type.

## `st_blocks` excludes a sparse file's holes

An extent list spans a file's holes — `alloced_size` counts them — but macOS
reports what the file occupies, which is `alloced_size` less the
`INO_EXT_TYPE_SPARSE_BYTES` extended field.

## A directory's link count is its children plus two

Not its subdirectories plus two, which is what Linux filesystems report. The
count includes files, so `find`'s leaf optimisation over-counts and simply
stats everything, which is safe.

## `num_directories` counts neither the root nor the private directory

A freshly formatted volume with one directory in it reports 1, not 3.
Symbolic links are counted in `num_symlinks`, and devices, pipes and sockets in
`num_other_fsobjects`, so the four counts partition the volume.

## Whether a block is encrypted is a property of its volume

Not of the container. A container holds one keybag and one set of volume keys,
but each volume decides for itself, in `apfs_fs_flags`, whether its blocks are
ciphered — an unencrypted volume alongside an encrypted one in an unlocked
container stores its file data in the clear. Metadata says so per object, in
`OBJ_ENCRYPTED` on the object type and `OMAP_VAL_ENCRYPTED` on the map entry,
but file data carries no such mark and nothing checks it, so a reader that
decides by container rather than by volume corrupts one silently.

## File data must never be read through the object path

A block of file data can look exactly like a sealed object: a disk image or a
tarball on the volume is full of blocks that carry a valid Fletcher-64 seal
over a plausible `obj_phys`. A read path that decrypts whatever fails to check
out, and returns whatever does, will hand back a file block that has been
through the cipher twice. Data goes to the device raw and comes back raw; only
the volume's own flag says whether the cipher applies.

## An AES-128 volume key is not its own tweak key

XTS wants two keys. A volume whose VEK unwraps to 16 bytes has one, and the
second is derived: `SHA-256(vek || volume_uuid)` truncated to 16 bytes. Using
the data half again would make the tweak key equal the data key, which XTS is
not defined over.

## An encrypted extent numbers its blocks, and the flag is what says so

`crypto_id` on a file extent is the physical address of its first block when
`FEXT_CRYPTO_FLAG` is set, and an opaque crypto-state id when it is not. Block
zero is a legitimate address, so a writer that splits an extent must decide
whether to renumber the pieces by the flag and never by whether the id happens
to be non-zero. Two adjacent extents merge only when their flags agree, which
on an encrypted volume means both carry `FEXT_CRYPTO_FLAG` — and then only
because the merge keeps them physically contiguous, so the numbering still
holds across the join.

## A keybag checks out or it was decrypted with the wrong UUID

The locker is AES-XTS under the container or volume UUID, and what comes out
carries an ordinary `obj_phys` with a Fletcher-64 seal. Verifying it is what
separates a wrong UUID from a keybag whose contents are merely unfamiliar; DER
parsed out of noise otherwise produces lengths and tags that look real.

## macOS will not let anything else take a snapshot

`fs_snapshot_create` needs `com.apple.developer.vfs.snapshot`, and AMFI kills a
self-signed binary that claims it; `apfs_systemsnapshot -s` is refused the same
way, and `tmutil localsnapshot` ignores its argument and snapshots the boot
volume group. So a snapshot on a test image can only come from this driver,
and the oracle runs the other way: `fsck_apfs` checks the structure, `diskutil
apfs listSnapshots` confirms macOS sees it, and `mount_apfs -s` reads it back.

## A snapshot's superblock is a physical object

`j_snap_metadata_val.sblock_oid` is a block address, not an identifier to look
up in the volume's object map — fsck reads it straight off the device. That is
what lets it stay where it is while the volume's own superblock moves with
every checkpoint.

## A snapshot name record has an object id of all ones

`j_snap_name_key`'s header names no object, and says so with `OBJ_ID_MASK`
rather than zero; fsck rejects both zero and the snapshot's transaction id.
The tree is ordered as every other APFS tree is — by object id, then record
type — so the names sort together after all the metadata records, and among
themselves by name.

## A snapshot is taken through a directory, and names it

`j_snap_metadata_val.inum` must not be zero. A snapshot of the whole volume
names the root directory, inode 2, which is the directory `fs_snapshot_create`
would have been given.

## A snapshot takes the extent reference tree with it

The volume does not keep it and it is not copied. `snap_metadata.extentref_tree_oid`
is the tree as it stood, and the volume starts an empty one that from then on
records only what it comes to reference itself. Sharing the tree makes fsck
report the root block as an overlapping object; copying it makes every record
in the copy an orphan.

## An empty B-tree node still reserves a table of contents

`btn_table_space.len` is zero for no records only if the node is built naively;
macOS reserves one increment — eight entries — even for an empty tree, and
fsck rejects `btn_table_space.len (0)`.

## newfs_apfs leaves the object map's snapshot tree unmade

`apfs_snap_meta_tree_oid` names an empty tree on a freshly formatted volume,
but `om_snapshot_tree_oid` in the object map header is zero. The first snapshot
has to create that tree, and maintain `om_snap_count` and `om_most_recent_snap`
alongside it, or the map is free to drop mappings the snapshot still needs.

## A snapshotted volume's extent reference tree records changes, not counts

The tree the volume starts after a snapshot is empty, and stays a record of
what has changed since. An extent it comes to reference gets a record of one,
with kind `APFS_KIND_NEW`; a reference given up on an extent the snapshot still
holds gets a record of *minus one*, with kind `APFS_KIND_UPDATE` — `refcnt` is
signed, and macOS asks for exactly that record by name when it is missing.
What neither has touched stays in the snapshot's tree alone: put a copy of it
in the volume's tree and fsck calls every record in the copy an orphan, because
it does not believe the volume holds those references at all. Blocks are freed
only when a count reaches zero from above; one that goes below zero belongs to
the snapshot and is not the volume's to release.

## An update record in the extent reference tree owns nothing

`owning_obj_id` is all ones. Not the inode that gave up the reference, not the
snapshot's transaction id, not `PEXT_TO_UNMAP`, and not zero — fsck names each
of those as invalid for an update extent. The record adjusts a count; it does
not claim the blocks.

## A snapshot is what stops a rewritten object from being freed

Two places have to know. Replacing a node writes it somewhere new, and the old
copy may be the one the snapshot still maps to, in which case it stays
allocated and stays on the volume's books. Dropping an object removes the
mapping this transaction wrote and may have to leave the earlier one, which is
what the snapshot follows; removing that as well leaves macOS reporting
`_omap_lookup_obj` failing against the snapshot's own transaction. Neither
shows up until the volume has been written enough for a freed block to come
back into use.

The test is not "does the volume have a snapshot" but "was this copy written
at or before the newest snapshot". A node replaced twice since the snapshot
leaves a middle copy that no snapshot reaches and nothing else names, and
keeping that one is a leak macOS reports as an overallocated block.

## A clone of a snapshot-held extent is written down the same way

`pext_retain` and `pext_release` are the same shape on a snapshotted volume: a
reference gained on an extent whose record lives in the snapshot's tree is an
update record of plus one, exactly as a reference given up is one of minus one.
A range being released or cloned can run from blocks the snapshot holds into
blocks the volume already has a record for, so it has to stop where the next
record begins rather than covering the whole run in one.

An update record's count reaching zero does not free anything: it means the
volume has given back as many references as it took, and the extent is the
snapshot's throughout. Only a record the volume originated — kind
`APFS_KIND_NEW` — frees its blocks when its count runs out.

## Most of a macOS system volume is compressed, in an undocumented codec

A file macOS has compressed keeps nothing in its data stream. `com.apple.decmpfs`
holds a sixteen-byte header — `fpmc`, a codec number, and the length the file
reads as — and the bytes are either in the rest of that attribute or in
`com.apple.ResourceFork` beside it. On the machine this was written against,
every compressed file under `/bin`, `/usr/bin` and `/usr/lib` — 9,234 of the
20,000 examined — is codec 8: LZVN in the resource fork. A driver that does not
expand it reports every system binary as empty.

The inode says so too: `INODE_HAS_UNCOMPRESSED_SIZE` is set and
`uncompressed_size` holds the real length, so a listing needs no attribute
lookup to get the size right.

## Compressed data layouts

The native Apple fixtures cover decmpfs kinds 3 and 4 (zlib) and 7 and 8
(LZVN). Kinds 3 and 7 carry the payload after the 16-byte attribute header.
The APFS xattr record itself can be embedded or stream-backed in either case.
The readers also handle stored inline kinds 1 and 9, LZFSE kinds 11 and 12,
and LZBITMAP kinds 13 and 14 (`ZBM\x09` streams and flat 64 KiB resource-fork
chunk tables).

Both fork layouts expand chunks of up to 64 KiB. Kind 8 begins with a flat
array of little-endian offsets, including one past the last chunk. Kind 4
uses a classic resource map. The resource file header and the length of
resource `cmpf` ID 1 are big-endian. Inside that resource the chunk count
and the offset/length pairs are little-endian. Offsets start immediately
after the resource's four-byte length. The parser bounds payloads by that
resource and caches a 512-byte window of the index. Writes refuse a mixed
resource map so another application's resources survive.

An incompressible piece can carry its bytes verbatim behind a codec-specific
marker. The decoder checks the marker and the exact output length. A real
zlib stream can also be one byte longer than the file it produces.

## The LZVN opcode table

Worked out from compressed files whose contents were already known, then
checked by expanding every compressed file on the machine — 20,000 of them,
byte for byte. It is LZ77 with a byte opcode; literals come first, then a
match, which may overlap itself and so expresses a run.

Apple's reference decoder also distinguishes the eight-byte terminator from
the one-byte no-ops. [LZVN reference implementation](https://github.com/lzfse/lzfse/blob/master/src/lzvn_decode_base.c).

    0x06                      eight-byte end marker
    0x0E, 0x16                one-byte no-ops
    0x00..0xA0, 0xC0..0xE0    L = (opc >> 6) & 3, M = ((opc >> 3) & 7) + 3,
                              and the low three bits say where D comes from:
                                6 — the distance last used, opcode is 1 byte
                                7 — the next two bytes, opcode is 3 bytes
                                else — those bits are the high bits of an
                                  11-bit distance whose low 8 are the next
                                  byte, opcode is 2 bytes
    0xA0..0xC0                three bytes; with v the two that follow, read
                              little-endian: L = (opc >> 3) & 3,
                              M = (((opc & 7) << 2) | (v & 3)) + 3, D = v >> 2
    0xE0                      literals, count = next byte + 16
    0xE1..0xF0                literals, count = opc & 0x0F
    0xF0                      match at the last distance, length = next + 16
    0xF1..0x100               match at the last distance, length = opc & 0x0F

So a match runs 3..10 for the common family and 3..34 for the wide one, and a
distance reaches 2 KiB, 16 KiB or 64 KiB depending on which was used.

## Snapshots hold their extent counts as a chain

The oldest holds them outright; each later one holds only what changed since
the one before; the volume holds what has changed since the newest. So a
count is the sum along the chain, and letting one snapshot go joins its link
to the next: what comes after it is replayed onto its tree, and the result
takes that one's place. Blocks are freed only where the chain's first link
reaches zero — a change record reaching zero means the two cancelled, and what
holds the blocks is older still.

## Letting a snapshot go is the merge run backwards

The volume's tree holds what has changed since the snapshot; the snapshot's
holds everything else. Replaying one onto the other gives the counts the volume
is left with, and says what is now free: a record of the volume's own — kind
`APFS_KIND_NEW` — carries over as it is, while an update record's count is
added to what the snapshot held, and blocks whose total reaches zero are the
ones only the snapshot was keeping.

The object map is the other half. Its entries come out in object order and then
transaction order, so the last of a run for an object is the one the volume
itself reads through, and anything before it at or under the snapshot's
transaction was being kept for a snapshot alone. An entry is needed exactly
while some remaining snapshot falls between it and the entry that replaced it;
otherwise it goes, and the block it named goes with it. An object with only
one entry keeps it, however old, because that entry is the live one.

## A folding volume needs the kernel told which spelling went away

The kernel caches a name it has looked up, and removing that entry under a
different spelling of it — `rm readme` where the entry is stored as `README`,
which a case-folding volume resolves to the same thing — invalidates only the
spelling it was given. The other one stays cached, and the kernel goes on
answering that a deleted file is there.

The message that fixes it is `FUSE_NOTIFY_INVAL_ENTRY`, and it cannot be sent
from inside the request that did the removing: the kernel holds the directory
while it waits for the reply, and the message wants the same lock, so the mount
deadlocks and takes the machine's filesystem layer with it. It goes out from a
thread of its own instead, woken as soon as there is something to send.

Anything comparing a caller's spelling against what the volume stored has the
same problem in a worse form. Deciding which link an inode is named after by
comparing the two byte for byte leaves the inode named after an entry that has
gone, and the next `link` writes that name back out as a directory entry —
a file reappearing after it was deleted, with a link count that no longer
matches the entries pointing at it. The comparison is against the stored
spelling, which the resolved key carries.

## A readdir cookie cannot name an entry exactly

The cookie has sixty-four bits and a directory entry is identified by a
twenty-two-bit hash and a name of up to 255 bytes, so no cookie can say which
entry a listing stopped at. This driver's is the hash and the entry's position
within the run that shares it, which is what a resumed listing seeks to.

That is exact unless entries earlier in the same run are removed between two
`readdir` calls, which shifts the positions after them and steps over as many
entries that were themselves untouched. On a hashed volume it needs a hash
collision, a removal interleaved with the listing, and the buffer to have ended
inside that run. A byte-exact volume has no hash: its cookie holds the first
five bytes of the name, so the run is every name that shares them, and removing
each batch of `file-0000`, `file-0001`, ... before reading the next would miss
about half of the directory.

The kernel module therefore keeps the last name it handed out with the open
directory and resumes after that name, which is exact on both layouts. The
position in the cookie serves a `seekdir` to anywhere else, and FUSE, which
has no open directory to keep a name with.

The alternative — a prefix of the name in the spare bits — trades a listing
that can skip an entry for one that can repeat a group of names sharing that
prefix indefinitely, which is worse: a caller makes no progress at all. The
position is kept, and this is the limit of what the cookie can carry.

## A file outlives its last name in the private directory

Volume object 3 is the private directory, and a file whose last name goes
while something still holds it open is moved there rather than taken away. The
entry is named for the file's own identifier in hexadecimal with `-dead` after
it — `0x10-dead` for inode sixteen — its type is the file's, and the private
directory's child count follows. The inode keeps everything else it had: the
name it used to have, the parent it used to be in, a link count of zero. The
volume's own tallies move on at once, so a parked file is not counted in
`apfs_num_files`.

Observed by holding a file open across an unlink on a mounted image and
reading what macOS had written; it takes both the entry and the inode away
when the last handle closes.

A FUSE server has to do this itself. The kernel drops the link count and then
goes on sending reads and writes for that inode, so a driver that frees the
blocks at unlink breaks every temporary file made the usual way — open,
unlink, keep the handle. What says the last handle has gone is `FORGET`, and
what a mount that ended before that leaves behind is swept at the next mount,
which is what the private directory is for.

## A file macOS cloned shares its data stream, not just its blocks

`clonefile(2)` gives the copy the *same* `private_id` as the original, and a
`j_dstream_id_val` record under that number counts how many inodes read it.
Both inodes therefore share one extent map, and the original's stream is
numbered the same as the original's own inode.

Two things follow, and getting either wrong destroys the other file. Writing
through one of them has to give that inode a stream of its own first — copy the
extent records, take a reference on each run, split the count — which is what
macOS does on the first write to a clone, and is visible on disk as the written
inode moving to a fresh `private_id`. And deleting the original cannot sweep
every record under its own number, because the extents and the count are under
that number too and the clones still read them.

## Writing to a compressed file decompresses it

A file macOS compressed keeps its bytes in `com.apple.decmpfs` and a resource
fork, with an empty data stream. A driver that writes into that stream leaves a
file reading as zeros up to the write, with every byte of the original gone —
and a truncate to zero looks like a no-op, since the stream was already empty,
leaving the old contents readable behind a length of nothing. macOS expands the
file on the first write; so must anything else, before the write is applied.

## `F_PREALLOCATE` past the end of a file does not survive the close

APFS has no way to say that a block belongs to a file but has never been
written: `j_file_extent_val_t` carries a length, an address and a crypto id,
and the only flag bit in the length is the one that says the extent is
numbered for the cipher. There is nothing an unwritten extent could be marked
with.

So macOS does not keep one. An image built by preallocating a megabyte beyond
the end of three files, writing a hundred bytes into one, filling and then
truncating another, and leaving the third empty, holds exactly three extents
of one block each once the files are closed — the reservation is gone, and
`alloced_size` matches what is left. The blocks were held only while the
descriptor was open.

Linux `FALLOC_FL_KEEP_SIZE` requests storage beyond EOF while preserving the
visible length. The Rust writer satisfies that part of the interface by
initializing real blocks and keeping the length fixed throughout each edit.
The kernel's `ZERO_RANGE | KEEP_SIZE` also stores initialized extents.
Closing or remounting preserves the allocation. Growth sanitizes newly
visible parts of preexisting extents and preserves reservations farther
along the stream. `fsck_apfs` accepts an extent map longer than its file,
and checks stream allocation against the extent records.

## An extent map may still be longer than its file, and reads must not show it

A volume this driver did not write may hold extents past the end of a file all
the same — a machine that lost power between a preallocation and the close that
would have undone it, or an implementation that keeps them on purpose. Two
things follow for the write path. A length that grows over such an extent must
clear it first, since those bytes were never that file's. And a hole recorded
for the gap between the old end and a write must not be laid over an extent
that is already there: one offset with two records reads differently depending
on which the tree hands back, and the blocks under the buried one are never
given up.

## `st_blocks` counts both of a file's forks

macOS reports the data fork and the resource fork together. A file of eleven
bytes with an eight-kilobyte resource fork reports sixteen 512-byte blocks:
one block for the data, one for the fork. Other extended attributes are not
counted, however large — an eight-kilobyte `user.big` on the same file adds
nothing.

That matters most for a compressed file, whose data stream is empty and whose
contents are the resource fork: counting only the data stream reports no
blocks at all. GNU tar's sparse mode takes a file with no blocks to be one
hole from end to end and writes it out as zeros without reading it, and
`cp --sparse` and `rsync -S` ask the same question. On this machine macOS
reports 6,656 blocks for a 5,651,312-byte `vi` and 224 for a 301,568-byte
`awk`, which is exactly the allocated size of each one's fork.

A payload small enough to sit beside its record has no fork at all, and macOS
reports nothing for it. This driver reports one block for such a file once it
reaches 512 bytes — the length below which nothing treats a file as sparse —
and macOS's own answer below that. It is the one number here that is not
macOS's, and it is not macOS's in order to keep a standard tool from writing
the file out as zeros.

## A volume can hold what Linux needs, and macOS still calls it valid

macOS never writes an attribute under `security.`, `system.posix_acl_` or
`trusted.`, and a driver that only ever reads macOS disks can answer that
those are not there without looking. A driver Linux is *living* on cannot:
`setcap` puts a file's capabilities in `security.capability`, `setfacl` puts
an access control list in `system.posix_acl_access`, and an overlay puts its
state in `trusted.overlay.`. A volume that will not store them is a volume no
Linux system can be installed on.

Storing them is enough. The kernel reads a file's capabilities at exec through
`getxattr` and its access control list through the same, so a driver that
keeps the bytes faithfully gets both for free — `getfacl` prints what
`setfacl` wrote, and `getcap` what `setcap` did.

None of it disturbs macOS. An Alpine root filesystem unpacked onto a
case-sensitive volume — device nodes, fifos, set-user-ID binaries, capability
attributes, access control lists, five hundred entries — leaves a volume that
`fsck_apfs` still calls clean, and macOS lists the Linux attributes alongside
its own.

## Hybrid per-file-key volumes and the key-upgrade tree (`incompat 0x40`)

Observed across 18 live macOS 27.2.1 volumes spanning five Apple silicon APFS
containers (system boot, macOS System/Data, Recovery, and encrypted per-file-key
test containers) and cross-checked by clean-room format analysis.

Modern encrypted macOS volumes use a hybrid encryption mode flagged by
`apfs_fs_flags & 0x100` (`HYBRID_PFK`, part of the mutually exclusive 3-bit
encryption mode `apfs_fs_flags & 0x109` alongside `UNENCRYPTED` `0x1` and
`ONEKEY` `0x8`). Unless the compact-footprint read-only-compatible feature
(`0x2`) is set, every `HYBRID_PFK` volume also sets
`apfs_incompatible_features & 0x40` (`KEY_UPGRADE_TREE`) and owns a physical
fixed-KV B-tree (`key_upgrade_tree_type` at `+0x414 = 0x40000002`,
`key_upgrade_tree_oid` at `+0x418 != 0`, subtype `0x20`, 8-byte inode
`private_id` key, 24-byte rolling progress value) that tracks background
re-encryption of volume-keyed extents to per-file-keyed extents.

On a `HYBRID_PFK` volume:

* Ordinary regular files and out-of-line extended attributes use the volume
  encryption key (`default_crypto_id = 4`, `PROT_CLASS_EXPLICIT` clear) with
  `FEXT_CRYPTO_FLAG` set and `fext.crypto_id = fext.phys_block_num`.
* Per-file-keyed files (`default_crypto_id >= 16`, version 6.0 two-tier
  wrapped keys) in protection classes 3, 4 or 7 must carry
  `PROT_CLASS_EXPLICIT` (`0x8`) unless `KEY_UPGRADE_IN_PROGRESS` (`0x00800000`)
  is set.
* An inode carrying `KEY_UPGRADE_IN_PROGRESS` has an active entry in the
  key-upgrade tree; writers that do not update that tree must refuse data,
  extent, `ResourceFork` xattr, clone and last-link removal mutations on it.
* Because the key-upgrade tree is `OBJ_PHYSICAL` rather than omap-mapped, its
  blocks are preserved across checkpoints (along with extended superblock bytes
  `+0x420..+0x478`), reclaimed on volume deletion, and snapshots must deep-copy
  or refuse the volume rather than sharing the physical tree root.
