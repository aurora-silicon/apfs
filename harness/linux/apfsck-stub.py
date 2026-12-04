# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Let apfsck check an Apple silicon internal-disk stub container.

Pristine-image refusals are relaxed, nothing else:
- a container keybag not wrapped with the container UUID (hardware-wrapped)
  is skipped;
- a PFK volume may name the reserved object macOS uses with it;
- encrypted volumes are skipped (their trees are ciphered with a key only the
  Secure Enclave holds), and with them the allocation bitmap comparison and
  the volume-group check, which need every volume's extents. The writer's own
  allocation check covers those.
- LZVN and LZFSE content, which apfsck cannot decode, is not decoded.

Usage: apfsck-stub.py <apfsprogs>/apfsck, then build apfsck there.
"""
import sys


def patch(path, old, new, prefix=""):
    s = open(path).read()
    assert old in s, (path, old)
    open(path, "w").write(prefix + s.replace(old, new))


src = sys.argv[1]
crypto, super_c, inode_c, spaceman_c = (f"{src}/{n}.c" for n in ("crypto", "super", "inode", "spaceman"))

# apfsck decodes zlib, plain and LZBITMAP content only, and misreads the block
# table of the LZVN and LZFSE resource forks a stub's BaseSystem image uses.
patch(
    inode_c,
    """	if (compress) {
		apfs_compress_open(compress);
		apfs_compress_check(compress);
		verify_dstream_hashes(compress->rsrc_dstream, compress);
		apfs_compress_close(compress);
""",
    """	if (compress) {
		u32 algo = le32_to_cpu(((struct apfs_compress_hdr *)compress->decmpfs)->algo);

		if (algo == APFS_COMPRESS_ZLIB_ATTR || algo == APFS_COMPRESS_ZLIB_RSRC ||
		    algo == APFS_COMPRESS_PLAIN_ATTR || algo == APFS_COMPRESS_PLAIN_RSRC ||
		    algo == APFS_COMPRESS_LZBITMAP_RSRC) {
			apfs_compress_open(compress);
			apfs_compress_check(compress);
			verify_dstream_hashes(compress->rsrc_dstream, compress);
			apfs_compress_close(compress);
		} else {
			printf("Inode 0x%llx: compression type %u, content not decoded.\\n",
			       (unsigned long long)inode->i_ino, algo);
		}
""",
)

patch(
    crypto,
    """	if (aes_xts_decrypt(uuid, uuid, sector, cipher, sb->s_blocksize, plain))
		report("Container keybag", "decryption failed.");
	check_keybag_plaintext(plain);
""",
    """	if (aes_xts_decrypt(uuid, uuid, sector, cipher, sb->s_blocksize, plain))
		report("Container keybag", "decryption failed.");
	if (obj_verify_csum((struct apfs_obj_phys *)plain))
		check_keybag_plaintext(plain);
	else
		printf("Container keybag: not wrapped with the container UUID; skipped.\\n");
""",
    prefix="#include <stdio.h>\n",
)
patch(
    super_c,
    """	if (vsb->v_raw->reserved_oid)
		report("Volume superblock", "reserved oid is set.");
""",
    """	if (vsb->v_raw->reserved_oid && !(le64_to_cpu(vsb->v_raw->apfs_incompatible_features) & APFS_INCOMPAT_PFK))
		report("Volume superblock", "reserved oid is set.");
""",
)
patch(
    super_c,
    """	int vol;
	bool reaper_vol_seen = false;
""",
    """	int vol;
	bool reaper_vol_seen = false;
	skipped_encrypted = false;
""",
)
patch(super_c, "#include \"super.h\"\n", "#include \"super.h\"\n\nbool skipped_encrypted;\n")
patch(
    super_c,
    """		if (vsb->v_obj.oid == sb->s_reaper_fs_id)
			reaper_vol_seen = true;
		check_volume_super();
""",
    """		if (vsb->v_obj.oid == sb->s_reaper_fs_id)
			reaper_vol_seen = true;
		if (!(le64_to_cpu(vsb_raw->apfs_fs_flags) & APFS_FS_UNENCRYPTED)) {
			printf("Volume %d: encrypted, skipped.\\n", vol);
			skipped_encrypted = true;
			free(vsb);
			vsb = NULL;
			continue;
		}
		check_volume_super();
""",
)
patch(
    super_c,
    """	check_spaceman(le64_to_cpu(sb->s_raw->nx_spaceman_oid));

	check_volume_group(sb->s_volume_group);
""",
    """	check_spaceman(le64_to_cpu(sb->s_raw->nx_spaceman_oid));

	if (skipped_encrypted)
		printf("Allocation bitmaps and volume group: not compared.\\n");
	else
		check_volume_group(sb->s_volume_group);
""",
)
patch(
    spaceman_c,
    """	dev = &sm->sm_dev[which];
	if (dev->sm_chunk_count == 0) /* No tier 2 device */
		return;
""",
    """	dev = &sm->sm_dev[which];
	if (dev->sm_chunk_count == 0) /* No tier 2 device */
		return;
	if (skipped_encrypted)
		return;
""",
    prefix="#include <stdbool.h>\nextern bool skipped_encrypted;\n",
)
