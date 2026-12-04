#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Pack raw or GPT-wrapped APFS container images into syzkaller .syz seeds.

Works offline on both Linux and macOS without mounting or attaching images.
"""
import argparse
import base64
import json
from pathlib import Path
import sys
import tempfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from log_mutations import find_apfs_partition_range  # noqa: E402


SYZKALLER_MAX_UNCOMPRESSED_IMAGE = 132 << 20


def encode_image_seed(image_path, seed_path, mount_opts='experiment,vol=0',
                      operations='', max_bytes=SYZKALLER_MAX_UNCOMPRESSED_IMAGE):
    """Extract an APFS container (raw or GPT) and emit a syzkaller .syz program."""
    image_path = Path(image_path)
    seed_path = Path(seed_path)
    offset, length, kind = find_apfs_partition_range(image_path, allow_raw=True)
    if length > max_bytes:
        raise ValueError(
            f'APFS container ({length} bytes) exceeds syzkaller limit ({max_bytes} bytes)'
        )

    compressor = zlib.compressobj()
    remaining = length
    with tempfile.TemporaryFile() as compressed, image_path.open('rb') as source:
        source.seek(offset)
        while remaining:
            chunk = source.read(min(4 << 20, remaining))
            if not chunk:
                raise ValueError('APFS container ended early')
            remaining -= len(chunk)
            compressed.write(compressor.compress(chunk))
        compressed.write(compressor.flush())
        compressed_size = compressed.tell()
        compressed.seek(0)
        encoded = base64.b64encode(compressed.read()).decode('ascii')

    opts_hex = (mount_opts.encode('ascii') + b'\x00').hex()
    program = (
        f'# APFS syzkaller seed packed from {image_path.name} ({kind}).\n\n'
        "syz_mount_image$apfs(&AUTO='apfs\\x00', &AUTO='./file0\\x00', 0x0, "
        f'&AUTO=ANY=[@ANYBLOB="{opts_hex}"], '
        f'0x1, AUTO, &AUTO="${encoded}")\n'
    )
    if operations:
        program += operations
        if not operations.endswith('\n'):
            program += '\n'
    seed_path.parent.mkdir(parents=True, exist_ok=True)
    seed_path.write_text(program, encoding='ascii')
    return {
        'input': str(image_path),
        'seed': str(seed_path),
        'format': kind,
        'partition_offset': offset,
        'partition_bytes': length,
        'zlib_bytes': compressed_size,
    }


def main():
    parser = argparse.ArgumentParser(
        description='Pack raw or GPT-wrapped APFS images into syzkaller .syz seeds.'
    )
    parser.add_argument('images', nargs='+', type=Path,
                        help='Input raw APFS container or GPT disk images.')
    parser.add_argument('--out-dir', type=Path, required=True,
                        help='Directory where apfs-seed-<stem>.syz files are written.')
    parser.add_argument('--mount-opts', default='experiment,vol=0',
                        help='Mount options blob for syz_mount_image$apfs '
                             '(default: experiment,vol=0).')
    parser.add_argument('--ops-file', type=Path, default=None,
                        help='Optional file of follow-up syzkaller syscalls to append.')
    parser.add_argument('--max-bytes', type=int, default=SYZKALLER_MAX_UNCOMPRESSED_IMAGE,
                        help='Maximum uncompressed container size in bytes.')
    args = parser.parse_args()

    operations = args.ops_file.read_text(encoding='ascii') if args.ops_file else ''
    args.out_dir.mkdir(parents=True, exist_ok=True)
    summary = []
    for image in args.images:
        seed = args.out_dir / f'apfs-seed-{image.stem}.syz'
        summary.append(encode_image_seed(
            image, seed,
            mount_opts=args.mount_opts,
            operations=operations,
            max_bytes=args.max_bytes,
        ))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
