#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Offline unit tests for harness/hardening scripts."""
import base64
import errno
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest
import uuid
import zlib

HARDENING_DIR = Path(__file__).resolve().parent
import sys
sys.path.insert(0, str(HARDENING_DIR))

import log_mutations as lm  # noqa: E402
from tree_manifest import manifest  # noqa: E402


def _load_pack_seeds():
    spec = importlib.util.spec_from_file_location(
        'pack_seeds', HARDENING_DIR / 'syzkaller' / 'pack-seeds.py'
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_cgwb():
    spec = importlib.util.spec_from_file_location(
        'cgroup_writeback_hardening', HARDENING_DIR / 'cgroup-writeback-hardening.py'
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_dm_log(path, entries, sector_size=512):
    """Write a synthetic dm-log-writes v1 log file.

    Each item in `entries` is `(sector, flags, payload_bytes, mark_str)`.
    """
    with Path(path).open('wb') as stream:
        header = lm.HEADER.pack(lm.LOG_MAGIC, lm.LOG_VERSION, len(entries), sector_size)
        stream.write(header.ljust(sector_size, b'\x00'))
        for sector, flags, payload, mark in entries:
            mark_bytes = (mark.encode('ascii') + b'\x00') if mark is not None else b''
            if payload:
                assert len(payload) % sector_size == 0
                sectors = len(payload) // sector_size
            else:
                sectors = 0
            rec = lm.ENTRY.pack(sector, sectors, flags, len(mark_bytes)) + mark_bytes
            stream.write(rec.ljust(sector_size, b'\x00'))
            if payload and not (flags & lm.LOG_DISCARD_FLAG):
                stream.write(payload)


def _build_gpt_image(path, container_bytes, first_lba=34):
    """Wrap `container_bytes` in a minimal GPT disk image with an APFS partition."""
    sector = 512
    assert len(container_bytes) % sector == 0
    part_sectors = len(container_bytes) // sector
    last_lba = first_lba + part_sectors - 1
    total_sectors = last_lba + 34
    img = bytearray(total_sectors * sector)
    # Protective header at LBA 1
    entries_lba = 2
    entry_count = 128
    entry_size = 128
    gpt_hdr = bytearray(92)
    gpt_hdr[0:8] = b'EFI PART'
    struct.pack_into('<QII', gpt_hdr, 72, entries_lba, entry_count, entry_size)
    img[sector:sector + 92] = gpt_hdr
    # First partition entry at LBA 2
    ent_off = entries_lba * sector
    img[ent_off:ent_off + 16] = lm.APFS_GPT_TYPE.bytes_le
    img[ent_off + 16:ent_off + 32] = uuid.uuid4().bytes_le
    struct.pack_into('<QQQ', img, ent_off + 32, first_lba, last_lba, 0)
    # Container payload
    img[first_lba * sector:first_lba * sector + len(container_bytes)] = container_bytes
    Path(path).write_bytes(img)
    return first_lba * sector


class LogMutationsTest(unittest.TestCase):
    def test_parse_apply_torn_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_path = tmp_path / 'writes.raw'
            target = tmp_path / 'disk.raw'
            baseline = tmp_path / 'base.raw'
            baseline.write_bytes(b'\x00' * (16 * 512))
            target.write_bytes(baseline.read_bytes())

            p0 = b'A' * 512 + b'B' * 512 + b'C' * 512 + b'D' * 512
            p1 = b'X' * 512 + b'Y' * 512
            entries = [
                (0, 0, p0, None),
                (0, lm.LOG_FLUSH_FLAG, b'', None),
                (0, lm.LOG_MARK_FLAG, b'', 'fsync-1'),
                (4, 0, p1, None),
                (2, 0, b'Z' * 1024, None),
                (0, lm.LOG_FUA_FLAG, b'F' * 1024, None),
            ]
            _build_dm_log(log_path, entries, sector_size=512)

            parsed = lm.parse_log(log_path)
            self.assertEqual(parsed['sector_size'], 512)
            self.assertEqual(len(parsed['entries']), 6)
            self.assertEqual(parsed['entries'][2]['mark'], 'fsync-1')
            self.assertEqual(lm.entry_payload(log_path, parsed, 0), p0)

            # Overlapping pair: entry 0 covers sectors [0,4), entry 4 covers [2,4)
            self.assertEqual(lm.overlapping_write_pairs(parsed['entries'], [0, 3, 4]), [[0, 4]])

            # Tear entry 0 after 2 sectors (A, B persisted; C, D remain zero)
            lm.apply_entries(log_path, target, parsed, [0, 3], torn={0: 2})
            data = target.read_bytes()
            self.assertEqual(data[0:1024], b'A' * 512 + b'B' * 512)
            self.assertEqual(data[1024:2048], b'\x00' * 1024)
            self.assertEqual(data[2048:3072], p1)

            # Restore touched ranges from baseline
            lm.copy_entry_ranges(baseline, target, parsed, range(6))
            self.assertEqual(target.read_bytes(), baseline.read_bytes())

            # Unknown torn index rejected
            with self.assertRaises(ValueError):
                lm.apply_entries(log_path, target, parsed, [3], torn={0: 1})

            # Fingerprint changes when payload changes
            fp1 = lm.trace_fingerprint(log_path, parsed, 6, [3, 4])
            entries_mod = list(entries)
            entries_mod[3] = (4, 0, b'Q' * 512 + b'Y' * 512, None)
            log_path2 = tmp_path / 'writes2.raw'
            _build_dm_log(log_path2, entries_mod, sector_size=512)
            parsed2 = lm.parse_log(log_path2)
            fp2 = lm.trace_fingerprint(log_path2, parsed2, 6, [3, 4])
            self.assertNotEqual(fp1, fp2)

    def test_variant_generators_and_sharding(self):
        entries = [
            {'index': 0, 'sector': 0, 'sectors': 4, 'flags': 0, 'mark': None},
            {'index': 1, 'sector': 4, 'sectors': 2, 'flags': 0, 'mark': None},
            {'index': 2, 'sector': 0, 'sectors': 0, 'flags': lm.LOG_FLUSH_FLAG, 'mark': None},
            {'index': 3, 'sector': 8, 'sectors': 3, 'flags': 0, 'mark': None},
            {'index': 4, 'sector': 12, 'sectors': 2, 'flags': 0, 'mark': None},
            {'index': 5, 'sector': 16, 'sectors': 4, 'flags': 0, 'mark': None},
        ]
        epoch = [3, 4, 5]

        sv = lm.single_write_variants(epoch)
        self.assertEqual(len(sv), 2 * len(epoch))

        tv = lm.sector_tear_variants(entries, epoch)
        # (3-1) + (2-1) + (4-1) = 6
        self.assertEqual(len(tv), 6)

        tail = lm.tail_subset_variants(epoch, width=3)
        self.assertEqual(len(tail), 8)

        dbl = lm.double_omission_variants(epoch)
        self.assertEqual(len(dbl), 3)

        # Sharding covers every triple / double-tear / omission+tear exactly once
        triples = (
            lm.triple_omission_variants([0, 1, 3, 4, 5], 0, 2)
            + lm.triple_omission_variants([0, 1, 3, 4, 5], 1, 2)
        )
        self.assertEqual(len(triples), 10)
        self.assertEqual(len({v['name'] for v in triples}), 10)

        dtears = sum(
            (lm.double_sector_tear_variants(entries, epoch, s, 3) for s in range(3)), []
        )
        # pairs: (3,4)->2*1=2, (3,5)->2*3=6, (4,5)->1*3=3 => 11
        self.assertEqual(len(dtears), 11)
        self.assertEqual(len({v['name'] for v in dtears}), 11)

        otears = sum(
            (lm.omission_plus_tear_variants(entries, epoch, s, 4) for s in range(4)), []
        )
        # omit 3: tear 4 (1) + tear 5 (3) = 4
        # omit 4: tear 3 (2) + tear 5 (3) = 5
        # omit 5: tear 3 (2) + tear 4 (1) = 3 => 12
        self.assertEqual(len(otears), 12)
        self.assertEqual(len({v['name'] for v in otears}), 12)

        pfl = lm.post_flush_write_loss_variants(entries, 3)
        self.assertEqual(len(pfl), 2)
        self.assertTrue(all(v['contract_violation'] for v in pfl))


class TreeManifestTest(unittest.TestCase):
    def test_manifest_captures_files_links_and_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'tree'
            sub = root / 'sub'
            sub.mkdir(parents=True)
            f1 = sub / 'alpha'
            f1.write_bytes(b'hello apfs')
            os.chmod(f1, 0o640)
            os.link(f1, sub / 'alpha-hard')
            os.symlink('sub/alpha', root / 'alpha-sym')

            m = manifest(root, xattrs=False)
            self.assertIn('sub/alpha', m)
            self.assertEqual(m['sub/alpha']['nlink'], 2)
            self.assertEqual(m['sub/alpha']['mode'], 0o640)
            self.assertEqual(m['sub/alpha']['sha256'], m['sub/alpha-hard']['sha256'])
            self.assertEqual(m['alpha-sym']['target'], 'sub/alpha')

        with self.assertRaises(FileNotFoundError):
            manifest(Path(tmp) / 'does-not-exist')


class SyzkallerPackSeedsTest(unittest.TestCase):
    def _decode_syz_blob(self, syz_text):
        match = re.search(r'&AUTO="\$([A-Za-z0-9+/=]+)"\)', syz_text)
        self.assertIsNotNone(match, 'missing compressed_image payload')
        return zlib.decompress(base64.b64decode(match.group(1)))

    def test_pack_raw_and_gpt_roundtrip(self):
        pack_seeds = _load_pack_seeds()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Minimal fake raw APFS container with NXSB at byte 32
            container = bytearray(8192)
            container[32:36] = b'NXSB'
            container[4096:4112] = b'PAYLOAD-CHECK-01'

            raw_img = tmp_path / 'raw-container.img'
            raw_img.write_bytes(container)
            raw_seed = tmp_path / 'raw.syz'
            info_raw = pack_seeds.encode_image_seed(raw_img, raw_seed)
            self.assertEqual(info_raw['format'], 'raw')
            self.assertEqual(info_raw['partition_offset'], 0)
            self.assertEqual(info_raw['partition_bytes'], len(container))
            self.assertEqual(self._decode_syz_blob(raw_seed.read_text()), bytes(container))

            gpt_img = tmp_path / 'gpt-disk.img'
            expected_off = _build_gpt_image(gpt_img, bytes(container), first_lba=40)
            self.assertEqual(lm.find_apfs_partition_offset(gpt_img), expected_off)
            gpt_seed = tmp_path / 'gpt.syz'
            info_gpt = pack_seeds.encode_image_seed(gpt_img, gpt_seed)
            self.assertEqual(info_gpt['format'], 'gpt')
            self.assertEqual(info_gpt['partition_offset'], expected_off)
            self.assertEqual(info_gpt['partition_bytes'], len(container))
            self.assertEqual(self._decode_syz_blob(gpt_seed.read_text()), bytes(container))

            # Non-APFS garbage rejected
            bad = tmp_path / 'garbage.img'
            bad.write_bytes(b'\x00' * 4096)
            with self.assertRaises(ValueError):
                pack_seeds.encode_image_seed(bad, tmp_path / 'bad.syz')

            # Oversized container rejected
            with self.assertRaises(ValueError):
                pack_seeds.encode_image_seed(raw_img, tmp_path / 'big.syz', max_bytes=4096)


class CrashRunnerInputSafetyTest(unittest.TestCase):
    def test_input_does_not_collide_with_scratch_or_results(self):
        for name in ('working.raw', 'results/guest.json'):
            with self.subTest(name=name):
                self._check_input_is_preserved(name)

    def _check_input_is_preserved(self, name):
        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / 'work'
            src_img = work_dir / name
            src_img.parent.mkdir(parents=True)
            container = bytearray(8192)
            container[32:36] = b'NXSB'
            container[4096:4112] = b'CALLER-INPUT-IMG'
            src_img.write_bytes(container)
            orig_bytes = src_img.read_bytes()

            # Stub bin directory so modprobe succeeds, cp succeeds, and losetup fails cleanly
            stub_bin = Path(tmp) / 'stub-bin'
            stub_bin.mkdir()
            for name, body in (
                ('modprobe', '#!/bin/sh\nexit 0\n'),
                ('cp', '#!/bin/sh\n# accept --sparse=always src dst\nwhile [ "$#" -gt 2 ]; do shift; done\n/bin/cp "$1" "$2"\n'),
                ('losetup', '#!/bin/sh\necho stub-losetup-stop >&2\nexit 1\n'),
            ):
                p = stub_bin / name
                p.write_text(body)
                p.chmod(0o755)

            env = os.environ.copy()
            env['PATH'] = f'{stub_bin}:{env.get("PATH", "")}'
            proc = subprocess.run(
                [
                    sys.executable,
                    str(HARDENING_DIR / 'dm-log-writes-crash.py'),
                    '--work-dir', str(work_dir),
                    '--image', str(src_img),
                    '--no-apfuse',
                ],
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue(src_img.is_file())
            self.assertEqual(src_img.read_bytes(), orig_bytes)
            self.assertEqual(len(list(work_dir.glob('results-*/guest.json'))), 1)
            # Run-owned scratch directory must be cleaned up
            leftover = [p for p in work_dir.iterdir() if p.name.startswith('run-')]
            self.assertEqual(leftover, [])

    def test_passphrase_fd_and_new_options_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            work_dir = tmp_path / 'work'
            src_img = tmp_path / 'enc.raw'
            container = bytearray(8192)
            container[32:36] = b'NXSB'
            src_img.write_bytes(container)

            pass_file = tmp_path / 'pass.txt'
            pass_file.write_text('secret-test-passphrase')

            # Missing passphrase file rejected early
            proc_missing = subprocess.run(
                [
                    sys.executable,
                    str(HARDENING_DIR / 'dm-log-writes-crash.py'),
                    '--work-dir', str(work_dir),
                    '--image', str(src_img),
                    '--no-apfuse',
                    '--passphrase-file', str(tmp_path / 'no-such-pass'),
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            self.assertNotEqual(proc_missing.returncode, 0)
            self.assertIn('Missing passphrase file', proc_missing.stdout)

            # Stub mount.apfs verifies it receives an open readable --passphrase-fd
            # carrying the secret while keeping the secret off argv.
            stub_bin = tmp_path / 'stub-bin'
            stub_bin.mkdir()
            captured = tmp_path / 'captured.txt'
            for name, body in (
                ('modprobe', '#!/bin/sh\nexit 0\n'),
                ('cp', '#!/bin/sh\nwhile [ "$#" -gt 2 ]; do shift; done\n/bin/cp "$1" "$2"\n'),
                ('losetup', '#!/bin/sh\nif [ "$1" = "-d" ]; then exit 0; fi\necho /dev/loop99\n'),
                ('mount.apfs', (
                    f'#!/usr/bin/env python3\n'
                    f'import os, sys\n'
                    f'argv = sys.argv[1:]\n'
                    f'idx = argv.index("--passphrase-fd")\n'
                    f'fd = int(argv[idx + 1])\n'
                    f'secret = os.read(fd, 128).decode()\n'
                    f'with open({str(captured)!r}, "w") as fh:\n'
                    f'    fh.write(repr(argv) + "\\n" + secret)\n'
                    f'sys.exit(1)\n'
                )),
            ):
                p = stub_bin / name
                p.write_text(body)
                p.chmod(0o755)

            env = os.environ.copy()
            env['PATH'] = f'{stub_bin}:{env.get("PATH", "")}'
            proc = subprocess.run(
                [
                    sys.executable,
                    str(HARDENING_DIR / 'dm-log-writes-crash.py'),
                    '--work-dir', str(work_dir),
                    '--image', str(src_img),
                    '--no-apfuse',
                    '--mount-apfs', str(stub_bin / 'mount.apfs'),
                    '--passphrase-file', str(pass_file),
                    '--vol', '1',
                    '--rw-mount-opts', 'rw,experiment',
                    '--verify-rw-remount',
                ],
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue(captured.is_file())
            argv_line, secret_line = captured.read_text().splitlines()
            self.assertNotIn('secret-test-passphrase', argv_line)
            self.assertIn('ro,volume=1', argv_line)
            self.assertEqual(secret_line, 'secret-test-passphrase')

            reports = list(work_dir.glob('results-*/guest.json'))
            self.assertEqual(len(reports), 1)
            report = json.loads(reports[0].read_text())
            self.assertTrue(report['encrypted'])
            self.assertTrue(report['verify_rw_remount'])
            self.assertEqual(report['rw_mount_opts'], 'rw,experiment')
            self.assertEqual(report['apfsck_flags'], ['-uw'])

    def test_failed_teardown_fails_the_run(self):
        # Stubs take the run as far as the dm-log-writes mapper, fail the writable
        # mount, then refuse to remove the mapper: the run must report it and fail.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            work_dir = tmp_path / 'work'
            src_img = tmp_path / 'plain.raw'
            container = bytearray(8192)
            container[32:36] = b'NXSB'
            src_img.write_bytes(container)

            stub_bin = tmp_path / 'stub-bin'
            stub_bin.mkdir()
            for name, body in (
                ('modprobe', '#!/bin/sh\nexit 0\n'),
                ('cp', '#!/bin/sh\nwhile [ "$#" -gt 2 ]; do shift; done\n/bin/cp "$1" "$2"\n'),
                ('losetup', '#!/bin/sh\nif [ "$1" = "-d" ]; then exit 0; fi\necho /dev/loop99\n'),
                ('blockdev', '#!/bin/sh\necho 16\n'),
                ('mount', '#!/bin/sh\ncase "$*" in *rw,*) exit 32;; esac\nexit 0\n'),
                ('umount', '#!/bin/sh\nexit 0\n'),
                ('dmsetup', '#!/bin/sh\nif [ "$1" = "remove" ]; then exit 1; fi\nexit 0\n'),
            ):
                p = stub_bin / name
                p.write_text(body)
                p.chmod(0o755)

            env = os.environ.copy()
            env['PATH'] = f'{stub_bin}:{env.get("PATH", "")}'
            proc = subprocess.run(
                [
                    sys.executable,
                    str(HARDENING_DIR / 'dm-log-writes-crash.py'),
                    '--work-dir', str(work_dir),
                    '--image', str(src_img),
                    '--no-apfuse',
                    '--log-size-mib', '1',
                ],
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn('CLEANUP LEFT BEHIND', proc.stdout)
            reports = list(work_dir.glob('results-*/guest.json'))
            self.assertEqual(len(reports), 1)
            report = json.loads(reports[0].read_text())
            self.assertEqual(report['status'], 'fail')
            self.assertEqual(len(report['cleanup_leftovers']), 1)
            self.assertTrue(report['cleanup_leftovers'][0].startswith('/dev/mapper/apfs-crash-'))
            self.assertEqual([p for p in work_dir.iterdir() if p.name.startswith('run-')], [])


class CgroupWritebackHardeningTest(unittest.TestCase):
    def test_io_stat_parsing_deltas_and_accounting_checks(self):
        cgwb = _load_cgwb()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in (
                ('root', '253:0 rbytes=4096 wbytes=9437184 rios=1 wios=128 dbytes=0 dios=0\n'),
                ('tenant', '253:0 rbytes=4096 wbytes=9437184 rios=1 wios=128 dbytes=0 dios=0\n'),
                ('slow', '253:0 rbytes=4096 wbytes=8388608 rios=1 wios=100 dbytes=0 dios=0\n'),
                ('fast', '253:0 rbytes=0 wbytes=0 rios=0 wios=0 dbytes=0 dios=0\n'),
                ('commit', '253:0 rbytes=0 wbytes=1048576 rios=0 wios=28 dbytes=0 dios=0\n'),
            ):
                d = root / name
                d.mkdir()
                (d / 'io.stat').write_text(text)

            groups = {n: root / n for n in ('root', 'tenant', 'slow', 'fast', 'commit')}
            zero = {n: {k: 0 for k in cgwb.STAT_KEYS} for n in groups}
            snap = cgwb.snapshot_io(groups, '253:0')
            delta = cgwb.io_deltas(zero, snap)

            self.assertEqual(delta['slow']['wbytes'], 8388608)
            self.assertEqual(delta['commit']['wios'], 28)
            self.assertEqual(
                cgwb.check_data_charge(delta, 'slow', 8388608, ('fast', 'commit')),
                [],
            )
            self.assertEqual(cgwb.check_hierarchy(delta), [])

            # Misattributed bytes into sibling 'fast' must fail.
            bad = {k: dict(v) for k, v in delta.items()}
            bad['fast']['wbytes'] = 4096
            errs = cgwb.check_data_charge(bad, 'slow', 8388608, ('fast', 'commit'))
            self.assertTrue(any('fast received 4096' in e for e in errs))
            hier_errs = cgwb.check_hierarchy(bad)
            self.assertTrue(any('tenant wbytes' in e for e in hier_errs))

            # Kernel finding scanner catches KASAN/lockdep/Oops/non-OOM traces
            # and ignores expected OOM-killer dump_header Call trace lines.
            self.assertEqual(cgwb.kernel_findings(['apfs: mounted rw', 'ext4: clean']), [])
            oom_block = [
                'python3 invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL)',
                'Call trace:',
                ' dump_header+0x48/0x120',
                ' oom_kill_process+0x164/0x2b8',
                'Memory cgroup stats for /apfs-cgwb/tenant/slow:',
                'Killed process 1234 (python3)',
            ]
            self.assertEqual(cgwb.kernel_findings(oom_block), [])
            findings = cgwb.kernel_findings([
                'apfs: mounted',
                'BUG: KASAN: slab-out-of-bounds in apfs_writepages',
                'WARNING: possible circular locking dependency detected',
                'Call trace:',
            ])
            self.assertEqual(len(findings), 3)

    def test_apfuse_cli_flag_order_and_passphrase_fd_handling(self):
        # Verify offline invokes `apfuse verify [--password_file=...] <img>`
        # and `apfuse space --check-allocation [--password_file=...] <img>`
        # (subcommand first, no invalid --volume on container-level commands).
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            work_dir = tmp_path / 'work'
            src_img = tmp_path / 'enc.raw'
            container = bytearray(8192)
            container[32:36] = b'NXSB'
            src_img.write_bytes(container)
            pass_file = tmp_path / 'pass.txt'
            pass_file.write_text('cgwb-secret-passphrase\n')

            apfuse_log = tmp_path / 'apfuse.log'
            stub_bin = tmp_path / 'stub-bin'
            stub_bin.mkdir()
            for name, body in (
                ('apfuse', (
                    f'#!/usr/bin/env python3\n'
                    f'import sys\n'
                    f'with open({str(apfuse_log)!r}, "a") as fh:\n'
                    f'    fh.write(" ".join(sys.argv[1:]) + "\\n")\n'
                    f'sys.exit(0)\n'
                )),
                ('mount.apfs', '#!/bin/sh\nexit 0\n'),
                ('modprobe', '#!/bin/sh\nexit 0\n'),
                ('losetup', '#!/bin/sh\nif [ "$1" = "-d" ]; then exit 0; fi\necho /dev/loop98\n'),
                ('blockdev', '#!/bin/sh\necho 16\n'),
                ('dmsetup', '#!/bin/sh\nif [ "$1" = "create" ]; then exit 1; fi\nexit 0\n'),
            ):
                p = stub_bin / name
                p.write_text(body)
                p.chmod(0o755)

            env = os.environ.copy()
            env['PATH'] = f'{stub_bin}:{env.get("PATH", "")}'
            proc = subprocess.run(
                [
                    sys.executable,
                    str(HARDENING_DIR / 'cgroup-writeback-hardening.py'),
                    '--work-dir', str(work_dir),
                    '--image', str(src_img),
                    '--apfuse', str(stub_bin / 'apfuse'),
                    '--mount-apfs', str(stub_bin / 'mount.apfs'),
                    '--passphrase-file', str(pass_file),
                    '--vol', '1',
                ],
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn('cgwb-secret-passphrase', proc.stdout)
            if apfuse_log.is_file():
                lines = apfuse_log.read_text().splitlines()
                self.assertGreaterEqual(len(lines), 2)
                self.assertTrue(lines[0].startswith('verify --password_file='))
                self.assertNotIn('--volume=', lines[0])
                self.assertTrue(lines[1].startswith('space --check-allocation --password_file='))
                self.assertNotIn('--volume=', lines[1])

    def test_reload_dm_propagates_resume_failure_and_reload_failure(self):
        cgwb = _load_cgwb()
        calls = []

        def make_fake(fail_subcmd):
            def fake_run(cmd, check=True, **_kwargs):
                calls.append((list(cmd), check))
                rc = 1 if len(cmd) > 1 and cmd[1] == fail_subcmd else 0
                if check and rc != 0:
                    raise RuntimeError(f'failed {cmd}')
                return subprocess.CompletedProcess(cmd, rc, stdout='', stderr='')
            return fake_run

        # suspend + reload succeed, resume fails -> must raise RuntimeError
        with self.assertRaises(RuntimeError):
            cgwb.reload_dm_device('apfs-test', '0 16 error', make_fake('resume'))
        self.assertEqual([c[0][1] for c in calls], ['suspend', 'reload', 'resume'])
        self.assertTrue(calls[2][1])

        # reload fails -> best-effort resume attempted, original reload error propagates
        calls.clear()
        with self.assertRaises(RuntimeError) as ctx:
            cgwb.reload_dm_device('apfs-test', '0 16 error', make_fake('reload'))
        self.assertIn('reload', str(ctx.exception))
        self.assertEqual([c[0][1] for c in calls], ['suspend', 'reload', 'resume'])
        self.assertFalse(calls[2][1])

    def test_module_option_refuses_preloaded_apfs_module(self):
        cgwb = _load_cgwb()
        calls = []

        def fake_run(cmd, check=True, **_kwargs):
            calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_ko = tmp_path / 'apfs.ko'
            fake_ko.write_bytes(b'ELF-fake-kmod')
            loaded_dir = tmp_path / 'sys-apfs'
            loaded_dir.mkdir()

            with self.assertRaises(RuntimeError) as ctx:
                cgwb.load_apfs_module(str(fake_ko), fake_run, sys_module_dir=loaded_dir)
            self.assertIn('unload the existing apfs module', str(ctx.exception))
            self.assertEqual(calls, [])

            # When no module is loaded, --module inserts it and marks ownership.
            loaded_dir.rmdir()
            owned, digest = cgwb.load_apfs_module(str(fake_ko), fake_run, sys_module_dir=loaded_dir)
            self.assertTrue(owned)
            self.assertEqual(len(digest), 64)
            self.assertEqual(calls, [['insmod', fake_ko.resolve()]])

    def test_fault_fd_closes_and_cleanup_resumes_before_unmount_on_resume_error(self):
        cgwb = _load_cgwb()
        events = []
        resume_attempts = 0
        leftovers = []

        with tempfile.TemporaryDirectory() as tmp:
            probe_file = Path(tmp) / 'victim.bin'
            probe_file.write_bytes(b'x' * 4096)
            fd = os.open(probe_file, os.O_RDWR)

            def fake_run(cmd, check=True, **_kwargs):
                nonlocal resume_attempts
                label = cmd[0] if cmd[0] != 'dmsetup' else f'dmsetup-{cmd[1]}'
                events.append(label)
                if label == 'dmsetup-resume':
                    resume_attempts += 1
                    if resume_attempts == 1:
                        if check:
                            raise RuntimeError('transient resume failure')
                        return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='')
                if label == 'umount':
                    # Descriptor must already be closed before unmount runs.
                    with self.assertRaises(OSError) as fd_ctx:
                        os.fstat(fd)
                    self.assertEqual(fd_ctx.exception.errno, errno.EBADF)
                return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

            reload_fn = lambda table: cgwb.reload_dm_device('apfs-test', table, fake_run)
            with self.assertRaises(RuntimeError):
                cgwb.run_dm_fault_on_fd(fd, os.fsync, reload_fn, '0 16 error', '0 16 linear /dev/loop0 0')

            # Outer cleanup must retry resume BEFORE umount, then remove.
            cgwb.cleanup_mount_and_mapper(True, True, Path(tmp) / 'mp', 'apfs-test', fake_run, leftovers)
            self.assertEqual(leftovers, [])
            self.assertEqual(
                events,
                ['dmsetup-suspend', 'dmsetup-reload', 'dmsetup-resume',
                 'dmsetup-resume', 'umount', 'dmsetup-remove'],
            )

            # A failure while restoring the linear table must also close the fd.
            fd2 = os.open(probe_file, os.O_RDONLY)
            calls2 = []
            def fail_restore(cmd, check=True, **_kwargs):
                calls2.append(cmd)
                if cmd[:2] == ['dmsetup', 'reload'] and 'linear' in str(cmd[-1]):
                    if check:
                        raise RuntimeError('restore linear failed')
                    return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='')
                return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

            reload_fn2 = lambda table: cgwb.reload_dm_device('apfs-test', table, fail_restore)
            with self.assertRaises(RuntimeError):
                cgwb.run_dm_fault_on_fd(
                    fd2, lambda f: os.pread(f, 4096, 0),
                    reload_fn2, '0 16 error', '0 16 linear /dev/loop0 0')
            with self.assertRaises(OSError) as fd2_ctx:
                os.fstat(fd2)
            self.assertEqual(fd2_ctx.exception.errno, errno.EBADF)


if __name__ == '__main__':
    unittest.main()
