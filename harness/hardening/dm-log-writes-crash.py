#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Linux dm-log-writes pre-flush crash-mutation and 512B sector-tear runner."""
import argparse
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import traceback

from log_mutations import (
    LOG_DISCARD_FLAG,
    LOG_FLUSH_FLAG,
    LOG_FUA_FLAG,
    LOG_MARK_FLAG,
    apply_entries,
    copy_entry_ranges,
    double_omission_variants,
    find_apfs_partition_range,
    overlapping_write_pairs,
    parse_log,
    post_flush_write_loss_variants,
    public_entries,
    sector_tear_variants,
    single_write_variants,
    tail_subset_variants,
    trace_fingerprint,
)
from tree_manifest import manifest

KERNEL_FINDING_PATTERNS = (
    'bug: kasan',
    'kasan: invalid-access',
    'possible circular locking dependency',
    'inconsistent lock state',
    'bad unlock balance detected',
    'held lock freed',
    'suspicious rcu usage',
    'blocked for more than',
    'unable to handle kernel paging request',
    'kernel bug at',
    'internal error: oops',
    'kernel panic - not syncing',
    'call trace:',
    'cut here',
)


def kernel_findings(lines):
    return [line for line in lines
            if any(pat in line.lower() for pat in KERNEL_FINDING_PATTERNS)]


def sha256_file(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def fsync_path(path):
    with Path(path).open('rb') as stream:
        os.fsync(stream.fileno())


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_file_range(fd, offset, length):
    fn = ctypes.CDLL(None, use_errno=True).sync_file_range
    fn.argtypes = (ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong, ctypes.c_uint)
    fn.restype = ctypes.c_int
    if fn(fd, offset, length, 1 | 2 | 4):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def compress(src, dst):
    with Path(src).open('rb') as src_fh, gzip.open(dst, 'wb', compresslevel=1) as dst_fh:
        shutil.copyfileobj(src_fh, dst_fh)


def resolve_binary(explicit, fallback_name):
    if explicit:
        path = Path(explicit).resolve()
        if not path.is_file():
            raise RuntimeError(f'Missing binary: {path}')
        return path
    found = shutil.which(fallback_name)
    return Path(found).resolve() if found else None


def main():
    ap = argparse.ArgumentParser(
        description='Run dm-log-writes crash-consistency and 512B sector-tear campaigns.'
    )
    ap.add_argument('--work-dir', required=True,
                    help='Disposable working directory for baseline, replay, and results.')
    ap.add_argument('--image', required=True,
                    help='Disposable raw APFS container or GPT-wrapped APFS image (regular file).')
    ap.add_argument('--module',
                    help='Path to apfs.ko to insmod (reloads if apfs is already loaded). '
                         'If omitted, uses an already-loaded module or modprobe apfs.')
    ap.add_argument('--mount-apfs',
                    help='Path to mount.apfs helper (required with --passphrase-file or '
                         '--sibling-passphrase-file; defaults to mount.apfs on PATH).')
    ap.add_argument('--passphrase-file',
                    help='Passphrase file for an encrypted target volume (passed via '
                         'mount.apfs --passphrase-fd and apfuse --password_file).')
    ap.add_argument('--sibling-passphrase-file',
                    help='Optional passphrase file for an encrypted --sibling-vol.')
    ap.add_argument('--rw-mount-opts', default='rw,experiment',
                    help='Mount options for writable mounts (default: rw,experiment).')
    ap.add_argument('--apfuse',
                    help='Path to apfuse binary (defaults to apfuse on PATH).')
    ap.add_argument('--no-apfuse', action='store_true',
                    help='Skip apfuse verify/space checks (only if apfuse is unavailable).')
    ap.add_argument('--apfsck',
                    help='Optional path to independent apfsck binary.')
    ap.add_argument('--apfsck-flags', default='-uw',
                    help='Flags passed to --apfsck on crashed states (default: -uw; pass "" for none).')
    ap.add_argument('--apfsck-clean-flags', default='-cuw',
                    help='Flags passed to --apfsck after clean RW-remount unmount (default: -cuw).')
    ap.add_argument('--verify-rw-remount', action='store_true',
                    help='After RO verification passes on a non-contract-violation state, '
                         'mount a transient dm-snapshot RW, write+fsync a probe file, '
                         're-run offline verifiers, and verify RO read-back.')
    ap.add_argument('--rw-cow-mib', type=int, default=32,
                    help='Sparse COW backing size in MiB for --verify-rw-remount (default: 32).')
    ap.add_argument('--vol', type=int, default=0,
                    help='APFS volume slot under test (default: 0).')
    ap.add_argument('--sibling-vol', type=int, default=None,
                    help='Optional sibling volume slot checked for non-interference.')
    ap.add_argument('--seed-dir', default='seed',
                    help='Subdirectory verified untouched if present on baseline (default: seed).')
    ap.add_argument('--workload', choices=('create', 'rewrite-writeback', 'metadata'),
                    default='create')
    ap.add_argument(
        '--campaigns',
        default='prefixes,selected,single-write,sector-tears,tail-subsets,double-omissions,post-flush-lies',
    )
    ap.add_argument('--max-double-omissions', type=int, default=200)
    ap.add_argument('--log-size-mib', type=int, default=128)
    args = ap.parse_args()

    base = Path(args.work_dir).resolve()
    if base in (Path('/'), Path('/mnt'), Path('/dev'), Path('/var'), Path('/tmp')):
        raise RuntimeError(f'Refusing top-level work directory: {base}')
    base.mkdir(parents=True, exist_ok=True)

    src_image = Path(args.image)
    if not src_image.is_file() or src_image.is_symlink():
        raise RuntimeError(f'Missing regular image file: {src_image}')
    src_image = src_image.resolve()
    _, _, image_kind = find_apfs_partition_range(src_image, allow_raw=True)
    is_gpt = (image_kind == 'gpt')

    pass_file = Path(args.passphrase_file).resolve() if args.passphrase_file else None
    if pass_file is not None and not pass_file.is_file():
        raise RuntimeError(f'Missing passphrase file: {pass_file}')
    sib_pass_file = (Path(args.sibling_passphrase_file).resolve()
                     if args.sibling_passphrase_file else None)
    if sib_pass_file is not None and not sib_pass_file.is_file():
        raise RuntimeError(f'Missing sibling passphrase file: {sib_pass_file}')
    mount_apfs_bin = resolve_binary(args.mount_apfs, 'mount.apfs') if (
        args.mount_apfs or pass_file or sib_pass_file
    ) else None
    if (pass_file or sib_pass_file) and mount_apfs_bin is None:
        raise RuntimeError('mount.apfs not found; pass --mount-apfs PATH for encrypted volumes')

    apfuse_bin = None if args.no_apfuse else resolve_binary(args.apfuse, 'apfuse')
    if not args.no_apfuse and apfuse_bin is None:
        raise RuntimeError('apfuse not found; pass --apfuse PATH or --no-apfuse')
    apfuse_pass_file = pass_file or sib_pass_file
    apfsck_bin = resolve_binary(args.apfsck, 'apfsck') if args.apfsck else None
    apfsck_flags = shlex.split(args.apfsck_flags) if args.apfsck_flags else []
    apfsck_clean_flags = shlex.split(args.apfsck_clean_flags) if args.apfsck_clean_flags else []
    apfs_ko = Path(args.module).resolve() if args.module else None
    if apfs_ko is not None and not apfs_ko.is_file():
        raise RuntimeError(f'Missing module: {apfs_ko}')

    out = Path(tempfile.mkdtemp(prefix='results-', dir=base))
    print(f'Results: {out}', flush=True)
    scratch = Path(tempfile.mkdtemp(prefix=f'run-{os.getpid()}-', dir=base))
    working = scratch / 'working.raw'
    baseline = scratch / 'replay-baseline.raw'
    cand = scratch / 'replay-cand.raw'
    log_path = scratch / 'writes.raw'
    cow_path = scratch / 'rw-cow.raw'

    mp = scratch / 'mnt-main'
    mp.mkdir(mode=0o755)
    mp_sib = scratch / 'mnt-sib'
    mp_sib.mkdir(mode=0o755)

    loops = []
    mounted = False
    mounted_sib = False
    mapped = False
    rw_mapped = False
    mapper = f'apfs-crash-{os.getpid()}'
    rw_mapper = f'apfs-crash-rw-{os.getpid()}'
    campaigns = [c.strip() for c in args.campaigns.split(',') if c.strip()]

    result = {
        'status': 'running',
        'workload': args.workload,
        'campaigns': campaigns,
        'image_kind': image_kind,
        'volume_slot': args.vol,
        'sibling_volume_slot': args.sibling_vol,
        'encrypted': pass_file is not None,
        'rw_mount_opts': args.rw_mount_opts,
        'verify_rw_remount': bool(args.verify_rw_remount),
        'apfsck_flags': apfsck_flags,
        'kernel': os.uname().release,
        'page_size': os.sysconf('SC_PAGE_SIZE'),
        'module_sha256': sha256_file(apfs_ko) if apfs_ko else None,
        'cuts': [],
        'mutations': [],
    }

    def run(cmd, check=True, pass_fds=()):
        proc = subprocess.run([str(x) for x in cmd], text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              pass_fds=pass_fds)
        with (out / 'commands.log').open('a') as log_fh:
            log_fh.write(f'{cmd!r}\nEXIT {proc.returncode}\n{proc.stdout}\n')
        if check and proc.returncode:
            raise RuntimeError(f'{cmd!r} failed ({proc.returncode}): {proc.stdout[-2000:]}')
        return proc

    def loop_for(path, partition=False):
        dev = run(['losetup', '--find', '--show',
                   *(['--partscan'] if partition else []), path]).stdout.strip()
        loops.append(dev)
        if not partition:
            return dev
        run(['udevadm', 'settle'])
        tree = json.loads(run(['lsblk', '--tree', '-J', '-o', 'PATH,PARTTYPE', dev]).stdout)
        parts = [c['path'] for c in tree['blockdevices'][0].get('children', [])
                 if (c.get('parttype') or '').lower() == '7c3457ef-0000-11aa-aa11-00306543ecac']
        if len(parts) != 1:
            raise RuntimeError(f'Expected 1 APFS partition on {dev}, got {parts}')
        return parts[0]

    def mount_vol(dev, vol, target, opts, pf=None, check=False):
        nonlocal mounted, mounted_sib
        if pf is not None:
            fd = os.open(pf, os.O_RDONLY)
            try:
                proc = run([mount_apfs_bin, dev, target, '-o', f'{opts},volume={vol}',
                            '--passphrase-fd', str(fd)], check=check, pass_fds=(fd,))
            finally:
                os.close(fd)
        else:
            proc = run(['mount', '-t', 'apfs', '-o', f'{opts},vol={vol}', dev, target],
                       check=check)
        if proc.returncode == 0:
            if target == mp:
                mounted = True
            else:
                mounted_sib = True
        return proc

    def mount_ro(dev, vol, target, pf=None):
        return mount_vol(dev, vol, target, 'ro', pf=pf, check=False)

    def unmount_one(target):
        nonlocal mounted, mounted_sib
        run(['umount', target])
        if target == mp:
            mounted = False
        else:
            mounted_sib = False

    seed_v0 = None
    baseline_v0 = None
    seed_v1 = None
    baseline_v1 = None
    cand_sectors = None
    cow_dev = None

    def check_offline(dev, clean=False):
        row = {}
        if apfsck_bin is not None:
            ck_flags = apfsck_clean_flags if clean else apfsck_flags
            ck = run([apfsck_bin, *ck_flags, dev], check=False)
            row['apfsck_exit'] = ck.returncode
            if ck.returncode != 0:
                row['apfsck_output'] = ck.stdout[-1500:]
        else:
            row['apfsck_exit'] = None

        if apfuse_bin is not None:
            pw_flag = [f'--password_file={apfuse_pass_file}'] if apfuse_pass_file else []
            af_v = run([apfuse_bin, 'verify', *pw_flag, dev], check=False)
            af_s = run([apfuse_bin, 'space', '--check-allocation', *pw_flag, dev], check=False)
            row['apfuse_verify_exit'] = af_v.returncode
            row['apfuse_space_exit'] = af_s.returncode
            if af_v.returncode != 0:
                row['apfuse_verify_out'] = af_v.stdout[-1500:]
            if af_s.returncode != 0:
                row['apfuse_space_out'] = af_s.stdout[-1500:]
        else:
            row['apfuse_verify_exit'] = None
            row['apfuse_space_exit'] = None
        return row

    def check_target_tree(root, required_files):
        if seed_v0 is not None:
            seed_ok = (manifest(root / args.seed_dir) == seed_v0)
        elif baseline_v0 is not None:
            current = manifest(root)
            seed_ok = all(current.get(k) == v for k, v in baseline_v0.items())
        else:
            seed_ok = True
        durable = {}
        for fname, expected in required_files.items():
            fp = root / fname
            actual = sha256_file(fp) if fp.is_file() else None
            durable[fname] = (actual == expected)
        return seed_ok, durable

    def check_sibling_ro(dev):
        res = {}
        m1 = mount_ro(dev, vol=args.sibling_vol, target=mp_sib, pf=sib_pass_file)
        res['sibling_mount_exit'] = m1.returncode
        if m1.returncode == 0:
            try:
                if seed_v1 is not None:
                    res['sibling_seed_preserved'] = (
                        manifest(mp_sib / args.seed_dir) == seed_v1
                    )
                elif baseline_v1 is not None:
                    res['sibling_seed_preserved'] = (manifest(mp_sib) == baseline_v1)
                else:
                    res['sibling_seed_preserved'] = True
            except OSError as exc:
                res['sibling_read_error'] = {'errno': exc.errno, 'message': str(exc)}
            finally:
                unmount_one(mp_sib)
        return res

    def verify_rw_remount(dev, required_files, expect_sibling=False):
        nonlocal mounted, mounted_sib, rw_mapped
        rw = {}
        probe_name = 'crash-recovery-probe'
        probe_data = b'APFS-CRASH-RECOVERY-PROBE-' * 640  # 16640 bytes
        probe_sha = hashlib.sha256(probe_data).hexdigest()
        dmesg_before = run(['dmesg'], check=False).stdout.splitlines()
        run(['dmsetup', 'create', rw_mapper, '--table',
             f'0 {cand_sectors} snapshot {dev} {cow_dev} N 8'])
        rw_mapped = True
        snap_dev = f'/dev/mapper/{rw_mapper}'
        try:
            m_rw = mount_vol(snap_dev, vol=args.vol, target=mp,
                             opts=args.rw_mount_opts, pf=pass_file, check=False)
            rw['rw_mount_exit'] = m_rw.returncode
            if m_rw.returncode == 0:
                try:
                    seed_ok, durable = check_target_tree(mp, required_files)
                    rw['rw_pre_seed_preserved'] = seed_ok
                    rw['rw_pre_durable_files'] = durable
                    probe_path = mp / probe_name
                    with probe_path.open('wb') as stream:
                        stream.write(probe_data)
                        stream.flush()
                        os.fsync(stream.fileno())
                    fsync_dir(mp)
                    rw['rw_write_ok'] = True
                except OSError as exc:
                    rw['rw_write_ok'] = False
                    rw['rw_write_error'] = {'errno': exc.errno, 'message': str(exc)}
                finally:
                    unmount_one(mp)
            if rw.get('rw_write_ok'):
                off = check_offline(snap_dev, clean=True)
                rw['rw_apfsck_exit'] = off['apfsck_exit']
                rw['rw_apfuse_verify_exit'] = off['apfuse_verify_exit']
                rw['rw_apfuse_space_exit'] = off['apfuse_space_exit']
                for k in ('apfsck_output', 'apfuse_verify_out', 'apfuse_space_out'):
                    if k in off:
                        rw[f'rw_{k}'] = off[k]
                m_ro = mount_ro(snap_dev, vol=args.vol, target=mp, pf=pass_file)
                rw['rw_post_ro_mount_exit'] = m_ro.returncode
                if m_ro.returncode == 0:
                    try:
                        req_plus = dict(required_files)
                        req_plus[probe_name] = probe_sha
                        seed_ok, durable = check_target_tree(mp, req_plus)
                        rw['rw_post_seed_preserved'] = seed_ok
                        rw['rw_post_durable_files'] = durable
                    except OSError as exc:
                        rw['rw_post_read_error'] = {'errno': exc.errno, 'message': str(exc)}
                    finally:
                        unmount_one(mp)
                if expect_sibling and args.sibling_vol is not None:
                    sib = check_sibling_ro(snap_dev)
                    rw['rw_sibling_mount_exit'] = sib.get('sibling_mount_exit')
                    rw['rw_sibling_seed_preserved'] = sib.get('sibling_seed_preserved')
        finally:
            # Clear a flag only once its teardown succeeded, so the outer cleanup
            # retries anything left behind.
            if mounted and run(['umount', mp], check=False).returncode == 0:
                mounted = False
            if mounted_sib and run(['umount', mp_sib], check=False).returncode == 0:
                mounted_sib = False
            if rw_mapped and run(['dmsetup', 'remove', '--retry', rw_mapper],
                                 check=False).returncode == 0:
                rw_mapped = False
        if mounted or mounted_sib or rw_mapped:
            # The next row would collide with the leftover mount or mapper: stop the run.
            raise RuntimeError(f'RW snapshot teardown failed: mounted={mounted} '
                               f'mounted_sib={mounted_sib} rw_mapped={rw_mapped}')
        dmesg_after = run(['dmesg'], check=False).stdout.splitlines()
        rw['rw_kernel_findings'] = kernel_findings(dmesg_after[len(dmesg_before):])
        rw_ok = (
            rw.get('rw_mount_exit') == 0
            and rw.get('rw_pre_seed_preserved') is True
            and all(rw.get('rw_pre_durable_files', {}).values())
            and rw.get('rw_write_ok') is True
            and rw.get('rw_apfsck_exit') in (None, 0)
            and rw.get('rw_apfuse_verify_exit') in (None, 0)
            and rw.get('rw_apfuse_space_exit') in (None, 0)
            and rw.get('rw_post_ro_mount_exit') == 0
            and rw.get('rw_post_seed_preserved') is True
            and all(rw.get('rw_post_durable_files', {}).values())
            and (
                not (expect_sibling and args.sibling_vol is not None)
                or (rw.get('rw_sibling_mount_exit') == 0
                    and rw.get('rw_sibling_seed_preserved') is True)
            )
            and not rw['rw_kernel_findings']
        )
        rw['rw_status'] = 'pass' if rw_ok else 'fail'
        return rw

    def verify_state(dev, required_files, expect_sibling=False, contract_violation=False):
        row = check_offline(dev)

        dmesg_before = run(['dmesg'], check=False).stdout.splitlines()
        m0 = mount_ro(dev, vol=args.vol, target=mp, pf=pass_file)
        row['mount_exit'] = m0.returncode
        if m0.returncode == 0:
            try:
                seed_ok, durable = check_target_tree(mp, required_files)
                row['seed_preserved'] = seed_ok
                row['durable_files'] = durable
            except OSError as exc:
                row['read_error'] = {'errno': exc.errno, 'message': str(exc)}
            finally:
                unmount_one(mp)
        if expect_sibling and args.sibling_vol is not None:
            row.update(check_sibling_ro(dev))

        dmesg_after = run(['dmesg'], check=False).stdout.splitlines()
        new_lines = dmesg_after[len(dmesg_before):]
        row['kernel_findings'] = kernel_findings(new_lines)
        row['apfs_dmesg'] = [line for line in new_lines if 'apfs' in line.lower()][-20:]

        if contract_violation:
            # Containment model: never oops/BUG/KASAN/lockdep; clean reject or clean valid mount.
            row['status'] = 'pass' if not row['kernel_findings'] else 'fail'
        else:
            ro_ok = (
                (row['apfsck_exit'] in (None, 0))
                and (row['apfuse_verify_exit'] in (None, 0))
                and (row['apfuse_space_exit'] in (None, 0))
                and row['mount_exit'] == 0
                and row.get('seed_preserved') is True
                and all(row.get('durable_files', {}).values())
                and (
                    not (expect_sibling and args.sibling_vol is not None)
                    or (row.get('sibling_mount_exit') == 0
                        and row.get('sibling_seed_preserved') is True)
                )
                and not row['kernel_findings']
            )
            if ro_ok and args.verify_rw_remount:
                rw = verify_rw_remount(dev, required_files, expect_sibling=expect_sibling)
                row['rw_remount'] = rw
                row['status'] = 'pass' if rw['rw_status'] == 'pass' else 'fail'
            else:
                row['status'] = 'pass' if ro_ok else 'fail'
        return row

    try:
        run(['modprobe', 'dm-log-writes'])
        if apfs_ko is not None:
            if Path('/sys/module/apfs').is_dir():
                run(['rmmod', 'apfs'])
            run(['insmod', apfs_ko])
        elif not Path('/sys/module/apfs').is_dir():
            run(['modprobe', 'apfs'])

        run(['cp', '--reflink=auto', '--sparse=always', src_image, working])
        run(['cp', '--reflink=auto', '--sparse=always', src_image, baseline])
        device = loop_for(working, partition=is_gpt)

        # Baseline read check on target volume (and optional sibling volume).
        if mount_ro(device, vol=args.vol, target=mp, pf=pass_file).returncode != 0:
            raise RuntimeError(f'Baseline vol={args.vol} mount failed')
        if (mp / args.seed_dir).is_dir():
            seed_v0 = manifest(mp / args.seed_dir)
        else:
            baseline_v0 = manifest(mp)
        unmount_one(mp)
        if args.sibling_vol is not None:
            if mount_ro(device, vol=args.sibling_vol, target=mp_sib,
                        pf=sib_pass_file).returncode != 0:
                raise RuntimeError(f'Baseline sibling vol={args.sibling_vol} mount failed')
            if (mp_sib / args.seed_dir).is_dir():
                seed_v1 = manifest(mp_sib / args.seed_dir)
            else:
                baseline_v1 = manifest(mp_sib)
            unmount_one(mp_sib)

        # Record writes through dm-log-writes.
        with log_path.open('wb') as log_fh:
            log_fh.truncate(args.log_size_mib * 1024 * 1024)
        logdev = loop_for(log_path, partition=False)
        sectors = run(['blockdev', '--getsz', device]).stdout.strip()
        run(['dmsetup', 'create', mapper, '--table',
             f'0 {sectors} log-writes {device} {logdev}'])
        mapped = True
        dmdev = f'/dev/mapper/{mapper}'

        mount_vol(dmdev, vol=args.vol, target=mp, opts=args.rw_mount_opts,
                  pf=pass_file, check=True)

        promises = {}
        stage_names = []
        if args.workload == 'metadata':
            root = mp / 'meta-crash'
            root.mkdir()
            t1 = root / 'file-a'
            t1.write_bytes(b'APFS-RS metadata crash stage 1\n' * 128)
            os.chmod(t1, 0o640)
            fsync_path(t1)
            fsync_dir(root)
            fsync_dir(mp)
            run(['dmsetup', 'message', mapper, '0', 'mark', 'fsync-1'])
            stage_names.append('fsync-1')
            promises['meta-crash/file-a'] = sha256_file(t1)

            os.setxattr(t1, 'user.apfs_crash', b'durable-xattr-value-' + b'X' * 256)
            os.link(t1, root / 'file-a-link')
            os.symlink('file-a', root / 'file-a-sym')
            t2 = root / 'file-b'
            t2.write_bytes(b'STAGE2-' * 8192)
            os.rename(t2, root / 'file-b-renamed')
            fsync_path(root / 'file-b-renamed')
            fsync_path(t1)
            fsync_dir(root)
            fsync_dir(mp)
            run(['dmsetup', 'message', mapper, '0', 'mark', 'fsync-2'])
            stage_names.append('fsync-2')
            promises['meta-crash/file-b-renamed'] = sha256_file(root / 'file-b-renamed')
        else:
            stage_names = ['fsync-1', 'fsync-2']
            for idx in (1, 2):
                data = bytes([64 + idx]) * (64 * 1024)
                name = f'fsynced-{idx}'
                with (mp / name).open('wb') as stream:
                    stream.write(data)
                    stream.flush()
                    if idx == 1 or args.workload == 'create':
                        os.fsync(stream.fileno())
                if idx == 1 and args.workload == 'rewrite-writeback':
                    target = mp / 'rewrite-target'
                    target.write_bytes(b'R' * (64 * 1024))
                    fsync_path(target)
                    promises['rewrite-target'] = sha256_file(target)
                elif idx == 2 and args.workload == 'rewrite-writeback':
                    target = mp / 'rewrite-target'
                    with target.open('r+b', buffering=0) as stream:
                        stream.write(b'S' * (64 * 1024))
                        sync_file_range(stream.fileno(), 0, 64 * 1024)
                        run(['dmsetup', 'message', mapper, '0', 'mark', 'rewrite-writeback-1'])
                        stream.seek(0)
                        stream.write(b'T' * (64 * 1024))
                        sync_file_range(stream.fileno(), 0, 64 * 1024)
                        run(['dmsetup', 'message', mapper, '0', 'mark', 'rewrite-writeback-2'])
                    fsync_path(mp / name)
                    promises['rewrite-target-stage2'] = sha256_file(target)
                fsync_dir(mp)
                run(['dmsetup', 'message', mapper, '0', 'mark', f'fsync-{idx}'])
                promises[name] = hashlib.sha256(data).hexdigest()

        unmount_one(mp)
        run(['dmsetup', 'remove', '--retry', mapper])
        mapped = False
        run(['losetup', '-d', logdev])
        loops.remove(logdev)

        parsed = parse_log(log_path)
        entries = parsed['entries']
        count = len(entries)
        marks = {e['mark']: e['index'] + 1 for e in entries if e['mark']}
        if not all(name in marks for name in stage_names):
            raise RuntimeError(f'Missing marks: got {marks}, wanted {stage_names}')

        prev = 0
        ordering = {}
        for name in stage_names:
            mark_end = marks[name]
            seg = entries[prev:mark_end - 1]
            ordering[name] = {
                'writes_before_marker': sum(bool(e['sectors']) for e in seg),
                'flush_count': sum(bool(e['flags'] & LOG_FLUSH_FLAG) for e in seg),
                'fua_count': sum(bool(e['flags'] & LOG_FUA_FLAG) for e in seg),
                'stable_boundaries_before_marker': sum(
                    bool(e['flags'] & (LOG_FLUSH_FLAG | LOG_FUA_FLAG)) for e in seg
                ),
            }
            prev = mark_end
        result['fsync_ordering'] = ordering
        result['log_entries'] = count
        result['sector_size'] = parsed['sector_size']
        result['marks'] = marks
        result['promises'] = promises
        (out / 'log-index.json').write_text(json.dumps(public_entries(entries), indent=2))

        if any(v['writes_before_marker'] == 0 or v['stable_boundaries_before_marker'] == 0
               for v in ordering.values()):
            raise RuntimeError(f'fsync lacks preceding writes or FLUSH/FUA boundary: {ordering}')

        run(['cp', '--reflink=auto', '--sparse=always', baseline, cand])
        base_dev = loop_for(baseline, partition=is_gpt)
        cand_dev = loop_for(cand, partition=is_gpt)
        cand_sectors = run(['blockdev', '--getsz', cand_dev]).stdout.strip()
        if args.verify_rw_remount:
            run(['modprobe', 'dm-snapshot'], check=False)
            with cow_path.open('wb') as cow_fh:
                cow_fh.truncate(args.rw_cow_mib * 1024 * 1024)
            cow_dev = loop_for(cow_path, partition=False)

        def reset_cand():
            copy_entry_ranges(base_dev, cand_dev, parsed, range(count))

        has_sibling = args.sibling_vol is not None

        if 'prefixes' in campaigns:
            selected = {1, count}
            for entry in entries:
                if entry['flags'] & (LOG_FLUSH_FLAG | LOG_FUA_FLAG | LOG_MARK_FLAG):
                    selected.update([max(1, entry['index']), entry['index'] + 1])
            selected.update(max(1, count * k // 8) for k in range(1, 8))
            result['selected_prefixes'] = sorted(selected)
            for prefix_len in sorted(selected):
                reset_cand()
                apply_entries(log_path, cand_dev, parsed, list(range(prefix_len)))
                req = {}
                if prefix_len >= marks['fsync-1']:
                    if args.workload == 'metadata':
                        req['meta-crash/file-a'] = promises['meta-crash/file-a']
                    else:
                        req['fsynced-1'] = promises['fsynced-1']
                if prefix_len >= marks['fsync-2']:
                    if args.workload == 'metadata':
                        req['meta-crash/file-b-renamed'] = promises['meta-crash/file-b-renamed']
                    else:
                        req['fsynced-2'] = promises['fsynced-2']
                        if args.workload == 'rewrite-writeback':
                            req['rewrite-target'] = promises['rewrite-target-stage2']
                row = verify_state(cand_dev, req, expect_sibling=has_sibling)
                row['prefix_entries'] = prefix_len
                row['required_durable_files'] = req
                result['cuts'].append(row)

        durable_prefix = marks['fsync-1']
        boundary = next((e['index'] for e in entries[durable_prefix:]
                         if e['flags'] & (LOG_FLUSH_FLAG | LOG_FUA_FLAG)), None)
        if boundary is None:
            raise RuntimeError('No FLUSH/FUA boundary after fsync-1')
        epoch = [e['index'] for e in entries[durable_prefix:boundary]
                 if e['sectors'] and not (e['flags'] & LOG_DISCARD_FLAG)]
        fua_write = next(
            (e['index'] for e in entries[boundary:marks['fsync-2']]
             if (e['flags'] & LOG_FUA_FLAG) and e['sectors'] >= 2
             and not (e['flags'] & LOG_DISCARD_FLAG)),
            None,
        )

        req_stage1 = ({'meta-crash/file-a': promises['meta-crash/file-a']}
                      if args.workload == 'metadata'
                      else {'fsynced-1': promises['fsynced-1']})

        overlap = overlapping_write_pairs(entries, epoch) if epoch else []
        fingerprint = trace_fingerprint(log_path, parsed, boundary, epoch) if epoch else ''
        result['mutation_model'] = {
            'durable_prefix_entries': durable_prefix,
            'epoch_start': durable_prefix,
            'epoch_end_exclusive': boundary,
            'epoch_write_entries': epoch,
            'fua_boundary_write_entry': fua_write,
            'epoch_write_sectors': {str(idx): entries[idx]['sectors'] for idx in epoch},
            'overlapping_entry_pairs': overlap,
            'trace_fingerprint': fingerprint,
            'required_durable_files': req_stage1,
        }

        variants = []
        if epoch and 'selected' in campaigns:
            variants.append({'name': 'alternating-even', 'indices': epoch[::2],
                             'family': 'selected-subset'})
            variants.append({'name': 'alternating-odd', 'indices': epoch[1::2],
                             'family': 'selected-subset'})
            variants.append({'name': 'reverse-complete', 'indices': list(reversed(epoch)),
                             'family': 'selected-reorder'})
            last = epoch[-1]
            if entries[last]['sectors'] >= 2:
                variants.append({
                    'name': 'torn-last-preflush',
                    'indices': epoch.copy(),
                    'torn': {last: entries[last]['sectors'] // 2},
                    'family': 'selected-tear',
                })
            if fua_write is not None and entries[fua_write]['sectors'] >= 2:
                for psec in range(1, entries[fua_write]['sectors']):
                    variants.append({
                        'name': f'torn-fua-nxsb-entry-{fua_write:04d}-after-{psec:02d}-sectors',
                        'indices': epoch.copy() + [fua_write],
                        'torn': {fua_write: psec},
                        'family': 'fua-superblock-sector-tear',
                        'perturbed_entry': fua_write,
                        'persisted_sectors': psec,
                        'total_sectors': entries[fua_write]['sectors'],
                    })

        if epoch and 'single-write' in campaigns:
            variants.extend(single_write_variants(epoch))
        if epoch and 'sector-tears' in campaigns:
            variants.extend(sector_tear_variants(entries, epoch))
        if epoch and 'tail-subsets' in campaigns:
            width = min(8, len(epoch))
            variants.extend(tail_subset_variants(epoch, width=width))
        if len(epoch) >= 2 and 'double-omissions' in campaigns:
            do_variants = double_omission_variants(epoch)
            if len(do_variants) > args.max_double_omissions:
                step = max(1, len(do_variants) // args.max_double_omissions)
                do_variants = do_variants[::step][:args.max_double_omissions]
            variants.extend(do_variants)
        if 'post-flush-lies' in campaigns:
            variants.extend(post_flush_write_loss_variants(entries, durable_prefix))

        print(f'[{args.workload}] log_entries={count} durable_prefix={durable_prefix} '
              f'boundary={boundary} epoch_len={len(epoch)} fua_write={fua_write} '
              f'cuts={len(result["cuts"])} mutations={len(variants)}', flush=True)

        for idx, var in enumerate(variants):
            reset_cand()
            replay_prefix = var.get('replay_prefix_entries')
            if replay_prefix is None:
                apply_entries(log_path, cand_dev, parsed, list(range(durable_prefix)))
            else:
                apply_entries(log_path, cand_dev, parsed, replay_prefix)
            apply_entries(log_path, cand_dev, parsed, var['indices'], torn=var.get('torn'))
            is_cv = bool(var.get('contract_violation'))
            req = {} if is_cv else req_stage1
            row = verify_state(cand_dev, req,
                               expect_sibling=(has_sibling and not is_cv),
                               contract_violation=is_cv)
            row.update({
                'name': var['name'],
                'family': var['family'],
                'applied_entries': var['indices'],
                'torn': var.get('torn', {}),
                'replay_prefix_entries': replay_prefix,
                'contract_violation': is_cv,
                'required_durable_files': req,
            })
            result['mutations'].append(row)
            if (idx + 1) % 25 == 0 or row['status'] != 'pass':
                rw_st = row.get('rw_remount', {}).get('rw_status')
                rw_txt = f' rw={rw_st}' if rw_st is not None else ''
                print(f'  mutation {idx + 1}/{len(variants)} {var["name"]}: {row["status"]} '
                      f'(apfsck={row["apfsck_exit"]} apfuse_v={row["apfuse_verify_exit"]} '
                      f'apfuse_s={row["apfuse_space_exit"]} mnt={row["mount_exit"]}{rw_txt})',
                      flush=True)

        compress(log_path, out / 'writes.raw.gz')
        cuts_ok = all(r['status'] == 'pass' for r in result['cuts'])
        muts_ok = all(r['status'] == 'pass' for r in result['mutations'])
        result['summary'] = {
            'cuts_total': len(result['cuts']),
            'cuts_pass': sum(r['status'] == 'pass' for r in result['cuts']),
            'cuts_fail': sum(r['status'] != 'pass' for r in result['cuts']),
            'mutations_total': len(result['mutations']),
            'mutations_pass': sum(r['status'] == 'pass' for r in result['mutations']),
            'mutations_fail': sum(r['status'] != 'pass' for r in result['mutations']),
            'failed_cuts': [r['prefix_entries'] for r in result['cuts'] if r['status'] != 'pass'],
            'failed_mutations': [r['name'] for r in result['mutations'] if r['status'] != 'pass'][:30],
        }
        result['status'] = 'pass' if (cuts_ok and muts_ok) else 'fail'

    except Exception as exc:
        result['status'] = 'fail'
        result['error'] = repr(exc)
        result['traceback'] = traceback.format_exc()
    finally:
        leftovers = []
        if mounted and run(['umount', mp], check=False).returncode:
            leftovers.append(str(mp))
        if mounted_sib and run(['umount', mp_sib], check=False).returncode:
            leftovers.append(str(mp_sib))
        if rw_mapped and run(['dmsetup', 'remove', '--retry', rw_mapper],
                             check=False).returncode:
            leftovers.append(f'/dev/mapper/{rw_mapper}')
        if mapped and run(['dmsetup', 'remove', '--retry', mapper], check=False).returncode:
            leftovers.append(f'/dev/mapper/{mapper}')
        for lp in reversed(loops):
            if run(['losetup', '-d', lp], check=False).returncode:
                leftovers.append(lp)
        if leftovers:
            # A run that cannot tear down its own devices is a failed run.
            result['status'] = 'fail'
            result['cleanup_leftovers'] = leftovers
        for tmp_path in (working, cand, baseline, log_path, cow_path):
            if tmp_path.is_file() and not tmp_path.is_symlink():
                tmp_path.unlink()
        for path in (mp, mp_sib, scratch):
            try:
                path.rmdir()
            except OSError:
                pass
        (out / 'guest.json').write_text(json.dumps(result, indent=2, sort_keys=True))

    print(f'RESULT {args.workload}: {result["status"].upper()} '
          f'{result.get("summary") or result.get("error")}', flush=True)
    if leftovers:
        print(f'CLEANUP LEFT BEHIND: {leftovers}', flush=True)
    return 0 if result['status'] == 'pass' else 1


if __name__ == '__main__':
    raise SystemExit(main())
