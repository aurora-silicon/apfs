#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Cgroup v2 writeback, memory/OOM pressure, io.max, and offline-EIO hardening."""
import argparse
import errno
import hashlib
import json
import mmap
import os
from pathlib import Path
import select
import shlex
import shutil
import subprocess
import sys
import time
import traceback

from tree_manifest import manifest

STAT_KEYS = ('rbytes', 'wbytes', 'rios', 'wios', 'dbytes', 'dios')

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
    findings = []
    in_oom_header = False
    for line in lines:
        low = line.lower()
        if 'invoked oom-killer:' in low:
            in_oom_header = True
            continue
        if in_oom_header and (
            'memory cgroup stats' in low
            or 'mem-info:' in low
            or 'killed process ' in low
            or 'oom-kill:' in low
        ):
            in_oom_header = False
        matched = [pat for pat in KERNEL_FINDING_PATTERNS if pat in low]
        if matched and not (in_oom_header and matched == ['call trace:']):
            findings.append(line)
    return findings


def sha256_file(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_io_stat(cgroup, device):
    values = {key: 0 for key in STAT_KEYS}
    path = Path(cgroup) / 'io.stat'
    if not path.exists():
        return values
    for line in path.read_text().splitlines():
        fields = line.split()
        if not fields or fields[0] != device:
            continue
        for field in fields[1:]:
            key, sep, value = field.partition('=')
            if sep and key in values:
                values[key] = int(value)
    return values


def read_keyed_file(path):
    values = {}
    for line in Path(path).read_text().splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1].lstrip('-').isdigit():
            values[fields[0]] = int(fields[1])
    return values


def snapshot_io(groups, device):
    return {name: read_io_stat(path, device) for name, path in groups.items()}


def io_deltas(before, after):
    return {
        name: {key: after[name][key] - before[name][key] for key in STAT_KEYS}
        for name in before
    }


def current_cgroup():
    for line in Path('/proc/self/cgroup').read_text().splitlines():
        if line.startswith('0::'):
            rel = line.split(':', 2)[2]
            return rel, Path('/sys/fs/cgroup') / rel.lstrip('/')
    raise RuntimeError('Unified cgroup v2 hierarchy not found in /proc/self/cgroup')


def move_pid(pid, cgroup):
    (Path(cgroup) / 'cgroup.procs').write_text(f'{pid}\n')


def move_self(cgroup):
    move_pid(os.getpid(), cgroup)


def write_bytes(fd, total, offset=0, marker=0x5A):
    block = bytes([marker]) * min(1024 * 1024, total)
    written = 0
    while written < total:
        chunk = block[:min(len(block), total - written)]
        count = os.pwrite(fd, chunk, offset + written)
        if count <= 0:
            raise OSError('pwrite made no progress')
        written += count


def settle_stats():
    time.sleep(0.25)


def has_active_swap():
    swaps = Path('/proc/swaps')
    if not swaps.exists():
        return False
    return len(swaps.read_text().splitlines()) > 1


def check_data_charge(delta, owner, expected, others, tolerance=0.15,
                      commit_limit=None):
    errors = []
    lower = int(expected * (1.0 - tolerance))
    upper = int(expected * (1.0 + tolerance))
    if commit_limit is None:
        commit_limit = max(262144, int(expected * 0.15))
    charged = delta[owner]['wbytes']
    if not lower <= charged <= upper:
        errors.append(f'{owner} wbytes {charged} outside [{lower}, {upper}]')
    for name in others:
        leaked = delta[name]['wbytes']
        allowed = commit_limit if name == 'commit' else 0
        if leaked > allowed:
            errors.append(
                f'{name} received {leaked} write bytes (limit {allowed})')
    return errors


def check_hierarchy(delta, leaves=('slow', 'fast', 'commit'), key='wbytes'):
    errors = []
    leaf_total = sum(delta[name][key] for name in leaves)
    if delta['tenant'][key] != leaf_total:
        errors.append(
            f'tenant {key} {delta["tenant"][key]} != leaf sum {leaf_total}')
    if delta['root'][key] != delta['tenant'][key]:
        errors.append(
            f'root {key} {delta["root"][key]} != tenant {delta["tenant"][key]}')
    return errors


def finish_case(name, details, errors):
    details['name'] = name
    details['errors'] = errors
    details['status'] = 'pass' if not errors else 'fail'
    return details


def resolve_binary(explicit, fallback_name):
    if explicit:
        path = Path(explicit).resolve()
        if not path.is_file():
            raise RuntimeError(f'Missing binary: {path}')
        return path
    found = shutil.which(fallback_name)
    return Path(found).resolve() if found else None


def device_major_minor(path):
    st = os.stat(path)
    return f'{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}'


def reload_dm_device(mapper, table, runner):
    suspended = False
    reload_failed = False
    try:
        runner(['dmsetup', 'suspend', '--noflush', mapper])
        suspended = True
        runner(['dmsetup', 'reload', mapper, '--table', table])
    except BaseException:
        reload_failed = True
        raise
    finally:
        if suspended:
            if reload_failed:
                runner(['dmsetup', 'resume', mapper], check=False)
            else:
                runner(['dmsetup', 'resume', mapper])


def run_dm_fault_on_fd(fd, probe_fn, reload_fn, error_table, linear_table):
    """Switch mapper to error_table, run probe_fn(fd), restore linear_table, and always close fd."""
    observed_errno = None
    try:
        reload_fn(error_table)
        try:
            try:
                probe_fn(fd)
            except OSError as exc:
                observed_errno = exc.errno
        finally:
            reload_fn(linear_table)
    finally:
        os.close(fd)
    return observed_errno


def cleanup_mount_and_mapper(mounted, mapped, mp, mapper, runner, leftovers):
    """Resume any suspended mapper before unmounting, then remove the mapper."""
    if mapped:
        runner(['dmsetup', 'resume', mapper], check=False)
    if mounted:
        p = runner(['umount', mp], check=False)
        if p.returncode != 0:
            leftovers.append(f'mount:{mp}')
    if mapped:
        p = runner(['dmsetup', 'remove', mapper], check=False)
        if p.returncode != 0:
            leftovers.append(f'dm:{mapper}')


def load_apfs_module(module_arg, runner, sys_module_dir=Path('/sys/module/apfs')):
    """Load the test module or ensure apfs is available; never replace a loaded module."""
    if module_arg:
        mod_path = Path(module_arg).resolve()
        mod_sha = sha256_file(mod_path)
        if sys_module_dir.is_dir():
            raise RuntimeError(
                '--module requires no apfs module to be loaded; '
                'unload the existing apfs module first or omit --module')
        runner(['insmod', mod_path])
        return True, mod_sha
    if not sys_module_dir.is_dir():
        runner(['modprobe', 'apfs'])
        return True, None
    return False, None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--work-dir', required=True,
                    help='Disposable directory for image copy and results.')
    ap.add_argument('--image', required=True,
                    help='Disposable APFS raw container image (regular file).')
    ap.add_argument('--module',
                    help='Optional path to apfs.ko to insmod (reloads if loaded).')
    ap.add_argument('--mount-apfs',
                    help='Path to mount.apfs helper (required with --passphrase-file).')
    ap.add_argument('--passphrase-file',
                    help='Passphrase file for an encrypted target volume.')
    ap.add_argument('--sibling-passphrase-file',
                    help='Optional passphrase file for an encrypted --sibling-vol.')
    ap.add_argument('--rw-mount-opts', default='rw,experiment',
                    help='Mount options for writable mounts (default: rw,experiment).')
    ap.add_argument('--apfuse',
                    help='Path to apfuse binary (defaults to apfuse on PATH).')
    ap.add_argument('--no-apfuse', action='store_true',
                    help='Skip apfuse verify/space checks.')
    ap.add_argument('--apfsck',
                    help='Optional path to independent apfsck binary.')
    ap.add_argument('--apfsck-flags', default='-cuw',
                    help='Flags passed to --apfsck (default: -cuw).')
    ap.add_argument('--vol', type=int, default=0,
                    help='APFS volume slot under test (default: 0).')
    ap.add_argument('--sibling-vol', type=int, default=None,
                    help='Optional sibling volume slot checked untouched.')
    ap.add_argument('--cycles', type=int, default=16,
                    help='Offline-CSS reuse cycles (default: 16).')
    ap.add_argument('--payload-mib', type=int, default=8,
                    help='Payload size in MiB per writeback case (default: 8).')
    ap.add_argument('--throttle-bps', type=int, default=1048576,
                    help='Leaf io.max throttle in bytes/sec (default: 1 MiB/s).')
    ap.add_argument('--skip-io-fault', action='store_true',
                    help='Skip the dm-error offline-cgroup EIO abort phase.')
    ap.add_argument('--keep-work-dir', action='store_true',
                    help='Keep the disposable working image after pass.')
    args = ap.parse_args()

    if os.geteuid() != 0:
        raise RuntimeError('Must run as root')
    if not 1 <= args.cycles <= 1000:
        ap.error('--cycles must be between 1 and 1000')
    if not 4 <= args.payload_mib <= 64:
        ap.error('--payload-mib must be between 4 and 64')
    if not 262144 <= args.throttle_bps <= 16777216:
        ap.error('--throttle-bps must be between 256 KiB/s and 16 MiB/s')

    src_image = Path(args.image).resolve()
    if not src_image.is_file() or src_image.is_symlink():
        raise RuntimeError(f'Disposable regular image file required: {src_image}')
    base = Path(args.work_dir).resolve()
    if base in (Path('/'), Path('/mnt'), Path('/dev'), Path('/var'), Path('/tmp')):
        raise RuntimeError(f'Refusing top-level work directory: {base}')
    base.mkdir(parents=True, exist_ok=True)
    run_dir = base / f'cgwb-{os.getpid()}'
    run_dir.mkdir()
    out = run_dir / 'results'
    out.mkdir()
    work_img = run_dir / 'work.img'
    mp = run_dir / 'mnt'
    mp.mkdir()

    apfuse = None if args.no_apfuse else resolve_binary(args.apfuse, 'apfuse')
    apfsck = resolve_binary(args.apfsck, 'apfsck') if args.apfsck else None
    passphrase_file = Path(args.passphrase_file).resolve() if args.passphrase_file else None
    sibling_passphrase_file = (
        Path(args.sibling_passphrase_file).resolve()
        if args.sibling_passphrase_file else None
    )
    if passphrase_file and not passphrase_file.is_file():
        raise RuntimeError(f'Missing passphrase file: {passphrase_file}')
    if sibling_passphrase_file and not sibling_passphrase_file.is_file():
        raise RuntimeError(f'Missing sibling passphrase file: {sibling_passphrase_file}')
    mount_apfs = None
    if passphrase_file or sibling_passphrase_file or args.mount_apfs:
        mount_apfs = resolve_binary(args.mount_apfs, 'mount.apfs')
        if (passphrase_file or sibling_passphrase_file) and not mount_apfs:
            raise RuntimeError('mount.apfs is required when --passphrase-file is set')

    page_size = os.sysconf('SC_PAGE_SIZE')
    payload = args.payload_mib * 1024 * 1024
    original_rel, original_cg = current_cgroup()
    cg_root = Path('/sys/fs/cgroup') / f'apfs-cgwb-{os.getpid()}'
    tenant = cg_root / 'tenant'
    slow = tenant / 'slow'
    fast = tenant / 'fast'
    commit = tenant / 'commit'
    groups = {'root': cg_root, 'tenant': tenant, 'slow': slow,
              'fast': fast, 'commit': commit}

    mapper = f'apfs-cgwb-eio-{os.getpid()}'
    loop_dev = None
    mapped = False
    mounted = False
    loaded_module = False
    children = []
    created_cgroups = []

    result = {
        'status': 'running',
        'kernel': os.uname().release,
        'page_size': page_size,
        'vol': args.vol,
        'sibling_vol': args.sibling_vol,
        'encrypted': bool(passphrase_file),
        'payload_bytes': payload,
        'cycles_requested': args.cycles,
        'throttle_bps': args.throttle_bps,
        'swap_available': has_active_swap(),
        'original_cgroup': original_rel,
        'cases': [],
        'checks': {},
        'errors': [],
        'cleanup_leftovers': [],
    }

    def run(cmd, check=True, pass_fds=()):
        proc = subprocess.run(
            [str(c) for c in cmd],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            pass_fds=pass_fds,
        )
        with (out / 'commands.log').open('a') as fh:
            fh.write(f'{cmd!r}\nEXIT {proc.returncode}\n{proc.stdout}\n')
        if check and proc.returncode:
            raise RuntimeError(f'{cmd!r}: exit {proc.returncode}: {proc.stdout}')
        return proc

    def mount_apfs_vol(device, mountpoint, mode='rw', vol=None, pw_file=None):
        nonlocal mounted
        if vol is None:
            vol = args.vol
        if pw_file is None and vol == args.vol:
            pw_file = passphrase_file
        opts = args.rw_mount_opts if mode == 'rw' else 'ro'
        opt_str = f'{opts},vol={vol}' if vol is not None else opts
        if pw_file is not None:
            pw_bytes = pw_file.read_bytes().rstrip(b'\r\n')
            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd, pw_bytes)
                os.close(w_fd)
                w_fd = -1
                run([mount_apfs, device, mountpoint, '-o', opt_str,
                     '--passphrase-fd', str(r_fd)], pass_fds=(r_fd,))
            finally:
                os.close(r_fd)
                if w_fd >= 0:
                    os.close(w_fd)
        else:
            run(['mount', '-i', '-t', 'apfs', '-o', opt_str, device, mountpoint])
        mounted = True

    def umount_apfs(mountpoint):
        nonlocal mounted
        run(['umount', mountpoint])
        mounted = False

    def verify_offline(label, target_path):
        info = {}
        if apfuse:
            for sub, extra in (
                ('verify', ['verify']),
                ('space', ['space', '--check-allocation']),
            ):
                cmd = [apfuse, *extra]
                if passphrase_file:
                    cmd.append(f'--password_file={passphrase_file}')
                cmd.append(target_path)
                p = run(cmd, check=False)
                info[f'apfuse_{sub}'] = {
                    'exit': p.returncode,
                    'tail': p.stdout.splitlines()[-10:],
                }
                if p.returncode != 0:
                    raise RuntimeError(
                        f'apfuse {sub} failed at {label}: {p.stdout}')
        if apfsck:
            flags = shlex.split(args.apfsck_flags) if args.apfsck_flags else []
            p = run([apfsck, *flags, target_path], check=False)
            info['apfsck'] = {
                'exit': p.returncode,
                'tail': p.stdout.splitlines()[-10:],
            }
            if p.returncode != 0:
                raise RuntimeError(f'apfsck failed at {label}: {p.stdout}')
        result['checks'][label] = info

    def sibling_walk(target_path):
        if args.sibling_vol is None or not apfuse:
            return None
        cmd = [apfuse, 'walk', f'--volume={args.sibling_vol}']
        if sibling_passphrase_file:
            cmd.append(f'--password_file={sibling_passphrase_file}')
        cmd.append(target_path)
        return run(cmd).stdout

    def reload_dm(table):
        reload_dm_device(mapper, table, run)

    def rmdir_safe(path):
        try:
            Path(path).rmdir()
        except FileNotFoundError:
            pass

    def make_cg(path):
        Path(path).mkdir()
        created_cgroups.append(Path(path))

    dmesg_before = run(['dmesg'], check=False).stdout.splitlines()

    try:
        # Check unified cgroup v2 controllers.
        controllers = set(
            (Path('/sys/fs/cgroup/cgroup.controllers').read_text()).split())
        if not {'io', 'memory'}.issubset(controllers):
            raise RuntimeError(
                f'cgroup v2 io and memory controllers required; got {sorted(controllers)}')

        # Prepare disposable sparse copy of the image.
        run(['cp', '--sparse=always', src_image, work_img])

        # Load requested module if given (never replace a pre-loaded module).
        loaded_module, mod_sha = load_apfs_module(args.module, run)
        if mod_sha is not None:
            result['module_sha256'] = mod_sha

        verify_offline('baseline', work_img)
        sibling_before = sibling_walk(work_img)

        loop_dev = run(['losetup', '--find', '--show', work_img]).stdout.strip()
        dev_id = device_major_minor(loop_dev)
        result['loop_device'] = loop_dev
        result['device_major_minor'] = dev_id

        mount_apfs_vol(loop_dev, mp, mode='rw')
        work_root = mp / 'cgwb-hardening'
        work_root.mkdir(exist_ok=True)

        # Build nested cgroup hierarchy.
        make_cg(cg_root)
        (cg_root / 'cgroup.subtree_control').write_text('+io +memory\n')
        make_cg(tenant)
        (tenant / 'cgroup.subtree_control').write_text('+io +memory\n')
        make_cg(slow)
        make_cg(fast)
        make_cg(commit)

        # 1. Buffered write owner survives task migration before fsync.
        before = snapshot_io(groups, dev_id)
        owner_file = work_root / 'owner-migration.bin'
        fd = os.open(owner_file, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        move_self(slow)
        write_bytes(fd, payload, marker=0x11)
        move_self(commit)
        started = time.monotonic()
        os.fsync(fd)
        elapsed = time.monotonic() - started
        os.close(fd)
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        errs = check_data_charge(delta, 'slow', payload, ('fast', 'commit'))
        errs += check_hierarchy(delta)
        result['cases'].append(finish_case('owner-survives-migration', {
            'fsync_seconds': elapsed, 'io_delta': delta}, errs))

        # 2. MAP_SHARED page_mkwrite owner survives migration.
        # Create and size the file inside `slow` so `inode->i_wb` is not
        # pre-attached to `commit` by ftruncate/fsync before slow mmaps it.
        mmap_file = work_root / 'mmap-owner-migration.bin'
        move_self(slow)
        fd = os.open(mmap_file, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        os.ftruncate(fd, payload)
        os.fsync(fd)
        mapping = mmap.mmap(fd, payload, access=mmap.ACCESS_WRITE)
        settle_stats()
        before = snapshot_io(groups, dev_id)
        blk = bytes([0x22]) * page_size
        for off in range(0, payload, len(blk)):
            mapping[off:off + len(blk)] = blk
        move_self(commit)
        started = time.monotonic()
        mapping.flush()
        os.fsync(fd)
        elapsed = time.monotonic() - started
        mapping.close()
        os.close(fd)
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        errs = check_data_charge(delta, 'slow', payload, ('fast', 'commit'))
        errs += check_hierarchy(delta)
        result['cases'].append(finish_case('mmap-owner-survives-migration', {
            'fsync_seconds': elapsed, 'io_delta': delta}, errs))

        # 3. Proactive memory.reclaim on owner leaf before fsync.
        reclaim_file = work_root / 'reclaim-owner-migration.bin'
        fd = os.open(reclaim_file, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        before = snapshot_io(groups, dev_id)
        move_self(slow)
        write_bytes(fd, payload, marker=0x23)
        mem_before = read_keyed_file(slow / 'memory.stat')
        move_self(commit)
        reclaim_errno = None
        try:
            (slow / 'memory.reclaim').write_text(f'{payload}\n')
        except OSError as exc:
            reclaim_errno = exc.errno
        mem_after = read_keyed_file(slow / 'memory.stat')
        started = time.monotonic()
        os.fsync(fd)
        elapsed = time.monotonic() - started
        os.close(fd)
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        scan_delta = mem_after.get('pgscan', 0) - mem_before.get('pgscan', 0)
        errs = check_data_charge(delta, 'slow', payload, ('fast', 'commit'))
        errs += check_hierarchy(delta)
        if scan_delta <= 0:
            errs.append(f'memory.reclaim scanned no pages (delta {scan_delta})')
        result['cases'].append(finish_case('reclaim-owner-survives-migration', {
            'fsync_seconds': elapsed, 'reclaim_errno': reclaim_errno,
            'memory_pgscan_delta': scan_delta, 'io_delta': delta}, errs))

        # 4. Direct reclaim via memory.high while APFS folios are dirty.
        pressure_file = work_root / 'memory-high-owner-migration.bin'
        fd = os.open(pressure_file, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        before = snapshot_io(groups, dev_id)
        move_self(slow)
        write_bytes(fd, payload, marker=0x24)
        p_mem_before = read_keyed_file(slow / 'memory.stat')
        p_ev_before = read_keyed_file(slow / 'memory.events.local')
        p_cur = int((slow / 'memory.current').read_text())
        high_limit = p_cur + 16 * 1024 * 1024
        (slow / 'memory.high').write_text(f'{high_limit}\n')
        move_self(commit)
        a_r, a_w = os.pipe()
        r_r, r_w = os.pipe()
        f_r, f_w = os.pipe()
        allocator = os.fork()
        if allocator == 0:
            try:
                os.close(a_w); os.close(r_r); os.close(f_w)
                if os.read(a_r, 1) != b'G':
                    os._exit(2)
                buf = bytearray(64 * 1024 * 1024)
                for off in range(0, len(buf), 4096):
                    buf[off] = 0xA4
                os.write(r_w, b'R')
                if os.read(f_r, 1) != b'F':
                    os._exit(3)
                os._exit(0 if buf[0] == 0xA4 else 4)
            except BaseException:
                os._exit(5)
        os.close(a_r); os.close(r_w); os.close(f_r)
        children.append(allocator)
        move_pid(allocator, slow)
        os.write(a_w, b'G')
        if not select.select([r_r], [], [], 60)[0] or os.read(r_r, 1) != b'R':
            raise RuntimeError('memory.high allocator did not reach barrier')
        p_mem_after = read_keyed_file(slow / 'memory.stat')
        p_ev_after = read_keyed_file(slow / 'memory.events.local')
        started = time.monotonic()
        os.fsync(fd)
        elapsed = time.monotonic() - started
        os.close(fd)
        os.write(f_w, b'F')
        _, alloc_st = os.waitpid(allocator, 0)
        children.remove(allocator)
        for pfd in (a_w, r_r, f_w):
            os.close(pfd)
        (slow / 'memory.high').write_text('max\n')
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        p_scan = p_mem_after.get('pgscan_direct', 0) - p_mem_before.get('pgscan_direct', 0)
        p_high = p_ev_after.get('high', 0) - p_ev_before.get('high', 0)
        errs = check_data_charge(delta, 'slow', payload, ('fast', 'commit'))
        errs += check_hierarchy(delta)
        if p_scan <= 0:
            errs.append(f'memory.high caused no direct scans ({p_scan})')
        if p_high <= 0:
            errs.append(f'memory.high event did not advance ({p_high})')
        if not os.WIFEXITED(alloc_st) or os.WEXITSTATUS(alloc_st) != 0:
            errs.append(f'allocator status {alloc_st}')
        result['cases'].append(finish_case('memory-high-owner-survives-migration', {
            'fsync_seconds': elapsed, 'memory_high_events_delta': p_high,
            'memory_pgscan_direct_delta': p_scan, 'io_delta': delta}, errs))

        # 5. Hard memory.max OOM kills dirtying writer before external fsync.
        oom_path = work_root / 'memory-max-oom-owner.bin'
        before = snapshot_io(groups, dev_id)
        oom_ev_before = read_keyed_file(slow / 'memory.events.local')
        oom_cur = int((slow / 'memory.current').read_text())
        oom_limit = oom_cur + payload + 32 * 1024 * 1024
        if (slow / 'memory.swap.max').exists():
            (slow / 'memory.swap.max').write_text('0\n')
        (slow / 'memory.max').write_text(f'{oom_limit}\n')
        s_r, s_w = os.pipe()
        d_r, d_w = os.pipe()
        oom_writer = os.fork()
        if oom_writer == 0:
            try:
                os.close(s_w); os.close(d_r)
                if os.read(s_r, 1) != b'G':
                    os._exit(2)
                wfd = os.open(oom_path, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
                write_bytes(wfd, payload, marker=0x25)
                os.write(d_w, b'D')
                chunks = []
                for _ in range(256):
                    c = bytearray(4 * 1024 * 1024)
                    for off in range(0, len(c), 4096):
                        c[off] = 0xA5
                    chunks.append(c)
                os.close(wfd)
                os._exit(6)
            except BaseException:
                os._exit(7)
        os.close(s_r); os.close(d_w)
        children.append(oom_writer)
        move_pid(oom_writer, slow)
        move_self(commit)
        os.write(s_w, b'G')
        if not select.select([d_r], [], [], 30)[0] or os.read(d_r, 1) != b'D':
            raise RuntimeError('memory.max writer did not dirty its file')
        deadline = time.monotonic() + 60
        oom_st = None
        while time.monotonic() < deadline:
            waited, st = os.waitpid(oom_writer, os.WNOHANG)
            if waited == oom_writer:
                oom_st = st
                break
            time.sleep(0.05)
        if oom_st is None:
            os.kill(oom_writer, 9)
            _, oom_st = os.waitpid(oom_writer, 0)
        children.remove(oom_writer)
        os.close(s_w); os.close(d_r)
        (slow / 'memory.max').write_text('max\n')
        if (slow / 'memory.swap.max').exists():
            (slow / 'memory.swap.max').write_text('max\n')
        oom_ev_after = read_keyed_file(slow / 'memory.events.local')
        fd = os.open(oom_path, os.O_RDWR)
        started = time.monotonic()
        os.fsync(fd)
        elapsed = time.monotonic() - started
        os.close(fd)
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        oom_d = oom_ev_after.get('oom', 0) - oom_ev_before.get('oom', 0)
        oom_k = oom_ev_after.get('oom_kill', 0) - oom_ev_before.get('oom_kill', 0)
        errs = check_data_charge(delta, 'slow', payload, ('fast', 'commit'))
        errs += check_hierarchy(delta)
        if oom_d <= 0 or oom_k <= 0:
            errs.append(f'OOM events missing: oom={oom_d}, kill={oom_k}')
        if not os.WIFSIGNALED(oom_st) or os.WTERMSIG(oom_st) != 9:
            errs.append(f'dirty writer was not OOM-killed: status {oom_st}')
        result['cases'].append(finish_case('memory-max-oom-owner-survives', {
            'fsync_seconds': elapsed, 'oom_delta': oom_d,
            'oom_kill_delta': oom_k, 'io_delta': delta}, errs))

        # 6. memory.oom.group=1 kills sibling holder + dirty writer; committer finishes.
        goom_path = work_root / 'memory-oom-group-owner.bin'
        before = snapshot_io(groups, dev_id)
        gev_before = read_keyed_file(slow / 'memory.events.local')
        g_cur = int((slow / 'memory.current').read_text())
        g_limit = g_cur + payload + 48 * 1024 * 1024
        if (slow / 'memory.swap.max').exists():
            (slow / 'memory.swap.max').write_text('0\n')
        (slow / 'memory.oom.group').write_text('1\n')
        (slow / 'memory.max').write_text(f'{g_limit}\n')
        hs_r, hs_w = os.pipe(); hr_r, hr_w = os.pipe(); hf_r, hf_w = os.pipe()
        holder = os.fork()
        if holder == 0:
            try:
                os.close(hs_w); os.close(hr_r); os.close(hf_w)
                if os.read(hs_r, 1) != b'G':
                    os._exit(2)
                held = bytearray(16 * 1024 * 1024)
                for off in range(0, len(held), 4096):
                    held[off] = 0xA7
                os.write(hr_w, b'R')
                os.read(hf_r, 1)
                os._exit(4)
            except BaseException:
                os._exit(5)
        os.close(hs_r); os.close(hr_w); os.close(hf_r)
        children.append(holder)
        move_pid(holder, slow)
        move_self(commit)
        os.write(hs_w, b'G')
        if not select.select([hr_r], [], [], 30)[0] or os.read(hr_r, 1) != b'R':
            raise RuntimeError('memory.oom.group holder did not reach barrier')
        gs_r, gs_w = os.pipe(); gd_r, gd_w = os.pipe()
        gwriter = os.fork()
        if gwriter == 0:
            try:
                os.close(gs_w); os.close(gd_r)
                if os.read(gs_r, 1) != b'G':
                    os._exit(2)
                wfd = os.open(goom_path, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
                write_bytes(wfd, payload, marker=0x27)
                os.write(gd_w, b'D')
                chunks = []
                for _ in range(256):
                    c = bytearray(4 * 1024 * 1024)
                    for off in range(0, len(c), 4096):
                        c[off] = 0xA8
                    chunks.append(c)
                os.close(wfd)
                os._exit(6)
            except BaseException:
                os._exit(7)
        os.close(gs_r); os.close(gd_w)
        children.append(gwriter)
        move_pid(gwriter, slow)
        os.write(gs_w, b'G')
        if not select.select([gd_r], [], [], 30)[0] or os.read(gd_r, 1) != b'D':
            raise RuntimeError('memory.oom.group writer did not dirty its file')
        g_sts = {holder: None, gwriter: None}
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and any(v is None for v in g_sts.values()):
            for pid in tuple(g_sts):
                if g_sts[pid] is None:
                    w, st = os.waitpid(pid, os.WNOHANG)
                    if w == pid:
                        g_sts[pid] = st
            time.sleep(0.05)
        g_timeout = any(v is None for v in g_sts.values())
        for pid in tuple(g_sts):
            if g_sts[pid] is None:
                try:
                    os.kill(pid, 9)
                except ProcessLookupError:
                    pass
                _, g_sts[pid] = os.waitpid(pid, 0)
            children.remove(pid)
        for pfd in (hs_w, hr_r, hf_w, gs_w, gd_r):
            os.close(pfd)
        (slow / 'memory.max').write_text('max\n')
        (slow / 'memory.oom.group').write_text('0\n')
        if (slow / 'memory.swap.max').exists():
            (slow / 'memory.swap.max').write_text('max\n')
        gev_after = read_keyed_file(slow / 'memory.events.local')
        fd = os.open(goom_path, os.O_RDWR)
        started = time.monotonic()
        os.fsync(fd)
        elapsed = time.monotonic() - started
        os.close(fd)
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        g_oom = gev_after.get('oom', 0) - gev_before.get('oom', 0)
        g_kill = gev_after.get('oom_kill', 0) - gev_before.get('oom_kill', 0)
        g_grp = gev_after.get('oom_group_kill', 0) - gev_before.get('oom_group_kill', 0)
        errs = check_data_charge(delta, 'slow', payload, ('fast', 'commit'))
        errs += check_hierarchy(delta)
        if g_timeout:
            errs.append('memory.oom.group tasks required timeout cleanup')
        if g_oom <= 0 or g_kill < 2 or g_grp <= 0:
            errs.append(f'group OOM events missing: oom={g_oom}, kill={g_kill}, grp={g_grp}')
        for role, pid in (('holder', holder), ('writer', gwriter)):
            st = g_sts[pid]
            if not os.WIFSIGNALED(st) or os.WTERMSIG(st) != 9:
                errs.append(f'group OOM {role} status {st}')
        result['cases'].append(finish_case('memory-oom-group-owner-survives', {
            'fsync_seconds': elapsed, 'oom_delta': g_oom,
            'oom_kill_delta': g_kill, 'oom_group_kill_delta': g_grp,
            'io_delta': delta}, errs))

        # 7. Swap pressure + offline owner CSS survival (when swap is available).
        if result['swap_available'] and (slow / 'memory.swap.current').exists():
            swap_off = tenant / 'swap-offline'
            make_cg(swap_off)
            off_path = work_root / 'swap-offline-owner.bin'
            before = snapshot_io(groups, dev_id)
            fd = os.open(off_path, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
            move_self(swap_off)
            write_bytes(fd, payload, marker=0x29)
            cur = int((swap_off / 'memory.current').read_text())
            mem_max = cur + 32 * 1024 * 1024
            swap_max = 64 * 1024 * 1024
            sw_before = int((swap_off / 'memory.swap.current').read_text())
            (swap_off / 'memory.swap.max').write_text(f'{swap_max}\n')
            (swap_off / 'memory.max').write_text(f'{mem_max}\n')
            sr, sw = os.pipe(); rr, rw = os.pipe(); fr, fw = os.pipe()
            alloc = os.fork()
            if alloc == 0:
                try:
                    os.close(sw); os.close(rr); os.close(fw)
                    if os.read(sr, 1) != b'G':
                        os._exit(2)
                    chunks = []
                    for _ in range(16):
                        c = bytearray(4 * 1024 * 1024)
                        for off in range(0, len(c), 4096):
                            c[off] = 0xAB
                        chunks.append(c)
                    os.write(rw, b'R')
                    if os.read(fr, 1) != b'F':
                        os._exit(3)
                    os._exit(0 if sum(c[0] for c in chunks) == 16 * 0xAB else 4)
                except BaseException:
                    os._exit(5)
            os.close(sr); os.close(rw); os.close(fr)
            children.append(alloc)
            move_pid(alloc, swap_off)
            move_self(commit)
            os.write(sw, b'G')
            sw_ready = bool(select.select([rr], [], [], 90)[0] and os.read(rr, 1) == b'R')
            sw_peak = int((swap_off / 'memory.swap.current').read_text())
            if sw_ready:
                os.write(fw, b'F')
            else:
                os.kill(alloc, 9)
            _, sw_st = os.waitpid(alloc, 0)
            children.remove(alloc)
            for pfd in (sw, rr, fw):
                os.close(pfd)
            (swap_off / 'memory.max').write_text('max\n')
            (swap_off / 'memory.swap.max').write_text('max\n')
            swap_off.rmdir()
            created_cgroups.remove(swap_off)
            started = time.monotonic()
            os.fsync(fd)
            elapsed = time.monotonic() - started
            os.close(fd)
            settle_stats()
            delta = io_deltas(before, snapshot_io(groups, dev_id))
            inferred = (delta['tenant']['wbytes'] - delta['commit']['wbytes']
                        - delta['slow']['wbytes'] - delta['fast']['wbytes'])
            errs = []
            if not sw_ready:
                errs.append('swap allocator did not reach barrier')
            if sw_peak - sw_before <= 0:
                errs.append(f'memory.swap.current did not advance ({sw_peak - sw_before})')
            if not os.WIFEXITED(sw_st) or os.WEXITSTATUS(sw_st) != 0:
                errs.append(f'swap allocator status {sw_st}')
            if not int(payload * 0.85) <= inferred <= int(payload * 1.15):
                errs.append(f'offline owner inferred wbytes {inferred}, expected {payload}')
            if delta['slow']['wbytes'] or delta['fast']['wbytes']:
                errs.append('swap-offline data leaked to persistent leaves')
            if delta['commit']['wbytes'] > max(262144, int(payload * 0.15)):
                errs.append(f'swap-offline commit overhead {delta["commit"]["wbytes"]}')
            if delta['root']['wbytes'] != delta['tenant']['wbytes']:
                errs.append('swap-offline root write hierarchy mismatch')
            result['cases'].append(finish_case('swap-offline-owner-survives', {
                'fsync_seconds': elapsed, 'swap_delta': sw_peak - sw_before,
                'inferred_offline_owner_wbytes': inferred, 'io_delta': delta}, errs))
        else:
            result['cases'].append({
                'name': 'swap-offline-owner-survives', 'status': 'skipped',
                'reason': 'no active swap or memory.swap.current unavailable',
                'errors': []})

        # 8. Alternating nested leaves across interleaved per-leaf files.
        # Under Linux iomap CONFIG_CGROUP_WRITEBACK, ownership attaches per
        # inode (`inode->i_wb`); interleaving writes between two leaf files and
        # flushing both from `commit` proves leaf isolation across both leaves.
        alt_slow = work_root / 'alternating-slow.bin'
        alt_fast = work_root / 'alternating-fast.bin'
        move_self(slow)
        fd_slow = os.open(alt_slow, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        move_self(fast)
        fd_fast = os.open(alt_fast, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        segments = 8
        seg_bytes = (payload // segments) - ((payload // segments) % page_size)
        expected_each = seg_bytes * (segments // 2)
        before = snapshot_io(groups, dev_id)
        slow_off = 0
        fast_off = 0
        for idx in range(segments):
            if idx % 2 == 0:
                move_self(slow)
                write_bytes(fd_slow, seg_bytes, slow_off, marker=0x30 + idx)
                slow_off += seg_bytes
            else:
                move_self(fast)
                write_bytes(fd_fast, seg_bytes, fast_off, marker=0x30 + idx)
                fast_off += seg_bytes
        move_self(commit)
        os.fsync(fd_slow)
        os.fsync(fd_fast)
        os.close(fd_slow)
        os.close(fd_fast)
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        errs = check_data_charge(delta, 'slow', expected_each, ('commit',))
        errs += check_data_charge(delta, 'fast', expected_each, ('commit',))
        errs += check_hierarchy(delta)
        result['cases'].append(finish_case('alternating-nested-leaves', {
            'segments': segments, 'segment_bytes': seg_bytes,
            'expected_per_leaf': expected_each, 'io_delta': delta}, errs))

        # 9. Concurrent task migration racing against buffered writes.
        before = snapshot_io(groups, dev_id)
        race_file = work_root / 'concurrent-migration.bin'
        sr, sw = os.pipe(); rr, rw = os.pipe(); cr, cw = os.pipe()
        racer = os.fork()
        if racer == 0:
            try:
                os.close(sw); os.close(rr); os.close(cw)
                if os.read(sr, 1) != b'G':
                    os._exit(2)
                rfd = os.open(race_file, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
                blk = bytes([0xA5]) * page_size
                for off in range(0, payload, len(blk)):
                    if os.pwrite(rfd, blk, off) != len(blk):
                        os._exit(3)
                    time.sleep(0.0002)
                os.write(rw, b'R')
                if os.read(cr, 1) != b'F':
                    os._exit(4)
                os.fsync(rfd)
                os.close(rfd)
                os._exit(0)
            except BaseException:
                os._exit(5)
        os.close(sr); os.close(rw); os.close(cr)
        children.append(racer)
        move_self(commit)
        move_pid(racer, slow)
        os.write(sw, b'G')
        migrations = 0
        while not select.select([rr], [], [], 0)[0]:
            move_pid(racer, fast if migrations % 2 == 0 else slow)
            migrations += 1
            time.sleep(0.001)
        if os.read(rr, 1) != b'R':
            raise RuntimeError('concurrent writer did not signal completion')
        move_pid(racer, commit)
        os.write(cw, b'F')
        _, rst = os.waitpid(racer, 0)
        children.remove(racer)
        for pfd in (sw, rr, cw):
            os.close(pfd)
        if not os.WIFEXITED(rst) or os.WEXITSTATUS(rst) != 0:
            raise RuntimeError(f'concurrent writer status {rst}')
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        owner_total = delta['slow']['wbytes'] + delta['fast']['wbytes']
        errs = []
        if not int(payload * 0.85) <= owner_total <= int(payload * 1.15):
            errs.append(f'migrating leaves received {owner_total}, expected {payload}')
        if delta['slow']['wbytes'] == 0 and delta['fast']['wbytes'] == 0:
            errs.append('concurrent writes did not reach either nested leaf')
        if delta['commit']['wbytes'] > max(262144, int(payload * 0.15)):
            errs.append(f'commit leaf received {delta["commit"]["wbytes"]} bytes')
        if migrations < 5:
            errs.append(f'only {migrations} concurrent migrations completed')
        errs += check_hierarchy(delta)
        result['cases'].append(finish_case('concurrent-migration-race', {
            'migrations': migrations, 'owner_data_bytes': owner_total,
            'io_delta': delta}, errs))

        # 10. Repeated offline CSS reuse before fsync.
        completed = 0
        for idx in range(args.cycles):
            eph = tenant / 'ephemeral'
            make_cg(eph)
            path = work_root / f'offline-{idx:04d}.bin'
            fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
            move_self(eph)
            write_bytes(fd, 65536, marker=idx & 0xFF)
            move_self(commit)
            eph.rmdir()
            created_cgroups.remove(eph)
            os.fsync(fd)
            os.close(fd)
            path.unlink()
            completed += 1
        result['cases'].append(finish_case('offline-css-reuse', {
            'cycles_completed': completed, 'bytes_per_cycle': 65536},
            [] if completed == args.cycles else ['not all cycles completed']))

        # 11. Unthrottled control, leaf io.max after migration, ancestor io.max.
        def timed_write(src, dst, name):
            path = work_root / name
            b = snapshot_io(groups, dev_id)
            fd_l = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
            move_self(src)
            write_bytes(fd_l, payload, marker=0x77)
            move_self(dst)
            t0 = time.monotonic()
            os.fsync(fd_l)
            dur = time.monotonic() - t0
            os.close(fd_l)
            settle_stats()
            return dur, io_deltas(b, snapshot_io(groups, dev_id))

        ctrl_s, ctrl_d = timed_write(fast, commit, 'throttle-control.bin')
        errs = check_data_charge(ctrl_d, 'fast', payload, ('slow', 'commit'))
        errs += check_hierarchy(ctrl_d)
        result['cases'].append(finish_case('unthrottled-control', {
            'fsync_seconds': ctrl_s, 'io_delta': ctrl_d}, errs))

        (slow / 'io.max').write_text(f'{dev_id} wbps={args.throttle_bps}\n')
        leaf_cfg = (slow / 'io.max').read_text().strip()
        leaf_s, leaf_d = timed_write(slow, commit, 'leaf-throttle.bin')
        (slow / 'io.max').write_text(f'{dev_id} wbps=max\n')
        errs = check_data_charge(leaf_d, 'slow', payload, ('fast', 'commit'))
        errs += check_hierarchy(leaf_d)
        if leaf_s < max(2.0, ctrl_s * 2.0):
            errs.append(f'leaf throttle took {leaf_s:.3f}s vs {ctrl_s:.3f}s control')
        if payload / max(leaf_s, 0.001) > args.throttle_bps * 4:
            errs.append('leaf effective rate exceeded 4x configured limit')
        result['cases'].append(finish_case('leaf-io-max-after-migration', {
            'fsync_seconds': leaf_s, 'control_seconds': ctrl_s,
            'configured_io_max': leaf_cfg,
            'effective_bytes_per_second': payload / max(leaf_s, 0.001),
            'io_delta': leaf_d}, errs))

        anc_lim = args.throttle_bps * 2
        (tenant / 'io.max').write_text(f'{dev_id} wbps={anc_lim}\n')
        anc_cfg = (tenant / 'io.max').read_text().strip()
        anc_s, anc_d = timed_write(fast, commit, 'ancestor-throttle.bin')
        (tenant / 'io.max').write_text(f'{dev_id} wbps=max\n')
        errs = check_data_charge(anc_d, 'fast', payload, ('slow', 'commit'))
        errs += check_hierarchy(anc_d)
        if anc_s < max(1.0, ctrl_s * 1.5):
            errs.append(f'ancestor throttle took {anc_s:.3f}s vs {ctrl_s:.3f}s control')
        if payload / max(anc_s, 0.001) > anc_lim * 4:
            errs.append('ancestor effective rate exceeded 4x limit')
        result['cases'].append(finish_case('ancestor-io-max', {
            'fsync_seconds': anc_s, 'control_seconds': ctrl_s,
            'configured_io_max': anc_cfg,
            'effective_bytes_per_second': payload / max(anc_s, 0.001),
            'io_delta': anc_d}, errs))

        # 12. Concurrent read + migrating write under io.max rbps/wbps.
        read_path = work_root / 'mixed-read-source.bin'
        fd = os.open(read_path, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        move_self(commit)
        write_bytes(fd, payload, marker=0x91)
        os.fsync(fd)
        if hasattr(os, 'posix_fadvise'):
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        os.close(fd)
        Path('/proc/sys/vm/drop_caches').write_text('3\n')
        (slow / 'io.max').write_text(
            f'{dev_id} rbps={args.throttle_bps} wbps={args.throttle_bps}\n')
        mixed_cfg = (slow / 'io.max').read_text().strip()
        before = snapshot_io(groups, dev_id)
        rsr, rsw = os.pipe(); rrr, rrw = os.pipe()
        reader = os.fork()
        if reader == 0:
            try:
                os.close(rsw); os.close(rrr)
                if os.read(rsr, 1) != b'G':
                    os._exit(2)
                rfd = os.open(read_path, os.O_RDONLY)
                dg = hashlib.sha256()
                tot = 0
                t0 = time.monotonic()
                while True:
                    chunk = os.read(rfd, 1024 * 1024)
                    if not chunk:
                        break
                    dg.update(chunk)
                    tot += len(chunk)
                el = time.monotonic() - t0
                os.close(rfd)
                os.write(rrw, f'{tot} {el:.9f} {dg.hexdigest()}\n'.encode())
                os._exit(0)
            except BaseException:
                os._exit(3)
        os.close(rsr); os.close(rrw)
        children.append(reader)

        wsr, wsw = os.pipe(); wrr, wrw = os.pipe()
        writer = os.fork()
        if writer == 0:
            try:
                os.close(wsw); os.close(wrr)
                if os.read(wsr, 1) != b'G':
                    os._exit(2)
                wp = work_root / 'mixed-write-target.bin'
                wfd = os.open(wp, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
                t0 = time.monotonic()
                write_bytes(wfd, payload, marker=0x92)
                move_self(commit)
                os.fsync(wfd)
                el = time.monotonic() - t0
                os.close(wfd)
                os.write(wrw, f'{el:.9f}\n'.encode())
                os._exit(0)
            except BaseException:
                os._exit(3)
        os.close(wsr); os.close(wrw)
        children.append(writer)
        move_self(commit)
        move_pid(reader, slow)
        move_pid(writer, slow)
        t0 = time.monotonic()
        os.write(rsw, b'G'); os.write(wsw, b'G')
        rfields = os.read(rrr, 256).decode().split()
        wsec = float(os.read(wrr, 128).decode().strip())
        mwall = time.monotonic() - t0
        sts = [os.waitpid(reader, 0)[1], os.waitpid(writer, 0)[1]]
        children.remove(reader); children.remove(writer)
        for pfd in (rsw, rrr, wsw, wrr):
            os.close(pfd)
        (slow / 'io.max').write_text(f'{dev_id} rbps=max wbps=max\n')
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        errs = []
        if len(rfields) != 3:
            errs.append(f'invalid reader result {rfields}')
            rbytes_user, rsec, rdg = 0, 0.0, ''
        else:
            rbytes_user, rsec, rdg = int(rfields[0]), float(rfields[1]), rfields[2]
        exp_dg = hashlib.sha256(bytes([0x91]) * payload).hexdigest()
        if rbytes_user != payload or rdg != exp_dg:
            errs.append('uncached read content mismatch')
        if not int(payload * 0.85) <= delta['slow']['rbytes'] <= int(payload * 1.15):
            errs.append(f'slow rbytes {delta["slow"]["rbytes"]} != {payload}')
        errs += check_data_charge(delta, 'slow', payload, ('fast', 'commit'))
        errs += check_hierarchy(delta, key='wbytes')
        errs += check_hierarchy(delta, key='rbytes')
        if rsec < 2.0 or wsec < 2.0:
            errs.append(f'mixed limits ineffective: read {rsec:.3f}s, write {wsec:.3f}s')
        if any(not os.WIFEXITED(s) or os.WEXITSTATUS(s) != 0 for s in sts):
            errs.append(f'mixed child statuses {sts}')
        result['cases'].append(finish_case('mixed-read-write-io-max', {
            'configured_io_max': mixed_cfg, 'read_seconds': rsec,
            'write_seconds': wsec, 'concurrent_wall_seconds': mwall,
            'io_delta': delta}, errs))

        # 13. Non-coalescing strided IOPS limit test (riops + wiops) on iomap.
        # Writing every other page (stride = 2 * page_size) leaves holes so
        # iomap submits separate bios rather than coalescing into one extent.
        n_ios = 128
        stride = 2 * page_size
        iops_write_bytes = n_ios * page_size
        iops_read_bytes = n_ios * page_size
        iops_src = work_root / 'iops-read-source.bin'
        fd = os.open(iops_src, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        move_self(commit)
        write_bytes(fd, iops_read_bytes, marker=0x93)
        os.fsync(fd)
        if hasattr(os, 'posix_fadvise'):
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        os.close(fd)
        Path('/proc/sys/vm/drop_caches').write_text('3\n')
        (slow / 'io.max').write_text(f'{dev_id} riops=32 wiops=32\n')
        iops_cfg = (slow / 'io.max').read_text().strip()
        before = snapshot_io(groups, dev_id)
        move_self(slow)
        rfd = os.open(iops_src, os.O_RDONLY)
        if hasattr(os, 'posix_fadvise'):
            os.posix_fadvise(rfd, 0, 0, os.POSIX_FADV_RANDOM)
        t0 = time.monotonic()
        rd_ok = True
        for idx in range(n_ios):
            pidx = (idx * 37) % n_ios
            chunk = os.pread(rfd, 4096, pidx * page_size)
            if chunk != bytes([0x93]) * 4096:
                rd_ok = False
        iops_rsec = time.monotonic() - t0
        os.close(rfd)

        iops_dst = work_root / 'iops-write-target.bin'
        wfd = os.open(iops_dst, os.O_CREAT | os.O_TRUNC | os.O_RDWR, 0o600)
        blk = bytes([0x94]) * page_size
        t0 = time.monotonic()
        for idx in range(n_ios):
            if os.pwrite(wfd, blk, idx * stride) != page_size:
                raise OSError('short strided pwrite')
        move_self(commit)
        os.fsync(wfd)
        iops_wsec = time.monotonic() - t0
        os.close(wfd)
        (slow / 'io.max').write_text(f'{dev_id} riops=max wiops=max\n')
        settle_stats()
        delta = io_deltas(before, snapshot_io(groups, dev_id))
        errs = []
        if not rd_ok:
            errs.append('strided uncached IOPS read content mismatch')
        if not int(iops_read_bytes * 0.85) <= delta['slow']['rbytes'] <= int(iops_read_bytes * 1.15):
            errs.append(f'slow rbytes {delta["slow"]["rbytes"]} != {iops_read_bytes}')
        errs += check_data_charge(delta, 'slow', iops_write_bytes, ('fast', 'commit'))
        errs += check_hierarchy(delta, key='wbytes')
        errs += check_hierarchy(delta, key='rbytes')
        if delta['slow']['rios'] < n_ios // 2:
            errs.append(f'slow rios {delta["slow"]["rios"]} < {n_ios // 2}')
        if delta['slow']['wios'] < n_ios // 2:
            errs.append(f'slow wios {delta["slow"]["wios"]} < {n_ios // 2}')
        if iops_rsec < 1.5 or iops_wsec < 1.5:
            errs.append(f'IOPS limits ineffective: read {iops_rsec:.3f}s, write {iops_wsec:.3f}s')
        result['cases'].append(finish_case('strided-read-write-iops-max', {
            'configured_io_max': iops_cfg, 'n_ios': n_ios,
            'read_seconds': iops_rsec, 'write_seconds': iops_wsec,
            'io_delta': delta}, errs))

        # Verify durable data read-back of surviving workload files before unmount.
        move_self(original_cg)
        expected_manifest = manifest(work_root, xattrs=True)
        fsync_dir(work_root)
        umount_apfs(mp)

        verify_offline('after_cgwb', work_img)

        # Cold RO read-back verification after cgroup writeback suite.
        mount_apfs_vol(loop_dev, mp, mode='ro')
        if manifest(mp / 'cgwb-hardening', xattrs=True) != expected_manifest:
            raise RuntimeError('cold RO remount manifest mismatch after cgwb suite')
        umount_apfs(mp)
        result['checks']['cgwb_ro_remount'] = 'pass'

        # Clean up cgwb test files so the container has plenty of room for EIO phase.
        mount_apfs_vol(loop_dev, mp, mode='rw')
        for child in (mp / 'cgwb-hardening').glob('*.bin'):
            child.unlink()
        fsync_dir(mp / 'cgwb-hardening')
        umount_apfs(mp)

        # 14. Offline-cgroup dm-error write-EIO abort + uncached read-EIO + recovery.
        if not args.skip_io_fault:
            sectors = int(run(['blockdev', '--getsz', loop_dev]).stdout.strip())
            linear_table = f'0 {sectors} linear {loop_dev} 0'
            error_table = f'0 {sectors} error'
            run(['dmsetup', 'create', mapper, '--table', linear_table])
            mapped = True
            mapped_dev = f'/dev/mapper/{mapper}'

            mount_apfs_vol(mapped_dev, mp, mode='rw')
            eio_root = mp / 'cgwb-hardening'
            eio_src = eio_root / 'eio-read-source.bin'
            src_data = bytes(range(256)) * 4096
            with eio_src.open('wb') as fh:
                fh.write(src_data)
                fh.flush()
                os.fsync(fh.fileno())
            fsync_dir(eio_root)
            src_digest = hashlib.sha256(src_data).hexdigest()

            # Dirty data in an ephemeral cgroup, remove the cgroup so its CSS is
            # offline, switch device to dm-error, and assert fsync returns EIO.
            eio_victim = eio_root / 'offline-cgroup-eio-victim.bin'
            vfd = os.open(eio_victim, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o600)
            vfd_owned = True
            try:
                os.fsync(vfd)
                eph = tenant / 'eio-owner'
                make_cg(eph)
                move_self(eph)
                try:
                    write_bytes(vfd, 256 * 1024, marker=0xE1)
                finally:
                    move_self(original_cg)
                eph.rmdir()
                created_cgroups.remove(eph)

                vfd_owned = False
                fault_errno = run_dm_fault_on_fd(
                    vfd, os.fsync, reload_dm, error_table, linear_table)
            finally:
                if vfd_owned:
                    os.close(vfd)
            errs = []
            if fault_errno != errno.EIO:
                errs.append(f'offline-cgroup write EIO returned {fault_errno}, expected {errno.EIO}')
            result['cases'].append(finish_case('offline-cgroup-write-eio-abort', {
                'observed_errno': fault_errno, 'expected_errno': errno.EIO,
                'owner_removed_before_fsync': True}, errs))

            # Unmount after EIO (volume stops taking changes until remounted).
            umount_apfs(mp)
            verify_offline('after_write_eio', work_img)

            # Remount RW, check durable source, inject uncached read EIO, verify
            # clean recovery and post-fault write durability.
            mount_apfs_vol(mapped_dev, mp, mode='rw')
            if sha256_file(mp / 'cgwb-hardening' / 'eio-read-source.bin') != src_digest:
                raise RuntimeError('durable read source changed after write EIO')
            os.sync()
            Path('/proc/sys/vm/drop_caches').write_text('3\n')

            rfd = os.open(mp / 'cgwb-hardening' / 'eio-read-source.bin', os.O_RDONLY)
            rfd_owned = True
            try:
                if hasattr(os, 'posix_fadvise'):
                    os.posix_fadvise(rfd, 0, 0, os.POSIX_FADV_DONTNEED)
                rfd_owned = False
                read_errno = run_dm_fault_on_fd(
                    rfd, lambda fd: os.pread(fd, 4096, 0),
                    reload_dm, error_table, linear_table)
            finally:
                if rfd_owned:
                    os.close(rfd)
            rerrs = []
            if read_errno != errno.EIO:
                rerrs.append(f'uncached read EIO returned {read_errno}, expected {errno.EIO}')
            if sha256_file(mp / 'cgwb-hardening' / 'eio-read-source.bin') != src_digest:
                rerrs.append('read source did not recover after restoring linear table')
            after_marker = mp / 'cgwb-hardening' / 'post-eio-recovery.txt'
            with after_marker.open('wb') as fh:
                fh.write(b'post-eio recovery ok\n')
                fh.flush()
                os.fsync(fh.fileno())
            fsync_dir(mp / 'cgwb-hardening')
            post_manifest = manifest(mp / 'cgwb-hardening', xattrs=True)
            result['cases'].append(finish_case('uncached-read-eio-and-recovery', {
                'observed_errno': read_errno, 'expected_errno': errno.EIO}, rerrs))
            umount_apfs(mp)

            run(['dmsetup', 'remove', mapper])
            mapped = False

            mount_apfs_vol(loop_dev, mp, mode='ro')
            if manifest(mp / 'cgwb-hardening', xattrs=True) != post_manifest:
                raise RuntimeError('cold RO remount mismatch after EIO recovery')
            umount_apfs(mp)
            verify_offline('final', work_img)

        if sibling_before is not None:
            sibling_after = sibling_walk(work_img)
            if sibling_after != sibling_before:
                raise RuntimeError(
                    f'sibling volume {args.sibling_vol} changed during hardening run')
            result['checks']['sibling_isolation'] = 'pass'

        failed_cases = [c['name'] for c in result['cases'] if c['status'] == 'fail']
        result['status'] = 'pass' if not failed_cases else 'fail'
        if failed_cases:
            result['errors'].append(f'failed cases: {failed_cases}')
    except Exception as exc:
        result['status'] = 'fail'
        result['errors'].append(f'{type(exc).__name__}: {exc}')
        result['traceback'] = traceback.format_exc()
    finally:
        try:
            move_self(original_cg)
        except OSError as exc:
            result['cleanup_leftovers'].append(f'cgroup-restore:{exc}')
        for pid in list(children):
            try:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
            except (OSError, ChildProcessError):
                pass
        cleanup_mount_and_mapper(
            mounted, mapped, mp, mapper, run, result['cleanup_leftovers'])
        if loop_dev:
            p = run(['losetup', '-d', loop_dev], check=False)
            if p.returncode != 0:
                result['cleanup_leftovers'].append(f'loop:{loop_dev}')
        for cg in reversed(created_cgroups):
            try:
                if cg.exists():
                    cg.rmdir()
            except OSError as exc:
                result['cleanup_leftovers'].append(f'cgroup:{cg}:{exc}')
        if loaded_module:
            p = run(['rmmod', 'apfs'], check=False)
            if p.returncode != 0:
                result['cleanup_leftovers'].append('module:apfs')

        dmesg_after = run(['dmesg'], check=False).stdout.splitlines()
        new_dmesg = (
            dmesg_after[len(dmesg_before):]
            if len(dmesg_after) >= len(dmesg_before)
            else dmesg_after
        )
        (out / 'dmesg.txt').write_text('\n'.join(new_dmesg) + '\n')
        result['kernel_findings'] = kernel_findings(new_dmesg)
        if result['kernel_findings']:
            result['status'] = 'fail'
            result['errors'].append(
                f'kernel findings: {len(result["kernel_findings"])}')
        if result['cleanup_leftovers']:
            result['status'] = 'fail'
            result['errors'].append(
                f'cleanup leftovers: {result["cleanup_leftovers"]}')

        if result['status'] == 'pass' and not args.keep_work_dir:
            try:
                work_img.unlink(missing_ok=True)
            except OSError:
                pass
        (out / 'guest.json').write_text(json.dumps(result, indent=2, sort_keys=True))
        print(f'RESULTS_DIR {out}', flush=True)
        for case in result['cases']:
            print(f'CASE {case["status"].upper():7s} {case["name"]}'
                  + (f' errors={case["errors"]}' if case.get('errors') else ''),
                  flush=True)
        print(f'STATUS {result["status"].upper()}', flush=True)

    return 0 if result['status'] == 'pass' else 1


if __name__ == '__main__':
    raise SystemExit(main())
