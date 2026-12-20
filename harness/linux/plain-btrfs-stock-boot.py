#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Cold-boot a stock mkinitcpio initramfs after a power cut in plain-btrfs-grow.sh.

Builds the plain-btrfs-grow-matrix.py fixture, runs the grow with a SIGKILL at
<fault>, then boots the guest kernel with an unmodified distro initramfs and a
plain `root=UUID=<fsuuid> rw` command line (no degraded, no extra rootflags).
PASS means the initramfs mounted the root: with the udev hooks it reports
"Root device mounted successfully" (the fixture root has no /sbin/init), with
the systemd hook it reports sysroot.mount as mounted. Then the cut is resumed
with the matrix's harness boot and everything is verified as in the matrix.

  plain-btrfs-stock-boot.py --bin aurora-stub --apfuse-bin apfuse --initramfs IMG
      --work-dir DIR [--fault mid-replace-out]
"""

import argparse
import importlib.util
import os
import re
import select
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("plain_matrix", HERE / "plain-btrfs-grow-matrix.py")
pm = importlib.util.module_from_spec(spec)
sys.modules["plain_matrix"] = pm
spec.loader.exec_module(pm)

OK = re.compile(r"Root device mounted successfully|Mounted sysroot\.mount|Mounted /sysroot|sysroot\.mount: Deactivated|Reached target .*initrd-root-fs")
BAD = re.compile(r"Failed to mount|can't read superblock|ERROR: Failed to mount the real root|Dependency failed for .*sysroot|degraded", re.I)


def stock_boot(kernel, initramfs, img, fsuuid, log, timeout=240):
    cmd = [
        "qemu-system-x86_64", "-nodefaults", "-machine", "q35,accel=kvm", "-cpu", "host",
        "-m", "1024M", "-smp", "2", "-nographic", "-serial", "stdio", "-no-reboot", "-nic", "none",
        "-kernel", str(kernel), "-initrd", str(initramfs),
        "-append", f"root=UUID={fsuuid} rw console=ttyS0 panic=-1",
        "-drive", f"file={img},if=none,id=d0,format=raw,cache=none",
        "-device", "virtio-blk-pci,drive=d0,logical_block_size=4096,physical_block_size=4096",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    lines, verdict = [], None
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            r, _, _ = select.select([proc.stdout], [], [], 0.5)
            if not r:
                if proc.poll() is not None:
                    break
                continue
            raw = proc.stdout.readline()
            if not raw:
                break
            line = re.sub(r"\x1b\[[0-9;]*m", "", raw.decode(errors="replace")).rstrip("\r\n")
            lines.append(line)
            if OK.search(line):
                verdict = "mounted"
                break
            if BAD.search(line):
                verdict = "failed"
                # let a few more lines through for the log
                deadline = min(deadline, time.monotonic() + 3)
    finally:
        proc.kill()
        proc.wait()
    log.write_text("\n".join(lines) + "\n")
    return verdict, lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, type=Path)
    ap.add_argument("--apfuse-bin", required=True, type=Path)
    ap.add_argument("--initramfs", required=True, type=Path, action="append")
    ap.add_argument("--work-dir", required=True, type=Path)
    ap.add_argument("--fault", default="mid-replace-out")
    args = ap.parse_args()
    live = pm.load("live_upgrade_move_matrix", "live-upgrade-move-matrix.py")
    base = live.load_base_matrix()
    for prog in ("mountpoint", "findmnt", "lsblk", "dirname", "mv", "tr", "head", "tail", "wc", "sort", "seq", "partx", "sfdisk", "dmesg", "wipefs"):
        if prog not in base.KVM_PROGRAMS:
            base.KVM_PROGRAMS.append(prog)
    kernel = base.find_host_kernel()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    initrd = live.build_live_kvm_initrd(base, args.bin.resolve(), args.apfuse_bin.resolve(),
                                        HERE / "aurora-relocate-initramfs.sh", args.work_dir / "kvm-cache")
    case = args.work_dir / f"stock-{args.fault}"
    shutil.rmtree(case, ignore_errors=True)
    case.mkdir()
    img, root_sha, stub_sha, p14_sha = pm.build_image(base, args.apfuse_bin, case)
    fsuuid = base.run_cmd(["blkid", "-p", "-o", "value", "-s", "UUID", "--offset", str(82 * pm.MIB), str(img)]).stdout.decode().strip()
    prelude = pm.PRELUDE.format(grow=pm.GROW, power=base.kvm_power_setup_bash(True, 80))
    first = prelude + f"""
mount /dev/vda13 /mnt/root; mount /dev/vda11 /mnt/esp; mount /dev/vda12 /mnt/boot
PLAINGROW_FAULT={args.fault} bash /tmp/grow.sh {pm.GROW_ARGS} --commit
"""
    rc, out, killed = base.run_kvm_guest(initrd, kernel, img, 4096, first,
                                         kill_on_line=f"PLAINGROW_FAULT_POINT {args.fault}", timeout=600)
    (args.work_dir / f"stock-{args.fault}.cut.log").write_text(out)
    if not killed:
        print(f"FAIL: fault point {args.fault} never reached")
        sys.exit(1)
    rows = []
    for ird in args.initramfs:
        verdict, _ = stock_boot(kernel, ird, img, fsuuid, args.work_dir / f"stock-{args.fault}.{ird.stem}.boot.log")
        rows.append((ird.name, verdict))
        print(f"STOCK {ird.name}: root {verdict}", flush=True)
    second = prelude + f"""
devs=$(blkid -t TYPE=btrfs -o device | sort)
btrfs device scan $devs || true
mount $(echo "$devs" | head -n 1) /mnt/root || {{ echo PLAINGROW_UNBOOTABLE; exit 1; }}
bash /tmp/grow.sh {pm.GROW_ARGS} --resume
""" + pm.VERIFY.format(root_sha=root_sha)
    rc, out, _ = base.run_kvm_guest(initrd, kernel, img, 4096, second, timeout=600)
    (args.work_dir / f"stock-{args.fault}.resume.log").write_text(out)
    ok_resume = rc == 0 and "VM_PLAINGROW_OK" in out
    if ok_resume:
        pm.verify_host(base, args.apfuse_bin, img, stub_sha, p14_sha)
    shutil.rmtree(case, ignore_errors=True)
    passed = ok_resume and all(v == "mounted" for _, v in rows)
    print(f"RESULT fault={args.fault} stock={rows} resume={'ok' if ok_resume else 'FAIL'} -> {'PASS' if passed else 'FAIL'}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
