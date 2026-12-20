#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""QEMU/KVM matrix for the DRAFT plain-Btrfs stub growth (plain-btrfs-grow.sh, apfs#200 b2).

Layout (4 KiB sectors): p1 iSCPreboot, p10 APFS stub 32 MiB, p11 ESP 16 MiB,
p12 /boot ext4 24 MiB, p13 plain Btrfs root 8000 MiB (200 MiB of data), p14
RecoveryOS at the end. The stub grows to 96 MiB while root, ESP and /boot are
mounted. Power-cut cases kill QEMU (SIGKILL) at a phase boundary, boot again,
mount the root wherever Btrfs has it, run --resume and verify everything.

Run as root: plain-btrfs-grow-matrix.py --bin aurora-stub --apfuse-bin apfuse [--only NAME]
"""

import argparse
import importlib.util
import shutil
import sys
import tempfile
import time
from pathlib import Path

MIB = 1024 * 1024
HERE = Path(__file__).resolve().parent
GROW = (HERE / "plain-btrfs-grow.sh").read_text()


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


GROW_ARGS = (
    "--disk /dev/vda --stub 10 --esp 11 --boot 12 --root 13 --root-mount /mnt/root "
    "--esp-mount /mnt/esp --boot-mount /mnt/boot --target-mb 96 "
    "--relocate-args '--power-supply-root /tmp/pwr --chassis-type laptop'"
)

PRELUDE = """set -euo pipefail
for m in virtio_pci virtio_blk btrfs ext4 vfat fat nls_cp437 nls_iso8859-1; do modprobe "$m" 2>/dev/null || true; done
for i in $(seq 1 50); do test -b /dev/vda13 && break; sleep 0.1; done
mkdir -p /mnt/root /mnt/esp /mnt/boot
cat > /tmp/grow.sh <<'GROW_EOF'
{grow}
GROW_EOF
{power}
btrfs device scan >/dev/null 2>&1 || true
"""

VERIFY = """
mountpoint -q /mnt/esp || mount /dev/vda11 /mnt/esp
mountpoint -q /mnt/boot || mount /dev/vda12 /mnt/boot
test "$(sha256sum /mnt/root/data.bin | awk '{{print $1}}')" = "{root_sha}"
test "$(cat /mnt/esp/stage2.bin)" = stage2-sentinel
test "$(cat /mnt/boot/vmlinuz)" = kernel-sentinel
grep -qx done=all /mnt/root/var/lib/aurora-stub/plain-grow.journal
btrfs filesystem show /mnt/root
sfdisk -d /dev/vda
umount /mnt/esp /mnt/boot /mnt/root
echo VM_PLAINGROW_OK
"""


def build_image(base, apfuse, case_dir):
    ss = 4096
    m = MIB // ss
    img = case_dir / "disk.img"
    parts = [
        (1, base.GUID_ISCPREBOOT, 1 * m, 2 * m, "iSCPreboot"),
        (10, base.GUID_APFS, 10 * m, 32 * m, "AuroraStub"),
        (11, "C12A7328-F81F-11D2-BA4B-00A0C93EC93B", 42 * m, 16 * m, "EFI"),
        (12, base.GUID_LINUX_FS, 58 * m, 24 * m, "boot"),
        (13, base.GUID_LINUX_FS, 82 * m, 8000 * m, "root"),
        (14, base.GUID_RECOVERY, 8082 * m, 4 * m, "RecoveryOS"),
    ]
    base.write_pure_gpt(img, 8100 * MIB, ss, parts)
    p14_blob = base.det_bytes(b"protected-14-RecoveryOS", 4 * MIB)
    with open(img, "r+b") as f:
        f.seek(8082 * MIB)
        f.write(p14_blob)
    loop = base.run_cmd(["losetup", "--find", "--show", "--partscan", "--sector-size", "4096", str(img)]).stdout.decode().strip()
    mnt = case_dir / "mnt"
    mnt.mkdir()
    try:
        base.run_cmd([str(apfuse), "format", "--name=AuroraStub", "--block-size=4096", f"{loop}p10"])
        sentinel = base.det_bytes(b"plain-grow-stub-sentinel", 32 * 1024)
        base.run_cmd([str(apfuse), "create", "0644", "/stub-sentinel.bin", f"{loop}p10"])
        base.run_cmd([str(apfuse), "write", "0", "/stub-sentinel.bin", f"{loop}p10"], input_bytes=sentinel)
        base.run_cmd(["mkfs.vfat", "-S", "4096", f"{loop}p11"])
        base.run_cmd(["mkfs.ext4", "-F", "-q", "-b", "4096", f"{loop}p12"])
        base.run_cmd(["mkfs.btrfs", "-q", "-f", f"{loop}p13"])
        for dev, data in ((f"{loop}p11", ("stage2.bin", b"stage2-sentinel")), (f"{loop}p12", ("vmlinuz", b"kernel-sentinel"))):
            base.run_cmd(["mount", dev, str(mnt)])
            (mnt / data[0]).write_bytes(data[1])
            base.run_cmd(["umount", str(mnt)])
        base.run_cmd(["mount", f"{loop}p13", str(mnt)])
        payload = base.det_bytes(b"plain-grow-root-payload", 200 * MIB)
        (mnt / "data.bin").write_bytes(payload)
        base.run_cmd(["umount", str(mnt)])
    finally:
        base.run_cmd(["losetup", "-d", loop], check=False)
    return img, base.sha256_bytes(payload), base.sha256_bytes(sentinel), base.sha256_bytes(p14_blob)


def verify_host(base, apfuse, img, stub_sha, p14_sha):
    m = MIB // 4096
    parts = base.verify_dual_gpt_entries(img, 4096)
    assert parts[10] == (10 * m, 96 * m), f"stub {parts[10]}"
    assert parts[11][0] == 106 * m and parts[12][0] == 122 * m, f"esp/boot {parts[11]} {parts[12]}"
    assert parts[13] == (146 * m, (8082 - 146) * m), f"root {parts[13]}"
    assert set(parts) == {1, 10, 11, 12, 13, 14}, f"partitions {sorted(parts)}"
    assert base.sha256_range(img, 8082 * MIB, 4 * MIB) == p14_sha
    loop = base.run_cmd(["losetup", "--find", "--show", "--partscan", "--sector-size", "4096", str(img)]).stdout.decode().strip()
    try:
        base.run_cmd([str(apfuse), "verify", f"{loop}p10"])
        info = base.run_cmd([str(apfuse), "info", f"{loop}p10"]).stdout.decode()
        assert f"blocks       {96 * MIB // 4096}" in info, info
        got = base.run_cmd([str(apfuse), "cat", "/stub-sentinel.bin", f"{loop}p10"]).stdout
        assert base.sha256_bytes(got) == stub_sha
        base.run_cmd(["btrfs", "check", "--readonly", f"{loop}p13"])
        base.run_cmd(["e2fsck", "-fn", f"{loop}p12"])
        # A power cut while the ESP is mounted leaves only the FAT dirty bit;
        # anything else fsck.fat reports is a failure.
        r = base.run_cmd(["fsck.fat", "-n", f"{loop}p11"], check=False)
        text = (r.stdout + r.stderr).decode()
        noise = ("fsck.fat", "Dirty bit is set", "Automatically removing dirty bit",
                 "Leaving filesystem unchanged", f"{loop}p11:")
        bad = [l for l in text.splitlines() if l.strip() and not any(n in l for n in noise)]
        assert r.returncode == 0 or not bad, f"fsck.fat: {text}"
    finally:
        base.run_cmd(["losetup", "-d", loop], check=False)


def run_case(base, initrd, kernel, aurora_stub, apfuse, case_dir, name, fault=None, relocate_fault=None):
    t0 = time.monotonic()
    try:
        img, root_sha, stub_sha, p14_sha = build_image(base, apfuse, case_dir)
        prelude = PRELUDE.format(grow=GROW, power=base.kvm_power_setup_bash(True, 80))
        env = ""
        kill = None
        if fault:
            env = f"PLAINGROW_FAULT={fault} "
            kill = f"PLAINGROW_FAULT_POINT {fault}"
        if relocate_fault:
            env = f"AURORA_STUB_RELOCATE_FAULT_AT={relocate_fault} AURORA_STUB_RELOCATE_FAULT_MODE=marker-wait "
            kill = f"RELOCATE_CHECKPOINT {relocate_fault}"
        first = prelude + f"""
mount /dev/vda13 /mnt/root; mount /dev/vda11 /mnt/esp; mount /dev/vda12 /mnt/boot
bash /tmp/grow.sh {GROW_ARGS} --dry-run
{env}bash /tmp/grow.sh {GROW_ARGS} --commit
""" + (VERIFY.format(root_sha=root_sha) if not kill else "echo VM_NOT_CUT\n")
        rc, out, killed = base.run_kvm_guest(initrd, kernel, img, 4096, first, kill_on_line=kill, timeout=600)
        (case_dir.parent / f"{name}.run1.log").write_text(out)
        if kill:
            if not killed:
                raise AssertionError(f"fault point never reached (rc={rc}):\n{out[-1500:]}")
            second = prelude + f"""
devs=$(blkid -t TYPE=btrfs -o device | sort)
opts=$(for d in $devs; do printf 'device=%s,' "$d"; done)
btrfs device scan $devs || true
# Mount the way a stock initramfs does: scan, then a plain mount by UUID.
# A root that only mounts degraded counts as a failure (emergency shell).
if ! mount -o "${{opts%,}}" $(echo "$devs" | head -n 1) /mnt/root; then echo PLAINGROW_UNBOOTABLE; blkid; dmesg | tail -40; exit 1; fi
bash /tmp/grow.sh {GROW_ARGS} --resume
""" + VERIFY.format(root_sha=root_sha)
            rc, out, _ = base.run_kvm_guest(initrd, kernel, img, 4096, second, timeout=600)
            (case_dir.parent / f"{name}.run2.log").write_text(out)
        if rc != 0 or "VM_PLAINGROW_OK" not in out:
            raise AssertionError(f"guest failed (rc={rc}):\n{out[-1500:]}")
        verify_host(base, apfuse, img, stub_sha, p14_sha)
        detail = "stub 32->96 MiB, ESP+/boot shifted, root back at p13 to the end; data/ESP/boot/APFS/p14 verified"
        if kill:
            detail = f"SIGKILL at {fault or relocate_fault} -> --resume -> " + detail
        return base.CaseResult(name, "kvm", "plain-btrfs-4k", 4096, fault or relocate_fault or "happy", "grown",
                               "PASS", time.monotonic() - t0, detail)
    except Exception as e:
        return base.CaseResult(name, "kvm", "plain-btrfs-4k", 4096, fault or relocate_fault or "happy", "grown",
                               "FAIL", time.monotonic() - t0,
                               " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-400:])


def run_refusal(base, initrd, kernel, aurora_stub, apfuse, case_dir):
    """A root too full for two copies must be refused before any write."""
    t0 = time.monotonic()
    name = "kvm-plain-refuse-too-full"
    try:
        img, *_ = build_image(base, apfuse, case_dir)
        prelude = PRELUDE.format(grow=GROW, power=base.kvm_power_setup_bash(True, 80))
        script = prelude + f"""
mount /dev/vda13 /mnt/root; mount /dev/vda11 /mnt/esp; mount /dev/vda12 /mnt/boot
head -c 6800M /dev/zero | tr '\\0' 'x' > /mnt/root/fill.bin; sync
if bash /tmp/grow.sh {GROW_ARGS} --commit; then echo UNEXPECTED_ACCEPT; exit 1; fi
test ! -e /mnt/root/var/lib/aurora-stub/plain-grow.journal
rm /mnt/root/fill.bin; sync
umount /mnt/esp /mnt/boot /mnt/root
echo VM_REFUSED_OK
"""
        rc, out, _ = base.run_kvm_guest(initrd, kernel, img, 4096, script, timeout=300)
        (case_dir.parent / f"{name}.run1.log").write_text(out)
        if rc != 0 or "VM_REFUSED_OK" not in out or "not enough free space" not in out:
            raise AssertionError(f"refusal case failed (rc={rc}):\n{out[-1200:]}")
        parts = base.verify_dual_gpt_entries(img, 4096)
        assert parts[10] == (10 * (MIB // 4096), 32 * (MIB // 4096))
        assert parts[13] == (82 * (MIB // 4096), 8000 * (MIB // 4096))
        return base.CaseResult(name, "kvm", "plain-btrfs-4k", 4096, "precheck", "refused",
                               "PASS", time.monotonic() - t0, "too-full root refused before any write; GPT unchanged")
    except Exception as e:
        return base.CaseResult(name, "kvm", "plain-btrfs-4k", 4096, "precheck", "refused", "FAIL",
                               time.monotonic() - t0, " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-400:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, type=Path)
    ap.add_argument("--apfuse-bin", required=True, type=Path)
    ap.add_argument("--work-dir", type=Path, required=True)
    ap.add_argument("--report-md", type=Path)
    ap.add_argument("--only", type=str)
    args = ap.parse_args()
    live = load("live_upgrade_move_matrix", "live-upgrade-move-matrix.py")
    base = live.load_base_matrix()
    for prog in ("mountpoint", "findmnt", "lsblk", "dirname", "mv", "tr", "head", "tail", "wc", "sort", "seq", "partx", "sfdisk", "dmesg"):
        if prog not in base.KVM_PROGRAMS:
            base.KVM_PROGRAMS.append(prog)
    kernel = base.find_host_kernel()
    hook = HERE / "aurora-relocate-initramfs.sh"
    args.work_dir.mkdir(parents=True, exist_ok=True)
    initrd = live.build_live_kvm_initrd(base, args.bin.resolve(), args.apfuse_bin.resolve(), hook, args.work_dir / "kvm-cache")
    cases = [("kvm-plain-happy", {})]
    for f in ("after-shrink-fs", "after-add-tail", "added-replace-out", "mid-replace-out", "after-replace-out", "after-drop-root",
              "after-move", "after-add-final", "added-replace-back", "mid-replace-back", "after-replace-back"):
        cases.append((f"kvm-plain-cut-{f}", {"fault": f}))
    for f in ("after-journal-init", "after-chunk-checkpoint:mid", "before-gpt-update", "after-gpt-update"):
        cases.append((f"kvm-plain-cut-relocate-{f.replace(':', '-')}", {"relocate_fault": f}))
    results = []
    for name, kw in cases + [("kvm-plain-refuse-too-full", None)]:
        if args.only and args.only not in name:
            continue
        cdir = args.work_dir / name
        shutil.rmtree(cdir, ignore_errors=True)
        cdir.mkdir(parents=True)
        print(f"=== RUN {name} ===", flush=True)
        if kw is None:
            res = run_refusal(base, initrd, kernel, args.bin, args.apfuse_bin, cdir)
        else:
            res = run_case(base, initrd, kernel, args.bin, args.apfuse_bin, cdir, name, **kw)
        print(f"    {res.status} ({res.duration_s:.1f}s): {res.detail}", flush=True)
        results.append(res)
        shutil.rmtree(cdir, ignore_errors=True)
    passed = sum(r.status == "PASS" for r in results)
    lines = ["# Plain-Btrfs stub growth KVM matrix (DRAFT, apfs#200 b2)", "",
             f"Total: **{passed}/{len(results)} PASS**", "",
             "| Case | Cut | Status | Time | Detail |", "|---|---|---|---:|---|"]
    for r in results:
        lines.append(f"| `{r.name}` | `{r.phase_or_cut}` | **{r.status}** | {r.duration_s:.1f}s | {r.detail} |")
    text = "\n".join(lines) + "\n"
    print(text)
    if args.report_md:
        args.report_md.write_text(text)
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
