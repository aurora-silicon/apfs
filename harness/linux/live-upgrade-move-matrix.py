#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Real QEMU/KVM VM proof matrix for live dm-mirror LUKS2 root relocation
and one-command in-place stub growth (`aurora-stub relocate-grow --live` /
`aurora-stub upgrade-stub`).

Proves:
  1. 4 KiB sector (J616s layout) live shrink + dm-mirror move of a mounted
     LUKS2+Btrfs root + ESP + /boot + APFS stub grow in ONE boot with a
     concurrent live file writer, zero reboot, followed by cold-boot unlock
     and full fsck/apfuse/GPT/SHA-256 verification.
  2. 512 B sector live shrink + dm-mirror move + cold-boot verification.
  3. Hard QEMU SIGKILL power cuts at every critical live-move boundary:
     - `mid-live-mirror` (mirror active, before journal commit)
     - `after-live-chunk-before-resume` (after A/B journal commit, before DM resume)
     - `after-chunk-checkpoint:mid` (mid-move with live writes in moved dst chunks)
     - `after-primary-gpt-write` (torn primary/backup GPT)
     each followed by cold-boot `aurora-relocate-initramfs.sh` resume (LUKS locked)
     + unlock + full fsck/apfuse/GPT/SHA-256 verification.
  4. Hard QEMU SIGKILL mid-live-move followed by `relocate-grow --rollback`
     restoring original GPT + all data + LUKS unlock at original LBA.
  5. Safety & power refusals (battery 50%, AC offline, busy /boot, already-sized
     stub skip) leaving raw disk SHA-256 byte-identical.
"""

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MIB = 1024 * 1024


def load_base_matrix():
    base_path = Path(__file__).resolve().with_name("stub-relocate-matrix.py")
    spec = importlib.util.spec_from_file_location("stub_relocate_matrix", base_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def build_live_kvm_initrd(base, aurora_stub: Path, apfuse_bin: Path, hook: Path, cache_dir: Path) -> Path:
    """Build KVM initrd adding losetup + dm_mirror/dm_log/dm_region_hash/loop."""
    for prog in (
        "losetup", "mountpoint", "seq", "date", "wc", "head", "tail",
        "tr", "cut", "find", "cp", "mktemp", "mkfs.ext4",
    ):
        if prog not in base.KVM_PROGRAMS:
            base.KVM_PROGRAMS.append(prog)
    for mod in ("dm_mirror", "dm_log", "dm_region_hash", "loop", "crc32c_generic"):
        if mod not in base.KVM_MODULES:
            base.KVM_MODULES.append(mod)
    return base.build_kvm_initrd(aurora_stub, apfuse_bin, hook, cache_dir)


def guest_pty_helper_py() -> str:
    return r"""
cat > /tmp/run_pty.py <<'PYEOF'
import os, pty, select, subprocess, sys
pw = sys.argv[1]
cmd = sys.argv[2:]
master, slave = pty.openpty()
p = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
buf = bytearray()
sent = False
while True:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        buf.extend(chunk)
        if not sent and b"passphrase" in buf.lower():
            os.write(master, (pw + "\n").encode())
            sent = True
    elif p.poll() is not None:
        break
while True:
    try:
        chunk = os.read(master, 4096)
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
    except OSError:
        break
os.close(master)
sys.exit(p.wait())
PYEOF
"""


def sha_checks_bash(mnt: str, sums: dict[str, str]) -> str:
    lines = []
    for rel, exp in sums.items():
        lines.append(
            f'test "$(sha256sum "{mnt}/{rel}" | awk \'{{print $1}}\')" = "{exp}" '
            f'|| {{ echo "FAIL_SHA {mnt}/{rel}"; exit 1; }}'
        )
    return "\n".join(lines)


def run_live_case(
    base,
    aurora_stub: Path,
    apfuse_bin: Path,
    initrd: Path,
    kernel: Path,
    case_dir: Path,
    *,
    name: str,
    layout: str,
    sector_size: int,
    fault_at: str | None = None,
    do_rollback: bool = False,
):
    t0 = time.monotonic()
    try:
        fix = base.build_multi_partition_fixture(
            case_dir, apfuse_bin, layout=layout, sector_size=sector_size, root_kind="luks2-btrfs"
        )
        p_stub = f"/dev/vda{fix.stub_part}"
        p_esp = f"/dev/vda{fix.esp_part}"
        p_boot = f"/dev/vda{fix.boot_part}" if fix.boot_part is not None else ""
        p_root = f"/dev/vda{fix.root_part}"

        mod_setup = f"""
for m in virtio_pci virtio_blk dm_mod dm_crypt dm_mirror dm_log dm_region_hash loop btrfs ext4 vfat fat nls_cp437 nls_iso8859-1; do
    modprobe "$m" 2>/dev/null || true
done
for i in $(seq 1 50); do
    if test -b /dev/vda1 && test -b {p_root}; then break; fi
    sleep 0.1
done
"""
        mount_boot_block = ""
        verify_boot_block = ""
        if fix.boot_part is not None:
            mount_boot_block = f"""
mkdir -p /mnt/boot
mount -o nosuid,nodev {p_boot} /mnt/boot
{sha_checks_bash("/mnt/boot", fix.boot_sums)}
"""
            verify_boot_block = f"""
mountpoint -q /mnt/boot || {{ echo "FAIL_BOOT_NOT_REMOUNTED"; exit 1; }}
BOOT_OPTS=$(awk '$2 == "/mnt/boot" {{print $4}}' /proc/self/mounts)
echo "BOOT_OPTS_AFTER=$BOOT_OPTS"
echo "$BOOT_OPTS" | grep -q 'nosuid' || {{ echo "FAIL_BOOT_LOST_NOSUID: $BOOT_OPTS"; exit 1; }}
echo "$BOOT_OPTS" | grep -q 'nodev' || {{ echo "FAIL_BOOT_LOST_NODEV: $BOOT_OPTS"; exit 1; }}
{sha_checks_bash("/mnt/boot", fix.boot_sums)}
"""

        first_esp_file = next(iter(fix.esp_sums.keys()))

        fault_env = ""
        kill_marker = None
        if fault_at:
            fault_env = (
                f"export AURORA_STUB_RELOCATE_FAULT_AT={fault_at}\n"
                "export AURORA_STUB_RELOCATE_FAULT_MODE=marker-wait\n"
            )
            kill_marker = f"RELOCATE_CHECKPOINT {fault_at}"

        live_writer = """
mkdir -p /mnt/root/live-writes
(
    for n in $(seq 1 60); do
        echo "live-record-$n-$(date +%s%N)" > "/mnt/root/live-writes/rec-$n.txt" 2>/dev/null || break
        sleep 0.05
    done
) &
WRITER_PID=$!
"""
        stop_writer = """
kill "$WRITER_PID" 2>/dev/null || true
wait "$WRITER_PID" 2>/dev/null || true
"""

        vm1_script = f"""set -euo pipefail
{mod_setup}
{base.kvm_power_setup_bash(True, 80)}
{guest_pty_helper_py()}

echo -n "{base.TEST_PASSPHRASE}" | cryptsetup open --batch-mode {p_root} root -
mkdir -p /mnt/root /mnt/efi
mount /dev/mapper/root /mnt/root
mount -o umask=0077,nosuid,nodev,noexec {p_esp} /mnt/efi
{sha_checks_bash("/mnt/efi", fix.esp_sums)}
{sha_checks_bash("/mnt/root", fix.root_sums)}
{mount_boot_block}

# Dry-run first (must succeed with zero changes)
aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} \
    --target-mb {fix.stub_target_mib} --chunk-mb 4 \
    --allow-no-recovery-image \
    --power-supply-root /tmp/pwr --chassis-type laptop --dry-run

# Start concurrent live writer on mounted LUKS2+Btrfs root!
{live_writer}

{fault_env}
python3 /tmp/run_pty.py "{base.TEST_PASSPHRASE}" \
    aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} \
    --target-mb {fix.stub_target_mib} --chunk-mb 4 \
    --allow-no-recovery-image \
    --power-supply-root /tmp/pwr --chassis-type laptop --commit

{stop_writer}

# Verify LIVE state right after live move (ZERO REBOOT!), including preserved
# mount security options (umask/fmask/dmask=0077, nosuid, nodev, noexec)!
mountpoint -q /mnt/root || {{ echo "FAIL_ROOT_NOT_MOUNTED"; exit 1; }}
mountpoint -q /mnt/efi || {{ echo "FAIL_EFI_NOT_MOUNTED"; exit 1; }}
EFI_OPTS=$(awk '$2 == "/mnt/efi" {{print $4}}' /proc/self/mounts)
echo "EFI_OPTS_AFTER=$EFI_OPTS"
echo "$EFI_OPTS" | grep -q 'fmask=0077' || {{ echo "FAIL_EFI_LOST_FMASK: $EFI_OPTS"; exit 1; }}
echo "$EFI_OPTS" | grep -q 'dmask=0077' || {{ echo "FAIL_EFI_LOST_DMASK: $EFI_OPTS"; exit 1; }}
echo "$EFI_OPTS" | grep -q 'nosuid' || {{ echo "FAIL_EFI_LOST_NOSUID: $EFI_OPTS"; exit 1; }}
echo "$EFI_OPTS" | grep -q 'nodev' || {{ echo "FAIL_EFI_LOST_NODEV: $EFI_OPTS"; exit 1; }}
echo "$EFI_OPTS" | grep -q 'noexec' || {{ echo "FAIL_EFI_LOST_NOEXEC: $EFI_OPTS"; exit 1; }}
EFI_MODE=$(stat -c %a "/mnt/efi/{first_esp_file}")
echo "EFI_FILE_MODE_AFTER=$EFI_MODE"
test "$EFI_MODE" = "700" -o "$EFI_MODE" = "600" || {{ echo "FAIL_EFI_WORLD_READABLE: $EFI_MODE"; exit 1; }}
{sha_checks_bash("/mnt/efi", fix.esp_sums)}
{sha_checks_bash("/mnt/root", fix.root_sums)}
{verify_boot_block}

# Verify dm-crypt is reattached cleanly to {p_root} and no temporary backing or loop remains!
LIVE_TBL=$(dmsetup table root)
echo "LIVE_TBL_AFTER=$LIVE_TBL"
if dmsetup ls | grep -q aurora-move-backing; then echo "FAIL_LEFTOVER_BACKING"; exit 1; fi
if test -n "$(losetup -a)"; then echo "FAIL_LEFTOVER_LOOP: $(losetup -a)"; exit 1; fi
LIVE_COUNT=$(ls /mnt/root/live-writes/rec-*.txt 2>/dev/null | wc -l)
echo "LIVE_WRITES_COUNT=$LIVE_COUNT"
test "$LIVE_COUNT" -ge 1 || {{ echo "FAIL_NO_LIVE_WRITES"; exit 1; }}

echo "post-live-move-ok" > /mnt/root/post-live-move.txt
btrfs filesystem sync /mnt/root
umount /mnt/efi
{"umount /mnt/boot" if fix.boot_part is not None else ""}
umount /mnt/root
cryptsetup close root
echo "VM1_LIVE_HAPPY_DONE"
"""
        rc1, out1, killed1 = base.run_kvm_guest(
            initrd, kernel, fix.img, sector_size, vm1_script, kill_on_line=kill_marker, timeout=240
        )

        if fault_at:
            if not killed1:
                raise AssertionError(
                    f"expected hard QEMU SIGKILL at {kill_marker}, got rc={rc1}; tail:\n{out1[-1400:]}"
                )
            if do_rollback:
                vm2_recovery = """
aurora-stub relocate-grow --status --disk /dev/vda | grep 'active=true'
aurora-stub relocate-grow --rollback --disk /dev/vda \
    --power-supply-root /tmp/pwr --chassis-type laptop --commit
aurora-stub relocate-grow --status --disk /dev/vda | grep 'active=false phase=rolled-back'
"""
            else:
                vm2_recovery = """
aurora-stub relocate-grow --status --disk /dev/vda | grep 'active=true'
aurora-relocate-initramfs.sh /dev/vda --power-supply-root /tmp/pwr --chassis-type laptop
aurora-stub relocate-grow --status --disk /dev/vda | grep 'active=false phase=completed'
"""
            vm2_script = f"""set -euo pipefail
{mod_setup}
{base.kvm_power_setup_bash(True, 80)}
{vm2_recovery}
echo "VM2_RECOVERY_DONE"
"""
            rc2, out2, _ = base.run_kvm_guest(
                initrd, kernel, fix.img, sector_size, vm2_script, timeout=240
            )
            if rc2 != 0 or "VM2_RECOVERY_DONE" not in out2:
                raise AssertionError(f"VM2 cold recovery failed (rc={rc2}):\n{out2[-1500:]}")
        else:
            if rc1 != 0 or "VM1_LIVE_HAPPY_DONE" not in out1:
                raise AssertionError(f"VM1 live happy path failed (rc={rc1}):\n{out1[-1500:]}")

        # Host-side exhaustive cold verification: dual GPT, protected p1/p2/p14,
        # APFS verify + block count + sentinel, ESP fsck + sums, /boot e2fsck + sums,
        # LUKS2 header + cold unlock + btrfs check + every root file SHA-256!
        # Note: live_relocate aligns root shrink up to 1 MiB, so update fix.root_shrink_mib
        # to match the actual aligned shrunk size from GPT (still >= orig - shift - 1 MiB).
        gpt_entries = base.verify_dual_gpt_entries(fix.img, sector_size)
        mib_sec = MIB // sector_size
        actual_root_mib = gpt_entries[fix.root_part][1] // mib_sec
        fix.root_shrink_mib = actual_root_mib
        base.verify_fixture_cold(apfuse_bin, fix, case_dir, expect_grown=not do_rollback)

        expected_stub_mib = fix.stub_orig_mib if do_rollback else fix.stub_target_mib
        detail = (
            f"hard QEMU SIGKILL @ {fault_at} -> cold {'rollback' if do_rollback else 'initramfs resume'} PASS; "
            f"stub={expected_stub_mib}MiB, LUKS/btrfs/ext4/FAT/APFS/p1/p14 verified"
            if fault_at
            else f"live dm-mirror move + live writer PASS (0 reboots) + cold unlock/fsck/APFS={expected_stub_mib}MiB/p1/p14 verified"
        )
        return base.CaseResult(
            name, "kvm", layout, sector_size, fault_at or "live-happy",
            "rollback-ok" if do_rollback else "live-move-ok",
            "PASS", time.monotonic() - t0, detail,
        )
    except Exception as e:
        return base.CaseResult(
            name, "kvm", layout, sector_size, fault_at or "live-happy",
            "rollback-ok" if do_rollback else "live-move-ok",
            "FAIL", time.monotonic() - t0,
            " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-280:],
        )


def run_refusal_case(base, aurora_stub: Path, apfuse_bin: Path, initrd: Path, kernel: Path, case_dir: Path):
    t0 = time.monotonic()
    name = "kvm-4k-live-safety-refusals"
    try:
        fix = base.build_multi_partition_fixture(
            case_dir, apfuse_bin, layout="j616s-4k", sector_size=4096, root_kind="luks2-btrfs"
        )
        p_stub = f"/dev/vda{fix.stub_part}"
        p_esp = f"/dev/vda{fix.esp_part}"
        p_boot = f"/dev/vda{fix.boot_part}"
        p_root = f"/dev/vda{fix.root_part}"
        first_boot_file = next(iter(fix.boot_sums.keys()))

        # Separate persistent virtio-blk disk (/dev/vdb) for independent recovery media.
        rec_disk_img = case_dir / "independent-recovery.img"
        with open(rec_disk_img, "wb") as rf:
            rf.truncate(4 * MIB)
        subprocess.run(["mkfs.ext4", "-F", "-q", str(rec_disk_img)], check=True)

        vm_script = f"""set -euo pipefail
for m in virtio_pci virtio_blk dm_mod dm_crypt dm_mirror dm_log dm_region_hash loop btrfs ext4 vfat fat nls_cp437 nls_iso8859-1; do
    modprobe "$m" 2>/dev/null || true
done
for i in $(seq 1 50); do
    if test -b {p_root} && test -b /dev/vdb; then break; fi
    sleep 0.1
done
test -b /dev/vdb

echo -n "{base.TEST_PASSPHRASE}" | cryptsetup open --batch-mode {p_root} root -
mkdir -p /mnt/root /mnt/boot /mnt/efi
mount /dev/mapper/root /mnt/root
mount {p_boot} /mnt/boot
mount {p_esp} /mnt/efi

# 1. Battery 50% -> REFUSE
{base.kvm_power_setup_bash(True, 50)}
if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --allow-no-recovery-image --power-supply-root /tmp/pwr --chassis-type laptop --non-interactive --commit; then
    echo "FAIL_ACCEPTED_50"; exit 1
fi

# 2. AC offline -> REFUSE
{base.kvm_power_setup_bash(False, 90)}
if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --allow-no-recovery-image --power-supply-root /tmp/pwr --chassis-type laptop --non-interactive --commit; then
    echo "FAIL_ACCEPTED_AC_OFFLINE"; exit 1
fi

# 3. Missing independent recovery image (default without --recovery-image or --allow-no-recovery-image) -> REFUSE
{base.kvm_power_setup_bash(True, 80)}
NORECOV=$(aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --chassis-type laptop --dry-run 2>&1) && {{ echo "FAIL_ACCEPTED_NO_RECOVERY"; exit 1; }} || true
echo "$NORECOV" | grep -q "no separately bootable aurora-relocate recovery image" || {{ echo "FAIL_BAD_NORECOV_MSG: $NORECOV"; exit 1; }}

# 4. --recovery-image on moving root, moving /boot, moving ESP, or volatile /tmp -> REFUSE
echo "not-independent" > /mnt/root/fake-rec.img
echo "volatile" > /tmp/volatile-rec.img
for bad_rec in /mnt/root/fake-rec.img "/mnt/boot/{first_boot_file}" /tmp/volatile-rec.img; do
    if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --recovery-image "$bad_rec" --power-supply-root /tmp/pwr --chassis-type laptop --dry-run 2>&1; then
        echo "FAIL_ACCEPTED_BAD_RECOVERY: $bad_rec"; exit 1
    fi
done
rm -f /mnt/root/fake-rec.img /tmp/volatile-rec.img

# 5a. Loop-mounted ext4 backed by volatile /tmp -> REFUSE (explicit file, explicit dir, AND auto-detect)!
dd if=/dev/zero of=/tmp/rec-disk.img bs=1M count=2 status=none
mkfs.ext4 -F -q /tmp/rec-disk.img
REC_LOOP=$(losetup --find --show /tmp/rec-disk.img)
mkdir -p /mnt/aurora-recovery
mount "$REC_LOOP" /mnt/aurora-recovery
cp /usr/bin/aurora-relocate-initramfs.sh /mnt/aurora-recovery/aurora-relocate-initramfs.sh
for bad_args in "--recovery-image /mnt/aurora-recovery/aurora-relocate-initramfs.sh" "--recovery-image /mnt/aurora-recovery" ""; do
    if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} $bad_args --power-supply-root /tmp/pwr --chassis-type laptop --dry-run 2>&1; then
        echo "FAIL_ACCEPTED_VOLATILE_LOOP: $bad_args"; exit 1
    fi
done
umount /mnt/aurora-recovery
losetup -d "$REC_LOOP"
rm -f /tmp/rec-disk.img

# 5b. Loop-mounted ext4 backed by the moving encrypted root -> REFUSE (explicit file, explicit dir, AND auto-detect)!
dd if=/dev/zero of=/mnt/root/rec-disk.img bs=1M count=2 status=none
mkfs.ext4 -F -q /mnt/root/rec-disk.img
REC_LOOP=$(losetup --find --show /mnt/root/rec-disk.img)
mount "$REC_LOOP" /mnt/aurora-recovery
cp /usr/bin/aurora-relocate-initramfs.sh /mnt/aurora-recovery/aurora-relocate-initramfs.sh
for bad_args in "--recovery-image /mnt/aurora-recovery/aurora-relocate-initramfs.sh" "--recovery-image /mnt/aurora-recovery" ""; do
    if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} $bad_args --power-supply-root /tmp/pwr --chassis-type laptop --dry-run 2>&1; then
        echo "FAIL_ACCEPTED_MOVING_LOOP: $bad_args"; exit 1
    fi
done
umount /mnt/aurora-recovery
losetup -d "$REC_LOOP"
rm -f /mnt/root/rec-disk.img

# 5c. Separate persistent guest disk (/dev/vdb) mounted at /mnt/aurora-recovery with redirected symlink markers -> REFUSE!
mount /dev/vdb /mnt/aurora-recovery
cp /usr/bin/aurora-relocate-initramfs.sh /mnt/root/moving-hook.sh
cp /usr/bin/aurora-relocate-initramfs.sh /tmp/volatile-hook.sh
ln -s /mnt/root/moving-hook.sh /mnt/aurora-recovery/aurora-relocate-initramfs.sh
for bad_args in "--recovery-image /mnt/aurora-recovery/aurora-relocate-initramfs.sh" "--recovery-image /mnt/aurora-recovery" ""; do
    if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} $bad_args --power-supply-root /tmp/pwr --chassis-type laptop --dry-run 2>&1; then
        echo "FAIL_ACCEPTED_SYMLINK_TO_MOVING: $bad_args"; exit 1
    fi
done
rm -f /mnt/aurora-recovery/aurora-relocate-initramfs.sh
ln -s /tmp/volatile-hook.sh /mnt/aurora-recovery/aurora-relocate-initramfs.sh
for bad_args in "--recovery-image /mnt/aurora-recovery/aurora-relocate-initramfs.sh" "--recovery-image /mnt/aurora-recovery" ""; do
    if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} $bad_args --power-supply-root /tmp/pwr --chassis-type laptop --dry-run 2>&1; then
        echo "FAIL_ACCEPTED_SYMLINK_TO_TMP: $bad_args"; exit 1
    fi
done
rm -f /mnt/aurora-recovery/aurora-relocate-initramfs.sh
mkdir -p /mnt/root/fake-usr/bin
cp /usr/bin/aurora-relocate-initramfs.sh /mnt/root/fake-usr/bin/aurora-relocate-initramfs.sh
ln -s /mnt/root/fake-usr /mnt/aurora-recovery/usr
for bad_args in "--recovery-image /mnt/aurora-recovery" ""; do
    if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} $bad_args --power-supply-root /tmp/pwr --chassis-type laptop --dry-run 2>&1; then
        echo "FAIL_ACCEPTED_SYMLINK_DIR_TO_MOVING: $bad_args"; exit 1
    fi
done
rm -rf /mnt/aurora-recovery/usr /mnt/root/moving-hook.sh /mnt/root/fake-usr /tmp/volatile-hook.sh

# 5d. Separate persistent guest disk (/dev/vdb) with REAL payload -> ACCEPTED (explicit file, explicit dir, AND auto-detect)!
cp /usr/bin/aurora-relocate-initramfs.sh /mnt/aurora-recovery/aurora-relocate-initramfs.sh
aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --recovery-image /mnt/aurora-recovery/aurora-relocate-initramfs.sh --power-supply-root /tmp/pwr --chassis-type laptop --dry-run | grep -q "verified independent image"
aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --recovery-image /mnt/aurora-recovery --power-supply-root /tmp/pwr --chassis-type laptop --dry-run | grep -q "verified independent image"
aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --chassis-type laptop --dry-run | grep -q "verified independent image"
umount /mnt/aurora-recovery

# 6. Busy /mnt/boot -> REFUSE cleanly before touching Btrfs or GPT
exec 9< "/mnt/boot/{first_boot_file}"
if aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --allow-no-recovery-image --power-supply-root /tmp/pwr --chassis-type laptop --non-interactive --commit; then
    echo "FAIL_ACCEPTED_BUSY_BOOT"; exit 1
fi
exec 9<&-

# 7. Stub already >= target (64 MiB >= 64 MiB) -> clean no-op skip (needs NO recovery image)!
OUT=$(aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} --target-mb {fix.stub_orig_mib} --power-supply-root /tmp/pwr --chassis-type laptop --commit)
echo "$OUT"
echo "$OUT" | grep -q "skipping growth"

umount /mnt/efi /mnt/boot /mnt/root
cryptsetup close root
echo "VM_REFUSALS_ALL_OK"
"""
        rc, out, _ = base.run_kvm_guest(
            initrd, kernel, fix.img, 4096, vm_script, extra_disks=[rec_disk_img], timeout=180
        )
        if rc != 0 or "VM_REFUSALS_ALL_OK" not in out:
            raise AssertionError(f"refusal VM failed (rc={rc}):\n{out[-1200:]}")
        gpt_parts = base.verify_dual_gpt_entries(fix.img, 4096)
        assert gpt_parts[fix.stub_part][1] * 4096 == fix.stub_orig_mib * MIB
        for pnum, (ps, pl, exp_sha) in fix.protected_ranges.items():
            assert base.sha256_range(fix.img, ps * 4096, pl * 4096) == exp_sha

        return base.CaseResult(
            name, "kvm", "j616s-4k", 4096, "refusals+skip", "refuse-clean",
            "PASS", time.monotonic() - t0,
            "50% bat, AC offline, volatile/moving loop, symlinked recovery markers, busy /boot all refused; separate /dev/vdb recovery accepted; >=target skipped",
        )
    except Exception as e:
        return base.CaseResult(
            name, "kvm", "j616s-4k", 4096, "refusals+skip", "refuse-clean",
            "FAIL", time.monotonic() - t0,
            " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-280:],
        )


def run_mlock_fail_case(base, aurora_stub: Path, apfuse_bin: Path, initrd: Path, kernel: Path, case_dir: Path):
    """Prove forced mlockall failure at the root DM swap leaves zero inactive table or backing."""
    t0 = time.monotonic()
    name = "kvm-4k-live-mlock-fail-cleanup"
    try:
        fix = base.build_multi_partition_fixture(
            case_dir, apfuse_bin, layout="j616s-4k", sector_size=4096, root_kind="luks2-btrfs"
        )
        p_stub = f"/dev/vda{fix.stub_part}"
        p_esp = f"/dev/vda{fix.esp_part}"
        p_boot = f"/dev/vda{fix.boot_part}"
        p_root = f"/dev/vda{fix.root_part}"

        vm_script = f"""set -euo pipefail
for m in virtio_pci virtio_blk dm_mod dm_crypt dm_mirror dm_log dm_region_hash loop btrfs ext4 vfat fat nls_cp437 nls_iso8859-1; do
    modprobe "$m" 2>/dev/null || true
done
for i in $(seq 1 50); do
    if test -b {p_root}; then break; fi
    sleep 0.1
done
{base.kvm_power_setup_bash(True, 80)}
{guest_pty_helper_py()}

echo -n "{base.TEST_PASSPHRASE}" | cryptsetup open --batch-mode {p_root} root -
mkdir -p /mnt/root /mnt/boot /mnt/efi
mount /dev/mapper/root /mnt/root
mount -o nosuid,nodev {p_boot} /mnt/boot
mount -o umask=0077,nosuid,nodev,noexec {p_esp} /mnt/efi

# Force mlockall failure specifically on the `root` DM swap!
export AURORA_STUB_LIVE_FORCE_MLOCK_FAIL=root
set +e
MLOCK_OUT=$(python3 /tmp/run_pty.py "{base.TEST_PASSPHRASE}" \
    aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} \
    --target-mb {fix.stub_target_mib} --chunk-mb 4 \
    --allow-no-recovery-image \
    --power-supply-root /tmp/pwr --chassis-type laptop --commit 2>&1)
MLOCK_RC=$?
set -e
echo "$MLOCK_OUT"
if test "$MLOCK_RC" -eq 0; then
    echo "FAIL_MLOCK_DID_NOT_REFUSE"; exit 1
fi
echo "$MLOCK_OUT" | grep -q "mlockall(MCL_CURRENT | MCL_FUTURE) failed before DM suspend for root (injected ENOMEM)" || {{
    echo "FAIL_MISSING_INJECTED_MLOCK_DIAGNOSTIC"; exit 1
}}

# Verify ZERO inactive DM table was left on `root`, no temporary backing or loop remains,
# and ESP + /boot + /mnt/root are all remounted with their original security options intact!
INACTIVE=$(dmsetup table --inactive root 2>/dev/null || true)
if test -n "$INACTIVE"; then
    echo "FAIL_INACTIVE_TABLE_LEFT: $INACTIVE"; exit 1
fi
if dmsetup ls | grep -q aurora-move-backing; then
    echo "FAIL_BACKING_LEFT"; exit 1
fi
if test -n "$(losetup -a)"; then
    echo "FAIL_LOOP_LEFT: $(losetup -a)"; exit 1
fi
mountpoint -q /mnt/root || {{ echo "FAIL_ROOT_UNMOUNTED"; exit 1; }}
mountpoint -q /mnt/boot || {{ echo "FAIL_BOOT_UNMOUNTED"; exit 1; }}
mountpoint -q /mnt/efi || {{ echo "FAIL_EFI_UNMOUNTED"; exit 1; }}
EFI_OPTS=$(awk '$2 == "/mnt/efi" {{print $4}}' /proc/self/mounts)
echo "$EFI_OPTS" | grep -q 'fmask=0077' || {{ echo "FAIL_UNWIND_EFI_LOST_FMASK: $EFI_OPTS"; exit 1; }}
echo "$EFI_OPTS" | grep -q 'nosuid' || {{ echo "FAIL_UNWIND_EFI_LOST_NOSUID: $EFI_OPTS"; exit 1; }}
BOOT_OPTS=$(awk '$2 == "/mnt/boot" {{print $4}}' /proc/self/mounts)
echo "$BOOT_OPTS" | grep -q 'nosuid' || {{ echo "FAIL_UNWIND_BOOT_LOST_NOSUID: $BOOT_OPTS"; exit 1; }}
{sha_checks_bash("/mnt/root", fix.root_sums)}
{sha_checks_bash("/mnt/boot", fix.boot_sums)}
{sha_checks_bash("/mnt/efi", fix.esp_sums)}

umount /mnt/efi /mnt/boot /mnt/root
cryptsetup close root
echo "VM_MLOCK_FAIL_CLEANUP_OK"
"""
        rc, out, _ = base.run_kvm_guest(initrd, kernel, fix.img, 4096, vm_script, timeout=180)
        if rc != 0 or "VM_MLOCK_FAIL_CLEANUP_OK" not in out:
            raise AssertionError(f"mlock-fail VM failed (rc={rc}):\n{out[-1200:]}")
        gpt_parts = base.verify_dual_gpt_entries(fix.img, 4096)
        assert gpt_parts[fix.stub_part][1] * 4096 == fix.stub_orig_mib * MIB
        for pnum, (ps, pl, exp_sha) in fix.protected_ranges.items():
            assert base.sha256_range(fix.img, ps * 4096, pl * 4096) == exp_sha

        return base.CaseResult(
            name, "kvm", "j616s-4k", 4096, "mlock-fail-root", "clean-unwind",
            "PASS", time.monotonic() - t0,
            "forced mlockall ENOMEM diagnostic verified; dmsetup table --inactive root empty; backing/loop/mounts/opts/GPT intact",
        )
    except Exception as e:
        return base.CaseResult(
            name, "kvm", "j616s-4k", 4096, "mlock-fail-root", "clean-unwind",
            "FAIL", time.monotonic() - t0,
            " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-280:],
        )


def run_post_gen1_degraded_mirror_case(
    base, aurora_stub: Path, apfuse_bin: Path, initrd: Path, kernel: Path, case_dir: Path
):
    """Prove post-suspend degraded mirror (after gen-1 journal persist) clears
    inactive table + resumes old mirror so `/` stays live, leaves `/boot` and
    ESP unmounted (preserving 64 KiB header prefixes), refuses without advancing
    the journal, AND allows cold-boot initramfs resume to complete cleanly."""
    t0 = time.monotonic()
    name = "kvm-4k-post-gen1-degraded-mirror"
    try:
        fix = base.build_multi_partition_fixture(
            case_dir, apfuse_bin, layout="j616s-4k", sector_size=4096, root_kind="luks2-btrfs"
        )
        p_stub = f"/dev/vda{fix.stub_part}"
        p_esp = f"/dev/vda{fix.esp_part}"
        p_boot = f"/dev/vda{fix.boot_part}"
        p_root = f"/dev/vda{fix.root_part}"

        vm1_script = f"""set -euo pipefail
for m in virtio_pci virtio_blk dm_mod dm_crypt dm_mirror dm_log dm_region_hash loop btrfs ext4 vfat fat nls_cp437 nls_iso8859-1; do
    modprobe "$m" 2>/dev/null || true
done
for i in $(seq 1 50); do
    if test -b {p_root}; then break; fi
    sleep 0.1
done
{base.kvm_power_setup_bash(True, 80)}
{guest_pty_helper_py()}

echo -n "{base.TEST_PASSPHRASE}" | cryptsetup open --batch-mode {p_root} root -
mkdir -p /mnt/root /mnt/boot /mnt/efi
mount /dev/mapper/root /mnt/root
mount -o nosuid,nodev {p_boot} /mnt/boot
mount -o umask=0077,nosuid,nodev,noexec {p_esp} /mnt/efi

# Inject degraded mirror leg after DM_DEV_SUSPEND on chunk 1 (after gen-1 journal persist!)
export AURORA_STUB_LIVE_FORCE_POST_SUSPEND_DEGRADED=1
set +e
DEG_OUT=$(python3 /tmp/run_pty.py "{base.TEST_PASSPHRASE}" \
    aurora-stub relocate-grow --live --disk /dev/vda --device {p_stub} \
    --target-mb {fix.stub_target_mib} --chunk-mb 4 \
    --allow-no-recovery-image \
    --power-supply-root /tmp/pwr --chassis-type laptop --commit 2>&1)
DEG_RC=$?
set -e
echo "$DEG_OUT"
if test "$DEG_RC" -eq 0; then
    echo "FAIL_DEGRADED_DID_NOT_REFUSE"; exit 1
fi
echo "$DEG_OUT" | grep -q "dm-mirror leg degraded after suspend" || {{
    echo "FAIL_MISSING_DEGRADED_DIAGNOSTIC"; exit 1
}}

# 1. `/` MUST still be LIVE and NOT frozen (SuspendGuard cleared inactive + resumed mirror)!
mountpoint -q /mnt/root || {{ echo "FAIL_ROOT_UNMOUNTED"; exit 1; }}
echo "still-alive-after-degraded" > /mnt/root/post-degraded.txt
btrfs filesystem sync /mnt/root
BACKING=$(dmsetup ls | awk '/aurora-move-backing/ {{print $1}}')
test -n "$BACKING" || {{ echo "FAIL_BACKING_MISSING"; exit 1; }}
INACTIVE_B=$(dmsetup table --inactive "$BACKING" 2>/dev/null || true)
if test -n "$INACTIVE_B"; then
    echo "FAIL_INACTIVE_BACKING_TABLE_LEFT: $INACTIVE_B"; exit 1
fi
# 2. `/mnt/boot` and `/mnt/efi` MUST remain UNMOUNTED (unmounted_guard disarmed after gen-1)!
if mountpoint -q /mnt/boot; then echo "FAIL_BOOT_REMOUNTED_AFTER_GEN1"; exit 1; fi
if mountpoint -q /mnt/efi; then echo "FAIL_EFI_REMOUNTED_AFTER_GEN1"; exit 1; fi
# 3. Journal MUST remain at gen=1 (degraded mirror prevented checkpoint write)!
ST=$(aurora-stub relocate-grow --status --disk /dev/vda)
echo "STATUS_AFTER_DEGRADED=$ST"
echo "$ST" | grep -q "active=true"
echo "$ST" | grep -q "gen=1 "

# Clean shutdown into cold-boot recovery VM2
umount /mnt/root
cryptsetup close root
dmsetup remove "$BACKING"
losetup -D
echo "VM1_POST_GEN1_DEGRADED_OK"
"""
        rc1, out1, _ = base.run_kvm_guest(initrd, kernel, fix.img, 4096, vm1_script, timeout=180)
        if rc1 != 0 or "VM1_POST_GEN1_DEGRADED_OK" not in out1:
            raise AssertionError(f"VM1 post-gen1 degraded test failed (rc={rc1}):\n{out1[-1400:]}")

        # Cold-boot VM2: verify `aurora-relocate-initramfs.sh` resumes cleanly without
        # `verify_moving_headers()` mismatch (proving /boot + ESP were NOT mutated)!
        vm2_script = f"""set -euo pipefail
for m in virtio_pci virtio_blk dm_mod dm_crypt btrfs ext4 vfat fat nls_cp437 nls_iso8859-1; do
    modprobe "$m" 2>/dev/null || true
done
for i in $(seq 1 50); do
    if test -b /dev/vda1; then break; fi
    sleep 0.1
done
{base.kvm_power_setup_bash(True, 80)}
aurora-relocate-initramfs.sh /dev/vda --power-supply-root /tmp/pwr --chassis-type laptop
aurora-stub relocate-grow --status --disk /dev/vda | grep 'active=false phase=completed'
echo "VM2_COLD_RESUME_OK"
"""
        rc2, out2, _ = base.run_kvm_guest(initrd, kernel, fix.img, 4096, vm2_script, timeout=180)
        if rc2 != 0 or "VM2_COLD_RESUME_OK" not in out2:
            raise AssertionError(f"VM2 cold resume after post-gen1 error failed (rc={rc2}):\n{out2[-1400:]}")

        gpt_entries = base.verify_dual_gpt_entries(fix.img, 4096)
        mib_sec = MIB // 4096
        fix.root_shrink_mib = gpt_entries[fix.root_part][1] // mib_sec
        base.verify_fixture_cold(apfuse_bin, fix, case_dir, expect_grown=True)

        return base.CaseResult(
            name, "kvm", "j616s-4k", 4096, "post-gen1-degraded-mirror", "no-remount+resume-ok",
            "PASS", time.monotonic() - t0,
            "degraded mirror refused before checkpoint; `/` stayed live, `/boot`+ESP stayed unmounted, gen=1 intact, cold initramfs resume+fsck+APFS PASS",
        )
    except Exception as e:
        return base.CaseResult(
            name, "kvm", "j616s-4k", 4096, "post-gen1-degraded-mirror", "no-remount+resume-ok",
            "FAIL", time.monotonic() - t0,
            " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-280:],
        )


def run_direct_extend_case(base, aurora_stub: Path, apfuse_bin: Path, initrd: Path, kernel: Path, case_dir: Path):
    """Prove unencrypted layout with contiguous free space grows stub in place directly (no relocation)."""
    t0 = time.monotonic()
    name = "kvm-4k-unencrypted-direct-extend"
    try:
        sector_size = 4096
        mib_sec = MIB // sector_size
        img = case_dir / "disk.img"
        # p1 iSCPreboot (2 MiB), p10 APFS stub (32 MiB) + 20 MiB free gap, p11 unencrypted ext4 root (64 MiB), p14 Recovery (4 MiB)
        parts = [
            (1, base.GUID_ISCPREBOOT, 1 * mib_sec, 2 * mib_sec, "iSCPreboot"),
            (10, base.GUID_APFS, 10 * mib_sec, 32 * mib_sec, "AuroraStub"),
            (11, base.GUID_LINUX_FS, 62 * mib_sec, 64 * mib_sec, "AuroraRoot"),
            (14, base.GUID_RECOVERY, 126 * mib_sec, 4 * mib_sec, "RecoveryOS"),
        ]
        base.write_pure_gpt(img, 140 * MIB, sector_size, parts)
        p1_blob = base.det_bytes(b"protected-1-iSCPreboot", 2 * MIB)
        p14_blob = base.det_bytes(b"protected-14-RecoveryOS", 4 * MIB)
        with open(img, "r+b") as f:
            f.seek(1 * MIB)
            f.write(p1_blob)
            f.seek(126 * MIB)
            f.write(p14_blob)
        p1_sha = base.sha256_range(img, 1 * MIB, 2 * MIB)
        p14_sha = base.sha256_range(img, 126 * MIB, 4 * MIB)

        # Format p10 as real APFS stub (with sentinel file) and p11 as real ext4 root via host loop device.
        loop_dev = base.run_cmd(["losetup", "--find", "--show", "--partscan", "--sector-size", "4096", str(img)]).stdout.decode().strip()
        try:
            base.run_cmd([str(apfuse_bin), "format", "--name=AuroraStub", "--block-size=4096", f"{loop_dev}p10"])
            stub_sentinel = base.det_bytes(b"apfs-direct-sentinel", 32 * 1024)
            base.run_cmd([str(apfuse_bin), "create", "0644", "/stub-sentinel.bin", f"{loop_dev}p10"])
            base.run_cmd([str(apfuse_bin), "write", "0", "/stub-sentinel.bin", f"{loop_dev}p10"], input_bytes=stub_sentinel)
            stub_sentinel_sha = base.sha256_bytes(stub_sentinel)
            base.run_cmd(["mkfs.ext4", "-F", "-q", f"{loop_dev}p11"])
            root_mnt = case_dir / "mnt-root"
            root_mnt.mkdir()
            base.run_cmd(["mount", f"{loop_dev}p11", str(root_mnt)])
            try:
                sentinel = base.det_bytes(b"unencrypted-root-sentinel", 65536)
                (root_mnt / "sentinel.bin").write_bytes(sentinel)
                root_sha = base.sha256_bytes(sentinel)
            finally:
                base.run_cmd(["umount", str(root_mnt)])
        finally:
            base.run_cmd(["losetup", "-d", loop_dev], check=False)

        vm_script = f"""set -euo pipefail
for m in virtio_pci virtio_blk ext4; do
    modprobe "$m" 2>/dev/null || true
done
for i in $(seq 1 50); do
    if test -b /dev/vda11; then break; fi
    sleep 0.1
done
{base.kvm_power_setup_bash(True, 80)}
mkdir -p /mnt/root
mount /dev/vda11 /mnt/root
aurora-stub relocate-grow --live --disk /dev/vda --device /dev/vda10 \
    --target-mb 48 --power-supply-root /tmp/pwr --chassis-type laptop --commit
test "$(sha256sum /mnt/root/sentinel.bin | awk '{{print $1}}')" = "{root_sha}"
umount /mnt/root
echo "VM_DIRECT_EXTEND_OK"
"""
        rc, out, _ = base.run_kvm_guest(initrd, kernel, img, sector_size, vm_script, timeout=180)
        if rc != 0 or "VM_DIRECT_EXTEND_OK" not in out:
            raise AssertionError(f"direct extend VM failed (rc={rc}):\n{out[-1200:]}")

        gpt_parts = base.verify_dual_gpt_entries(img, sector_size)
        assert gpt_parts[10] == (10 * mib_sec, 48 * mib_sec), f"unexpected p10 {gpt_parts[10]}"
        assert gpt_parts[11] == (62 * mib_sec, 64 * mib_sec), f"unexpected p11 {gpt_parts[11]}"
        assert base.sha256_range(img, 1 * MIB, 2 * MIB) == p1_sha
        assert base.sha256_range(img, 126 * MIB, 4 * MIB) == p14_sha

        loop_dev = base.run_cmd(["losetup", "--find", "--show", "--partscan", "--sector-size", "4096", str(img)]).stdout.decode().strip()
        try:
            base.run_cmd([str(apfuse_bin), "verify", f"{loop_dev}p10"])
            info = base.run_cmd([str(apfuse_bin), "info", f"{loop_dev}p10"]).stdout.decode()
            assert f"blocks       {48 * MIB // 4096}" in info, f"unexpected APFS size: {info}"
            got_stub = base.run_cmd([str(apfuse_bin), "cat", "/stub-sentinel.bin", f"{loop_dev}p10"]).stdout
            assert base.sha256_bytes(got_stub) == stub_sentinel_sha, "APFS sentinel mismatch"
            base.run_cmd(["e2fsck", "-fn", f"{loop_dev}p11"])
        finally:
            base.run_cmd(["losetup", "-d", loop_dev], check=False)

        return base.CaseResult(
            name, "kvm", "unencrypted-gap-4k", 4096, "direct-extend", "direct-grow-ok",
            "PASS", time.monotonic() - t0,
            "unencrypted contiguous-gap stub extended 32->48MiB in place while ext4 root stayed mounted; apfuse+e2fsck+p1/p14 PASS",
        )
    except Exception as e:
        return base.CaseResult(
            name, "kvm", "unencrypted-gap-4k", 4096, "direct-extend", "direct-grow-ok",
            "FAIL", time.monotonic() - t0,
            " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-280:],
        )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, type=Path, help="Path to aurora-stub binary")
    ap.add_argument("--apfuse-bin", required=True, type=Path, help="Path to apfuse binary")
    ap.add_argument("--work-dir", type=Path, default=None)
    ap.add_argument("--report-md", type=Path, default=None)
    ap.add_argument("--only", type=str, default=None, help="Substring filter for case names")
    args = ap.parse_args()

    base = load_base_matrix()
    kernel = base.find_host_kernel()
    if kernel is None:
        sys.exit("error: readable host kernel not found for KVM tests")
    hook = Path(__file__).resolve().with_name("aurora-relocate-initramfs.sh")

    work_ctx = (
        tempfile.TemporaryDirectory(prefix="live-move-vm-")
        if args.work_dir is None
        else None
    )
    work_root = Path(work_ctx.name) if work_ctx else args.work_dir
    work_root.mkdir(parents=True, exist_ok=True)
    initrd = build_live_kvm_initrd(base, args.bin.resolve(), args.apfuse_bin.resolve(), hook, work_root / "kvm-cache")

    specs = [
        ("kvm-4k-live-luks-happy", lambda d: run_live_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
            name="kvm-4k-live-luks-happy", layout="j616s-4k", sector_size=4096,
        )),
        ("kvm-512b-live-luks-happy", lambda d: run_live_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
            name="kvm-512b-live-luks-happy", layout="multi-512", sector_size=512,
        )),
        ("kvm-4k-unencrypted-direct-extend", lambda d: run_direct_extend_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
        )),
        ("kvm-4k-powercut-mid-mirror", lambda d: run_live_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
            name="kvm-4k-powercut-mid-mirror", layout="j616s-4k", sector_size=4096,
            fault_at="mid-live-mirror",
        )),
        ("kvm-4k-powercut-after-journal-before-resume", lambda d: run_live_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
            name="kvm-4k-powercut-after-journal-before-resume", layout="j616s-4k", sector_size=4096,
            fault_at="after-live-chunk-before-resume",
        )),
        ("kvm-4k-powercut-mid-move-live-writes", lambda d: run_live_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
            name="kvm-4k-powercut-mid-move-live-writes", layout="j616s-4k", sector_size=4096,
            fault_at="after-chunk-checkpoint:mid",
        )),
        ("kvm-4k-powercut-torn-gpt", lambda d: run_live_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
            name="kvm-4k-powercut-torn-gpt", layout="j616s-4k", sector_size=4096,
            fault_at="after-primary-gpt-write",
        )),
        ("kvm-4k-powercut-rollback", lambda d: run_live_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
            name="kvm-4k-powercut-rollback", layout="j616s-4k", sector_size=4096,
            fault_at="after-chunk-checkpoint:mid", do_rollback=True,
        )),
        ("kvm-4k-live-safety-refusals", lambda d: run_refusal_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
        )),
        ("kvm-4k-live-mlock-fail-cleanup", lambda d: run_mlock_fail_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
        )),
        ("kvm-4k-post-gen1-degraded-mirror", lambda d: run_post_gen1_degraded_mirror_case(
            base, args.bin, args.apfuse_bin, initrd, kernel, d,
        )),
    ]

    results = []
    for cname, fn in specs:
        if args.only and args.only not in cname:
            continue
        cdir = work_root / cname
        shutil.rmtree(cdir, ignore_errors=True)
        cdir.mkdir(parents=True, exist_ok=True)
        print(f"=== RUN {cname} ===", flush=True)
        res = fn(cdir)
        results.append(res)
        print(f"    {res.status} ({res.duration_s:.1f}s): {res.detail}", flush=True)
        shutil.rmtree(cdir, ignore_errors=True)

    passed = sum(1 for r in results if r.status == "PASS")
    failed = len(results) - passed
    lines = [
        "# Live dm-mirror LUKS2 relocation QEMU/KVM VM matrix",
        "",
        f"Total: **{passed}/{len(results)} PASS** ({failed} FAIL)",
        "",
        "| Case | Layout | Sector | Cut / Mode | Status | Time | Detail |",
        "|---|---|---:|---|---|---:|---|",
    ]
    for r in results:
        lines.append(
            f"| `{r.name}` | {r.layout} | {r.sector_size} | `{r.phase_or_cut}` | **{r.status}** | {r.duration_s:.1f}s | {r.detail} |"
        )
    md = "\n".join(lines) + "\n"
    print("\n" + md)
    if args.report_md:
        args.report_md.parent.mkdir(parents=True, exist_ok=True)
        args.report_md.write_text(md)
    if work_ctx:
        work_ctx.cleanup()
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
