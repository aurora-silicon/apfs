#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Crash-safe in-place stub grow & partition relocation VM/loop test matrix.

Proves `aurora-stub shrink-root` + `aurora-stub relocate-grow` end-to-end across:
  - Exact J616s 4K layout: protected p1 (iSCPreboot) & p2 (macOS APFS), real
    APFS stub container p10 (grown in place 64 -> 96 MiB), ESP p11 (FAT),
    /boot p12 (ext4), LUKS2+btrfs root p13 (dm-crypt and keyring/systemd-cryptsetup,
    shrunk online then locked offline during raw shift), and protected Apple
    System Recovery p14 (verified byte-for-byte untouched).
  - External A/B journal file mode (`--journal-file`). Use `--journal-vm` on
    virtual storage to run these two cases with a second persistent virtio disk.
    Requires qemu-system-x86_64, a readable running kernel and matching modules.
  - 512B-sector multi-partition layout (APFS stub + ESP + /boot + LUKS2+btrfs).
  - Plain Btrfs root and plain offline ext4 root layouts behind APFS stub + ESP.
  - Power-cut injection at EVERY phase boundary (after-journal-init,
    mid-chunk-before-checkpoint, mid-LUKS p13, mid-/boot p12, mid-ESP p11,
    after-copy-complete, after-primary-gpt-write [torn dual GPT],
    after-gpt-update, after-apfs-grow) followed by cold boot + initramfs
    `aurora-relocate-initramfs.sh` resume (LUKS kept locked) + unlock + full
    fsck/apfuse/SHA-256 verification.
  - Crash-safe rollback (`--rollback`) from mid-shift and torn-GPT interruptions,
    including a second power-cut injected DURING rollback (`mid-rollback-chunk`)
    resumed cleanly by the initramfs hook.
  - Strict safety & power refusals (zero disk modification, raw image SHA-256
    unchanged): battery 50%, missing battery capacity, AC offline, 51% + AC
    control, mid-move AC drop + resume after restore, unlocked LUKS root,
    mounted ESP, and insufficient tail space.

Run `--backend image --bin PATH` without root for synthetic GPT and LUKS2
recovery, including partial sectors, repeated interruption and late telemetry.
These tests skip APFS growth. They also run before the loop suite.

Supports `--backend loop` (GitHub Actions CI + local) and `--backend kvm`
(real QEMU/KVM guests with virtio-blk 4K/512B disks and real QEMU SIGKILL
power-cut injection).
"""

import argparse
import errno
import fcntl
import gzip
import hashlib
import os
import pty
import re
import select
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import uuid
import zlib
from dataclasses import dataclass
from pathlib import Path

MIB = 1024 * 1024
TEST_PASSPHRASE = "aurora-relocate-matrix-pass"

# Raw GPT mixed-endian type GUIDs
GUID_ISCPREBOOT = "69646961-6700-11AA-AA11-00306543ECAC"
GUID_APFS = "7C3457EF-0000-11AA-AA11-00306543ECAC"
GUID_ESP = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
GUID_LINUX_FS = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
GUID_RECOVERY = "52637672-7900-11AA-AA11-00306543ECAC"

KVM_PROGRAMS = [
    "bash", "sh", "mount", "umount", "sync", "sleep", "cat", "awk", "sed",
    "grep", "dd", "sha256sum", "mkdir", "rm", "chmod", "ln", "ls", "stat",
    "true", "false", "modprobe", "insmod", "blockdev", "partx", "sfdisk", "blkid",
    "lsblk", "findmnt", "keyctl", "dmsetup", "cryptsetup", "btrfs", "e2fsck",
    "resize2fs", "dumpe2fs", "fsck.fat", "udevadm", "python3",
]

KVM_MODULES = [
    "virtio_pci", "virtio_blk", "dm_mod", "dm_crypt", "btrfs", "ext4",
    "vfat", "fat", "nls_cp437", "nls_iso8859-1", "af_alg", "algif_skcipher",
    "aesni_intel", "essiv", "sha256_generic", "xts",
]


@dataclass
class CaseResult:
    name: str
    backend: str
    layout: str
    sector_size: int
    phase_or_cut: str
    expected: str
    status: str
    duration_s: float
    detail: str


def run_cmd(argv, *, input_bytes=None, check=True, env=None, timeout=240):
    p = subprocess.run(
        argv,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=timeout,
    )
    if check and p.returncode != 0:
        err = (p.stderr or p.stdout).decode(errors="replace").strip()
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(argv)}\n{err}")
    return p


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sync_path(path: Path):
    """Sync only the target file or mountpoint instead of a global host-wide sync."""
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sha256_range(path: Path, offset: int, length: int) -> str:
    h = hashlib.sha256()
    rem = length
    with open(path, "rb") as f:
        f.seek(offset)
        while rem > 0:
            chunk = f.read(min(rem, 1024 * 1024))
            if not chunk:
                raise EOFError(f"short read at offset {offset} on {path}")
            h.update(chunk)
            rem -= len(chunk)
    return h.hexdigest()


def guid_to_gpt_bytes(guid_str: str) -> bytes:
    return uuid.UUID(guid_str).bytes_le


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def write_pure_gpt(
    img: Path,
    disk_bytes: int,
    sector_size: int,
    partitions: list[tuple[int, str, int, int, str]],
    disk_guid_str: str | None = None,
):
    """Write a compliant protective MBR + dual primary/backup GPT directly in Python.

    Each tuple in `partitions` is `(part_num_1based, type_guid_str, start_lba, size_sectors, name)`.
    Works identically on util-linux 2.39 and 2.40+ for both 512B and 4096B sectors,
    and supports sparse partition slot numbers (e.g. p1, p2, p10, p11, p12, p13, p14).
    """
    assert disk_bytes % sector_size == 0
    total_lbas = disk_bytes // sector_size
    num_entries = 128
    entry_size = 128
    arr_len = num_entries * entry_size
    arr_sectors = (arr_len + sector_size - 1) // sector_size
    first_usable = 2 + arr_sectors
    last_usable = total_lbas - 2 - arr_sectors

    disk_guid = uuid.UUID(disk_guid_str).bytes_le if disk_guid_str else uuid.uuid4().bytes_le

    arr = bytearray(arr_len)
    for pnum, tguid, start_lba, size_sec, pname in partitions:
        assert 1 <= pnum <= num_entries
        end_lba = start_lba + size_sec - 1
        assert first_usable <= start_lba <= end_lba <= last_usable, (
            f"p{pnum} [{start_lba}..{end_lba}] outside usable [{first_usable}..{last_usable}]"
        )
        off = (pnum - 1) * entry_size
        arr[off:off + 16] = guid_to_gpt_bytes(tguid)
        arr[off + 16:off + 32] = uuid.uuid4().bytes_le
        struct.pack_into("<QQQ", arr, off + 32, start_lba, end_lba, 0)
        name_u16 = pname.encode("utf-16le")[:72]
        arr[off + 56:off + 56 + len(name_u16)] = name_u16

    arr_crc = crc32_ieee(arr)

    def make_hdr(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
        hdr = bytearray(sector_size)
        hdr[0:8] = b"EFI PART"
        struct.pack_into("<II", hdr, 8, 0x00010000, 92)
        struct.pack_into("<QQQQ", hdr, 24, my_lba, alt_lba, first_usable, last_usable)
        hdr[56:72] = disk_guid
        struct.pack_into("<QIII", hdr, 72, entries_lba, num_entries, entry_size, arr_crc)
        hcrc = crc32_ieee(hdr[:92])
        struct.pack_into("<I", hdr, 16, hcrc)
        return bytes(hdr)

    # Protective MBR in LBA 0
    mbr = bytearray(sector_size)
    mbr[446 + 4] = 0xEE  # GPT protective partition type
    struct.pack_into("<II", mbr, 446 + 8, 1, min(total_lbas - 1, 0xFFFFFFFF))
    mbr[510] = 0x55
    mbr[511] = 0xAA

    pri_hdr = make_hdr(1, total_lbas - 1, 2)
    bak_entries_lba = (total_lbas - 1) - arr_sectors
    bak_hdr = make_hdr(total_lbas - 1, 1, bak_entries_lba)

    with open(img, "wb") as f:
        f.truncate(disk_bytes)
        f.seek(0)
        f.write(mbr)
        f.seek(sector_size)
        f.write(pri_hdr)
        f.seek(2 * sector_size)
        f.write(arr)
        f.seek(bak_entries_lba * sector_size)
        f.write(arr)
        f.seek((total_lbas - 1) * sector_size)
        f.write(bak_hdr)
        f.flush()
        os.fsync(f.fileno())


def verify_dual_gpt_entries(img: Path, sector_size: int) -> dict[int, tuple[int, int]]:
    """Verify both primary and backup GPT copies independently and return {part_num: (start_lba, size_sectors)}."""
    size = img.stat().st_size
    total_lbas = size // sector_size
    with open(img, "rb") as f:
        f.seek(sector_size)
        pri_hdr = f.read(sector_size)
        f.seek((total_lbas - 1) * sector_size)
        bak_hdr = f.read(sector_size)

        def parse_hdr(hdr: bytes, exp_my_lba: int, label: str):
            if hdr[:8] != b"EFI PART":
                raise AssertionError(f"{label} GPT missing EFI PART")
            hsz, stored = struct.unpack_from("<II", hdr, 12)
            copy = bytearray(hdr[:hsz])
            copy[16:20] = b"\x00\x00\x00\x00"
            if crc32_ieee(copy) != stored:
                raise AssertionError(f"{label} GPT header CRC32 mismatch")
            my_lba, alt_lba = struct.unpack_from("<QQ", hdr, 24)
            elba, num_ent, ent_sz, acrc = struct.unpack_from("<QIII", hdr, 72)
            if my_lba != exp_my_lba:
                raise AssertionError(f"{label} GPT my_lba={my_lba} != {exp_my_lba}")
            return alt_lba, elba, num_ent, ent_sz, acrc

        p_alt, p_elba, p_num, p_esz, p_acrc = parse_hdr(pri_hdr, 1, "primary")
        b_alt, b_elba, b_num, b_esz, b_acrc = parse_hdr(bak_hdr, total_lbas - 1, "backup")
        if p_alt != total_lbas - 1 or b_alt != 1:
            raise AssertionError("GPT alternate LBA pointers inconsistent")
        if (p_num, p_esz, p_acrc) != (b_num, b_esz, b_acrc):
            raise AssertionError("primary and backup GPT array metadata disagree")

        arr_len = p_num * p_esz
        f.seek(p_elba * sector_size)
        p_arr = f.read(arr_len)
        f.seek(b_elba * sector_size)
        b_arr = f.read(arr_len)
        if crc32_ieee(p_arr) != p_acrc or crc32_ieee(b_arr) != b_acrc or p_arr != b_arr:
            raise AssertionError("primary and backup GPT partition arrays invalid or differ")

        out: dict[int, tuple[int, int]] = {}
        for idx in range(p_num):
            off = idx * p_esz
            if p_arr[off:off + 16] == b"\x00" * 16:
                continue
            start_lba, end_lba = struct.unpack_from("<QQ", p_arr, off + 32)
            out[idx + 1] = (start_lba, end_lba - start_lba + 1)
        return out


def write_synthetic_power(
    root: Path,
    *,
    ac_online: bool | None = True,
    battery_cap: int | None | str = 80,
    battery_present: int | None = 1,
    peripheral_only: bool = False,
    unknown_type: bool = False,
):
    """Create a synthetic /sys/class/power_supply directory."""
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    if ac_online is not None:
        (root / "AC").mkdir(parents=True)
        (root / "AC" / "type").write_text("Mains\n")
        (root / "AC" / "online").write_text("1\n" if ac_online else "0\n")
    if peripheral_only:
        (root / "hid-mouse").mkdir(parents=True)
        (root / "hid-mouse" / "type").write_text("Battery\n")
        (root / "hid-mouse" / "scope").write_text("Device\n")
        (root / "hid-mouse" / "capacity").write_text("90\n")
        return
    if unknown_type:
        (root / "mystery").mkdir(parents=True)
        (root / "mystery" / "type").write_text("Unknown\n")
        (root / "mystery" / "capacity").write_text("90\n")
        return
    if battery_cap != "none":
        (root / "BAT0").mkdir(parents=True)
        (root / "BAT0" / "type").write_text("Battery\n")
        if battery_present is not None:
            (root / "BAT0" / "present").write_text(f"{battery_present}\n")
        if battery_cap is not None:
            (root / "BAT0" / "capacity").write_text(f"{battery_cap}\n")


def find_systemd_cryptsetup() -> str | None:
    for cand in (
        "/usr/lib/systemd/systemd-cryptsetup",
        "/lib/systemd/systemd-cryptsetup",
        "/usr/bin/systemd-cryptsetup",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("systemd-cryptsetup")


def run_with_pty(argv, *, passphrase_reply: bytes, env=None, timeout=120):
    master_fd, slave_fd = pty.openpty()
    replied = False
    captured = bytearray()

    def preexec():
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        argv, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
        preexec_fn=preexec, env=env, close_fds=True,
    )
    os.close(slave_fd)
    deadline = time.monotonic() + timeout
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                proc.kill()
                raise TimeoutError(f"PTY command timed out: {' '.join(argv)}")
            r, _, _ = select.select([master_fd], [], [], min(0.25, rem))
            if r:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as e:
                    if e.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                captured.extend(chunk)
                if not replied and re.search(rb"Enter passphrase[^:\n]*:", captured):
                    replied = True
                    t_end = time.monotonic() + 0.5
                    while time.monotonic() < t_end:
                        try:
                            if (termios.tcgetattr(master_fd)[3] & termios.ECHO) == 0:
                                break
                        except termios.error:
                            break
                        time.sleep(0.01)
                    time.sleep(0.02)
                    os.write(master_fd, passphrase_reply + b"\n")
            if proc.poll() is not None:
                break
    finally:
        os.close(master_fd)
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=15)
    return proc.returncode, captured.decode(errors="replace")


class LoopEnv:
    def __init__(self):
        self.mounts: list[Path] = []
        self.crypts: list[str] = []
        self.loops: list[str] = []

    def attach_loop(self, img: Path, sector_size: int) -> str:
        p = run_cmd([
            "losetup", "--find", "--show",
            "--sector-size", str(sector_size),
            "--partscan", str(img),
        ])
        loop = p.stdout.decode().strip()
        self.loops.append(loop)
        run_cmd(["udevadm", "settle"], check=False)
        return loop

    def detach_loop(self, loop: str):
        run_cmd(["losetup", "-d", loop], check=False)
        if loop in self.loops:
            self.loops.remove(loop)

    def mount_fs(self, dev: str, mp: Path, fstype: str | None = None):
        mp.mkdir(parents=True, exist_ok=True)
        cmd = ["mount"]
        if fstype:
            cmd += ["-t", fstype]
        cmd += [dev, str(mp)]
        run_cmd(cmd)
        self.mounts.append(mp)

    def umount_fs(self, mp: Path):
        run_cmd(["umount", str(mp)], check=False)
        if mp in self.mounts:
            self.mounts.remove(mp)

    def close_crypt(self, mapper: str):
        run_cmd(["cryptsetup", "close", mapper], check=False)
        if mapper in self.crypts:
            self.crypts.remove(mapper)

    def cleanup(self):
        for mp in reversed(list(self.mounts)):
            run_cmd(["umount", "-l", str(mp)], check=False)
        self.mounts.clear()
        for cr in reversed(list(self.crypts)):
            run_cmd(["cryptsetup", "close", cr], check=False)
            run_cmd(["dmsetup", "remove", "--force", cr], check=False)
        self.crypts.clear()
        for lp in reversed(list(self.loops)):
            run_cmd(["losetup", "-d", lp], check=False)
        self.loops.clear()


def det_bytes(seed_tag: bytes, length: int) -> bytes:
    out = bytearray()
    seed = hashlib.sha256(seed_tag).digest()
    while len(out) < length:
        seed = hashlib.sha256(seed).digest()
        out.extend(seed * 1024)
    return bytes(out[:length])


@dataclass
class FixtureInfo:
    img: Path
    sector_size: int
    disk_bytes: int
    stub_part: int
    esp_part: int
    boot_part: int | None
    root_part: int
    protected_ranges: dict[int, tuple[int, int, str]]  # part_num -> (start_lba, size_sec, sha256)
    orig_entries: dict[int, tuple[int, int]]
    stub_orig_mib: int
    stub_target_mib: int
    root_orig_mib: int
    root_shrink_mib: int
    stub_uuid: str
    stub_sentinel_sha: str
    esp_sums: dict[str, str]
    boot_sums: dict[str, str]
    root_sums: dict[str, str]
    luks_header_sha: str | None
    luks_payload_offset: int
    root_kind: str  # "luks2-btrfs" | "plain-btrfs" | "plain-ext4"


def build_multi_partition_fixture(
    case_dir: Path,
    apfuse_bin: Path,
    *,
    layout: str,
    sector_size: int,
    root_kind: str = "luks2-btrfs",
) -> FixtureInfo:
    """Create a realistic multi-partition disk image with real APFS stub, ESP, /boot, root, and protected partitions."""
    img = case_dir / "disk.img"
    mib_sec = MIB // sector_size

    if layout == "j616s-4k":
        # Exact J616s partition numbering: p1, p2 protected before stub; p10 APFS stub;
        # p11 ESP; p12 /boot; p13 LUKS2/plain root; p14 protected System Recovery.
        disk_mib = 384
        stub_part, esp_part, boot_part, root_part = 10, 11, 12, 13
        stub_orig_mib, stub_target_mib = 32, 48  # +16 MiB shift
        esp_mib, boot_mib = 8, 12
        # Linux kernel Btrfs requires >= 256 MiB inner fs; 280 MiB = 16 MiB LUKS2 + 264 MiB Btrfs.
        root_orig_mib, root_shrink_mib = 300, 280  # frees 20 MiB (> 16 MiB shift + 256 KiB journal)
        parts = [
            (1, GUID_ISCPREBOOT, 1 * mib_sec, 2 * mib_sec, "iSCPreboot"),
            (2, GUID_APFS, 4 * mib_sec, 4 * mib_sec, "macOS"),
            (10, GUID_APFS, 10 * mib_sec, stub_orig_mib * mib_sec, "AuroraStub"),
            (11, GUID_ESP, 42 * mib_sec, esp_mib * mib_sec, "EFI"),
            (12, GUID_LINUX_FS, 50 * mib_sec, boot_mib * mib_sec, "LinuxBoot"),
            (13, GUID_LINUX_FS, 62 * mib_sec, root_orig_mib * mib_sec, "AuroraRoot"),
            (14, GUID_RECOVERY, 362 * mib_sec, 4 * mib_sec, "RecoveryOS"),
        ]
        protected_nums = [1, 2, 14]
    elif layout == "plain-ext4-4k":
        disk_mib = 384
        stub_part, esp_part, boot_part, root_part = 10, 11, None, 12
        stub_orig_mib, stub_target_mib = 32, 48
        esp_mib = 8
        root_orig_mib, root_shrink_mib = 300, 280
        parts = [
            (1, GUID_ISCPREBOOT, 1 * mib_sec, 2 * mib_sec, "iSCPreboot"),
            (10, GUID_APFS, 10 * mib_sec, stub_orig_mib * mib_sec, "AuroraStub"),
            (11, GUID_ESP, 42 * mib_sec, esp_mib * mib_sec, "EFI"),
            (12, GUID_LINUX_FS, 50 * mib_sec, root_orig_mib * mib_sec, "AuroraRoot"),
            (14, GUID_RECOVERY, 350 * mib_sec, 4 * mib_sec, "RecoveryOS"),
        ]
        protected_nums = [1, 14]
    elif layout == "multi-512":
        disk_mib = 384
        stub_part, esp_part, boot_part, root_part = 2, 3, 4, 5
        stub_orig_mib, stub_target_mib = 32, 48
        esp_mib, boot_mib = 8, 12
        root_orig_mib, root_shrink_mib = 300, 280
        parts = [
            (1, GUID_ISCPREBOOT, 1 * mib_sec, 2 * mib_sec, "iSCPreboot"),
            (2, GUID_APFS, 4 * mib_sec, stub_orig_mib * mib_sec, "AuroraStub"),
            (3, GUID_ESP, 36 * mib_sec, esp_mib * mib_sec, "EFI"),
            (4, GUID_LINUX_FS, 44 * mib_sec, boot_mib * mib_sec, "LinuxBoot"),
            (5, GUID_LINUX_FS, 56 * mib_sec, root_orig_mib * mib_sec, "AuroraRoot"),
            (6, GUID_RECOVERY, 356 * mib_sec, 4 * mib_sec, "RecoveryOS"),
        ]
        protected_nums = [1, 6]
    else:
        raise ValueError(f"unknown layout {layout}")

    disk_bytes = disk_mib * MIB
    write_pure_gpt(img, disk_bytes, sector_size, parts)

    # Populate protected partitions with deterministic data directly on image.
    protected_ranges: dict[int, tuple[int, int, str]] = {}
    with open(img, "r+b") as f:
        for pnum, _tg, slba, ssec, pname in parts:
            if pnum in protected_nums:
                blob = det_bytes(f"protected-{pnum}-{pname}".encode(), ssec * sector_size)
                f.seek(slba * sector_size)
                f.write(blob)
                protected_ranges[pnum] = (slba, ssec, sha256_bytes(blob))
        f.flush()
        os.fsync(f.fileno())

    env = LoopEnv()
    try:
        loop = env.attach_loop(img, sector_size)
        p_stub = f"{loop}p{stub_part}"
        p_esp = f"{loop}p{esp_part}"
        p_boot = f"{loop}p{boot_part}" if boot_part else None
        p_root = f"{loop}p{root_part}"

        # 1. Format REAL APFS container on stub partition and write sentinel file inside it.
        fmt = run_cmd([str(apfuse_bin), "format", "--name=AuroraStub", "--block-size=4096", p_stub])
        m_uuid = re.search(r"formatted container ([0-9a-f-]{36})", fmt.stdout.decode())
        if not m_uuid:
            raise RuntimeError(f"failed to parse apfuse container UUID: {fmt.stdout.decode()}")
        stub_uuid = m_uuid.group(1)
        stub_sentinel = det_bytes(b"apfs-stub-sentinel", 32 * 1024)
        run_cmd([str(apfuse_bin), "create", "0644", "/stub-sentinel.bin", p_stub])
        run_cmd([str(apfuse_bin), "write", "0", "/stub-sentinel.bin", p_stub], input_bytes=stub_sentinel)
        stub_sentinel_sha = sha256_bytes(stub_sentinel)

        # 2. Format ESP (FAT) and populate EFI + m1n1 files.
        run_cmd(["mkfs.vfat", "-S", str(sector_size), "-n", "AURORAESP", p_esp])
        esp_mp = case_dir / "prep_esp"
        env.mount_fs(p_esp, esp_mp, "vfat")
        (esp_mp / "m1n1").mkdir(exist_ok=True)
        (esp_mp / "EFI" / "BOOT").mkdir(parents=True, exist_ok=True)
        esp_files = {
            "m1n1/boot.bin": det_bytes(b"esp-m1n1-boot", 512 * 1024),
            "EFI/BOOT/BOOTAA64.EFI": det_bytes(b"esp-efi-loader", 256 * 1024),
            "stub_info.txt": b"stub=AuroraStub\nlayout=" + layout.encode() + b"\n",
        }
        esp_sums = {}
        for rel, data in esp_files.items():
            (esp_mp / rel).write_bytes(data)
            esp_sums[rel] = sha256_bytes(data)
        sync_path(esp_mp)
        env.umount_fs(esp_mp)

        # 3. Format /boot (ext4) if present.
        boot_sums = {}
        if p_boot:
            run_cmd(["mkfs.ext4", "-q", "-F", "-L", "AURORABOOT", p_boot])
            boot_mp = case_dir / "prep_boot"
            env.mount_fs(p_boot, boot_mp, "ext4")
            (boot_mp / "loader" / "entries").mkdir(parents=True, exist_ok=True)
            boot_files = {
                "vmlinuz-aurora": det_bytes(b"boot-vmlinuz", 2 * MIB),
                "initramfs-aurora.img": det_bytes(b"boot-initramfs", 2 * MIB),
                "loader/entries/aurora.conf": b"title Aurora Linux\nlinux /vmlinuz-aurora\n",
            }
            for rel, data in boot_files.items():
                (boot_mp / rel).write_bytes(data)
                boot_sums[rel] = sha256_bytes(data)
            sync_path(boot_mp)
            env.umount_fs(boot_mp)

        # 4. Format root partition (LUKS2+btrfs, plain btrfs, or plain ext4) and populate payload.
        root_payload = {
            "etc/aurora-relocate-marker": b"aurora-in-place-stub-grow-v1\n" * 64,
            "var/payload.bin": det_bytes(b"root-payload-data", 4 * MIB),
        }
        root_sums = {k: sha256_bytes(v) for k, v in root_payload.items()}
        luks_header_sha = None
        luks_payload_offset = 0

        if root_kind == "luks2-btrfs":
            run_cmd(
                [
                    "cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                    "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
                    "--sector-size", str(sector_size), "--key-file", "-", p_root,
                ],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            dump = run_cmd(["cryptsetup", "luksDump", "--dump-json-metadata", p_root])
            import json
            doc = json.loads(dump.stdout.decode())
            luks_payload_offset = int(next(iter(doc["segments"].values()))["offset"])
            luks_header_sha = sha256_range(Path(p_root), 0, luks_payload_offset)

            mapper = f"aurrel_prep_{os.getpid()}"
            run_cmd(
                ["cryptsetup", "open", "--type", "luks2", "--disable-keyring", "--key-file", "-", p_root, mapper],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            env.crypts.append(mapper)
            run_cmd(["mkfs.btrfs", "-q", "-f", f"/dev/mapper/{mapper}"])
            rmp = case_dir / "prep_root"
            env.mount_fs(f"/dev/mapper/{mapper}", rmp, "btrfs")
            for rel, data in root_payload.items():
                dst = rmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
            sync_path(rmp)
            env.umount_fs(rmp)
            env.close_crypt(mapper)
        elif root_kind == "plain-btrfs":
            run_cmd(["mkfs.btrfs", "-q", "-f", p_root])
            rmp = case_dir / "prep_root"
            env.mount_fs(p_root, rmp, "btrfs")
            for rel, data in root_payload.items():
                dst = rmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
            sync_path(rmp)
            env.umount_fs(rmp)
        elif root_kind == "plain-ext4":
            run_cmd(["mkfs.ext4", "-q", "-F", p_root])
            rmp = case_dir / "prep_root"
            env.mount_fs(p_root, rmp, "ext4")
            for rel, data in root_payload.items():
                dst = rmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
            sync_path(rmp)
            env.umount_fs(rmp)
        else:
            raise ValueError(root_kind)

        env.detach_loop(loop)
        sync_path(img)
    finally:
        env.cleanup()

    orig_entries = verify_dual_gpt_entries(img, sector_size)
    return FixtureInfo(
        img=img,
        sector_size=sector_size,
        disk_bytes=disk_bytes,
        stub_part=stub_part,
        esp_part=esp_part,
        boot_part=boot_part,
        root_part=root_part,
        protected_ranges=protected_ranges,
        orig_entries=orig_entries,
        stub_orig_mib=stub_orig_mib,
        stub_target_mib=stub_target_mib,
        root_orig_mib=root_orig_mib,
        root_shrink_mib=root_shrink_mib,
        stub_uuid=stub_uuid,
        stub_sentinel_sha=stub_sentinel_sha,
        esp_sums=esp_sums,
        boot_sums=boot_sums,
        root_sums=root_sums,
        luks_header_sha=luks_header_sha,
        luks_payload_offset=luks_payload_offset,
        root_kind=root_kind,
    )


def shrink_fixture_root(
    aurora_stub: Path,
    fix: FixtureInfo,
    case_dir: Path,
    *,
    open_mode: str = "dm-crypt",
):
    """Run `aurora-stub shrink-root` on the fixture root, then leave ALL partitions unmounted and LUKS LOCKED."""
    env = LoopEnv()
    try:
        loop = env.attach_loop(fix.img, fix.sector_size)
        p_root = f"{loop}p{fix.root_part}"
        if fix.root_kind == "luks2-btrfs":
            mapper = f"aurrel_shr_{os.getpid()}"
            if open_mode == "dm-crypt":
                run_cmd(
                    ["cryptsetup", "open", "--type", "luks2", "--disable-keyring", "--key-file", "-", p_root, mapper],
                    input_bytes=TEST_PASSPHRASE.encode(),
                )
            elif open_mode == "systemd-cryptsetup":
                sc = find_systemd_cryptsetup()
                if not sc:
                    raise RuntimeError("systemd-cryptsetup not found")
                kf = case_dir / "sc.key"
                kf.write_bytes(TEST_PASSPHRASE.encode())
                os.chmod(kf, 0o600)
                run_cmd([sc, "attach", mapper, p_root, str(kf), "luks"])
                kf.unlink(missing_ok=True)
            else:
                raise ValueError(open_mode)
            env.crypts.append(mapper)
            mp = case_dir / "shr_mnt"
            env.mount_fs(f"/dev/mapper/{mapper}", mp, "btrfs")
            cmd = [
                str(aurora_stub), "shrink-root",
                "--disk", loop, "--device", p_root,
                "--mount", str(mp), "--target-mb", str(fix.root_shrink_mib), "--commit",
            ]
            if open_mode == "systemd-cryptsetup":
                rc, out = run_with_pty(cmd, passphrase_reply=TEST_PASSPHRASE.encode())
                if rc != 0:
                    raise RuntimeError(f"shrink-root (PTY) failed rc={rc}:\n{out}")
            else:
                run_cmd(cmd)
            env.umount_fs(mp)
            env.close_crypt(mapper)
        elif fix.root_kind == "plain-btrfs":
            mp = case_dir / "shr_mnt"
            env.mount_fs(p_root, mp, "btrfs")
            run_cmd([
                str(aurora_stub), "shrink-root",
                "--disk", loop, "--device", p_root,
                "--mount", str(mp), "--target-mb", str(fix.root_shrink_mib), "--commit",
            ])
            env.umount_fs(mp)
        elif fix.root_kind == "plain-ext4":
            run_cmd([
                str(aurora_stub), "shrink-root",
                "--disk", loop, "--device", p_root,
                "--target-mb", str(fix.root_shrink_mib), "--commit",
            ])
        env.detach_loop(loop)
        sync_path(fix.img)
    finally:
        env.cleanup()


def verify_fixture_cold(
    apfuse_bin: Path,
    fix: FixtureInfo,
    case_dir: Path,
    *,
    expect_grown: bool,
):
    """Cold-attach disk image and exhaustively verify EVERY partition:
    - Dual primary+backup GPT CRC32 and exact expected LBAs
    - Protected partitions (p1, p2, p14) byte-for-byte identical at original LBAs
    - APFS stub p10: `apfuse verify`, container UUID, expected block count, sentinel file SHA-256
    - ESP p11: `fsck.fat -n`, mount, every file SHA-256
    - /boot p12 (if present): `e2fsck -fn`, mount, every file SHA-256
    - Root p13: LUKS2 header SHA-256, cold unlock, `btrfs check --readonly` / `e2fsck -fn`, every file SHA-256
    """
    entries = verify_dual_gpt_entries(fix.img, fix.sector_size)
    mib_sec = MIB // fix.sector_size
    exp_shift = (fix.stub_target_mib - fix.stub_orig_mib) * mib_sec if expect_grown else 0
    exp_stub_sec = (fix.stub_target_mib if expect_grown else fix.stub_orig_mib) * mib_sec

    got_stub = entries[fix.stub_part]
    if got_stub != (fix.orig_entries[fix.stub_part][0], exp_stub_sec):
        raise AssertionError(
            f"stub p{fix.stub_part} geometry {got_stub} != expected {(fix.orig_entries[fix.stub_part][0], exp_stub_sec)}"
        )

    for pnum, (orig_start, orig_sz, exp_sha) in fix.protected_ranges.items():
        if entries[pnum] != (orig_start, orig_sz):
            raise AssertionError(f"protected p{pnum} moved: {entries[pnum]} != {(orig_start, orig_sz)}")
        got_sha = sha256_range(fix.img, orig_start * fix.sector_size, orig_sz * fix.sector_size)
        if got_sha != exp_sha:
            raise AssertionError(f"protected p{pnum} bytes modified!")

    for pnum in [p for p in (fix.esp_part, fix.boot_part, fix.root_part) if p is not None]:
        orig_start, orig_sz = fix.orig_entries[pnum]
        exp_sz = fix.root_shrink_mib * mib_sec if pnum == fix.root_part else orig_sz
        exp_start = orig_start + exp_shift
        if entries[pnum] != (exp_start, exp_sz):
            raise AssertionError(f"p{pnum} geometry {entries[pnum]} != expected {(exp_start, exp_sz)}")

    env = LoopEnv()
    try:
        loop = env.attach_loop(fix.img, fix.sector_size)
        p_stub = f"{loop}p{fix.stub_part}"
        p_esp = f"{loop}p{fix.esp_part}"
        p_boot = f"{loop}p{fix.boot_part}" if fix.boot_part else None
        p_root = f"{loop}p{fix.root_part}"

        # 1. APFS stub verify + info + sentinel cat
        run_cmd([str(apfuse_bin), "verify", p_stub])
        info = run_cmd([str(apfuse_bin), "info", p_stub]).stdout.decode()
        if fix.stub_uuid not in info:
            raise AssertionError(f"APFS stub UUID {fix.stub_uuid} missing in info:\n{info}")
        exp_blocks = (fix.stub_target_mib if expect_grown else fix.stub_orig_mib) * MIB // 4096
        if f"blocks       {exp_blocks}" not in info:
            raise AssertionError(f"APFS stub blocks != {exp_blocks} in info:\n{info}")
        cat = run_cmd([str(apfuse_bin), "cat", "/stub-sentinel.bin", p_stub]).stdout
        if sha256_bytes(cat) != fix.stub_sentinel_sha:
            raise AssertionError("APFS stub sentinel file digest mismatch")

        # 2. ESP verify
        run_cmd(["fsck.fat", "-n", p_esp])
        esp_mp = case_dir / "ver_esp"
        env.mount_fs(p_esp, esp_mp, "vfat")
        for rel, exp_sha in fix.esp_sums.items():
            if sha256_file(esp_mp / rel) != exp_sha:
                raise AssertionError(f"ESP file {rel} digest mismatch")
        env.umount_fs(esp_mp)

        # 3. /boot verify
        if p_boot:
            run_cmd(["e2fsck", "-fn", p_boot])
            boot_mp = case_dir / "ver_boot"
            env.mount_fs(p_boot, boot_mp, "ext4")
            for rel, exp_sha in fix.boot_sums.items():
                if sha256_file(boot_mp / rel) != exp_sha:
                    raise AssertionError(f"/boot file {rel} digest mismatch")
            env.umount_fs(boot_mp)

        # 4. Root verify
        rmp = case_dir / "ver_root"
        if fix.root_kind == "luks2-btrfs":
            got_hdr = sha256_range(Path(p_root), 0, fix.luks_payload_offset)
            if got_hdr != fix.luks_header_sha:
                raise AssertionError("LUKS2 header digest mismatch after relocation")
            mapper = f"aurrel_ver_{os.getpid()}"
            run_cmd(
                ["cryptsetup", "open", "--type", "luks2", "--key-file", "-", p_root, mapper],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            env.crypts.append(mapper)
            run_cmd(["btrfs", "check", "--readonly", f"/dev/mapper/{mapper}"])
            env.mount_fs(f"/dev/mapper/{mapper}", rmp, "btrfs")
            for rel, exp_sha in fix.root_sums.items():
                if sha256_file(rmp / rel) != exp_sha:
                    raise AssertionError(f"LUKS root file {rel} digest mismatch")
            env.umount_fs(rmp)
            env.close_crypt(mapper)
        elif fix.root_kind == "plain-btrfs":
            run_cmd(["btrfs", "check", "--readonly", p_root])
            env.mount_fs(p_root, rmp, "btrfs")
            for rel, exp_sha in fix.root_sums.items():
                if sha256_file(rmp / rel) != exp_sha:
                    raise AssertionError(f"plain btrfs file {rel} digest mismatch")
            env.umount_fs(rmp)
        elif fix.root_kind == "plain-ext4":
            run_cmd(["e2fsck", "-fn", p_root])
            env.mount_fs(p_root, rmp, "ext4")
            for rel, exp_sha in fix.root_sums.items():
                if sha256_file(rmp / rel) != exp_sha:
                    raise AssertionError(f"plain ext4 file {rel} digest mismatch")
            env.umount_fs(rmp)

        env.detach_loop(loop)
    finally:
        env.cleanup()


def case_image_recovery(binary: Path, hook: Path, work: Path, case: str) -> CaseResult:
    """Unprivileged raw relocation checks. APFS growth is covered in loop/KVM."""
    start = time.monotonic()
    ss = 4096
    name = "image-" + case
    rollback = case in ("rollback-sector", "partial-rollback")
    expected = "rollback" if rollback else "resume"
    try:
        # Leave half a MiB of the stub above a whole MiB boundary.
        # Both shifts are non-integral. The short shift clamps the 4 MiB
        # request, and the 19 MiB root normally has a final 3 MiB chunk.
        target = 5 if case == "short-shift" else 8
        delta = target * MIB - 7 * MIB // 2
        root = 16 * MIB
        img = work / "disk.img"
        parts = [
            (10, GUID_APFS, MIB // (2 * ss), 7 * MIB // (2 * ss), "stub"),
            (11, GUID_ESP, 4 * MIB // ss, 4 * MIB // ss, "ESP"),
            (12, GUID_LINUX_FS, 8 * MIB // ss, 8 * MIB // ss, "boot"),
            (13, GUID_LINUX_FS, root // ss, 19 * MIB // ss, "root"),
            (14, GUID_RECOVERY, 44 * MIB // ss, MIB // ss, "protected"),
        ]
        write_pure_gpt(img, 48 * MIB, ss, parts)
        old = verify_dual_gpt_entries(img, ss)
        luks = work / "luks.img"
        luks.write_bytes(det_bytes(b"root", 19 * MIB))
        run_cmd(["cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                 "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "10000",
                 "--key-file", "-", str(luks)], input_bytes=TEST_PASSPHRASE.encode())
        with img.open("r+b") as f:
            for n, _, first, length, tag in parts:
                f.seek(first * ss)
                f.write(luks.read_bytes() if n == 13 else det_bytes(tag.encode(), length * ss))
            f.flush()
            os.fsync(f.fileno())
        hashes = {n: sha256_range(img, first * ss, size * ss)
                  for n, (first, size) in old.items()}
        power = work / "power"
        write_synthetic_power(power, battery_cap=51)
        flags = ["--chassis-type", "laptop", "--power-supply-root", str(power)]
        cmd = [str(binary), "relocate-grow", "--disk", str(img), "--commit", *flags]
        env = dict(os.environ, AURORA_STUB=str(binary), AURORA_POWER_WAIT_SECS="4")
        env.pop("AURORA_STUB_RELOCATE_FAULT_MODE", None)
        env.pop("AURORA_STUB_RELOCATE_FAULT_AT", None)

        def cut(args, marker):
            proc = run_cmd([*cmd, *args], check=False,
                           env=dict(env, AURORA_STUB_RELOCATE_FAULT_AT=marker))
            if proc.returncode != -9 or f"RELOCATE_CHECKPOINT {marker}\n".encode() not in proc.stdout:
                raise AssertionError(f"missed {marker}: {proc.stderr[-160:]!r}")

            return proc.stdout

        marker = {
            "partial-rollback": "after-chunk-checkpoint:5",
            "forward-sector": "after-chunk-checkpoint:4",
            "rollback-sector": "after-copy-complete",
            "primary-crc": "after-primary-gpt-write",
            "backup-crc": "after-primary-gpt-write",
        }.get(case, "after-chunk-checkpoint:2")
        cut(["--device", f"{img}p10", "--target-mb", str(target),
             "--chunk-mb", "4", "--no-grow-apfs"], marker)
        if rollback:
            before_cut = cut(["--rollback"], "mid-rollback-chunk:3")
        if case == "repeat-resume":
            cut(["--resume"], "after-chunk-checkpoint:2")
        with img.open("r+b") as f:
            if case.endswith("-sector"):
                # The next uncommitted copy starts at the LUKS2 header.
                src, dst = (root + delta, root) if rollback else (root, root + delta)
                f.seek(src)
                block = f.read(4 * MIB)
                f.seek(dst)
                before = f.read(len(block))
                if not block.startswith(b"LUKS\xba\xbe") or block[:ss] == before[:ss] or block[ss:] == before[ss:]:
                    raise AssertionError("fixture does not expose a distinct LUKS2 header tear")
                f.seek(dst)
                f.write(block[:ss])
                f.seek(dst)
                if f.read(len(block)) != block[:ss] + before[ss:]:
                    raise AssertionError("expected exactly one replaced sector")
            elif case.endswith("-crc"):
                offset = ss if case == "primary-crc" else img.stat().st_size - ss
                f.seek(offset + 16)
                crc = f.read(1)[0]
                f.seek(offset + 16)
                f.write(bytes([crc ^ 1]))
            elif case == "journal-slot":
                # Generation 3 is in slot B after the second checkpoint.
                offset = old[14][0] * ss - 128 * 1024
                f.seek(offset)
                if f.read(8) != b"AURRELOC":
                    raise AssertionError("expected the second journal slot")
                f.seek(offset)
                f.write(bytes(ss))
            f.flush()
            os.fsync(f.fileno())

        # Delay the host battery until after the first dry-run. Force a
        # real failed poll by publishing capacity only on the first sleep.
        if case == "late-battery":
            cap = power / "BAT0" / "capacity"
            cap.unlink()
            sleeper = work / "sleep"
            sleeper.write_text('#!/bin/sh\n/bin/sleep "$@" || exit 1\necho 51 > "$CAPACITY"\n')
            sleeper.chmod(0o755)
            env.update(PATH=f"{work}:{env['PATH']}", CAPACITY=str(cap))
        result = run_cmd(["sh", str(hook), str(img), *flags], env=env)
        if rollback:
            # Partial reversal covers only p13. In both cases the last
            # chunk restored is the 3 MiB tail, even after a reboot.
            count = 5 if case == "partial-rollback" else 8
            total = (4 * count - 1) * MIB
            pattern = (rb"RELOCATE_ROLLBACK_PROGRESS part=\d+ chunk=(\d+)/(\d+) "
                       rb"pct=[0-9.]+% done=(\d+)B total=(\d+)B rate=[0-9.]+MiB/s eta=(\d+)s")
            for log, indexes in [(before_cut, range(1, 4)), (result.stdout, range(4, count + 1))]:
                rows = re.findall(pattern, log)
                if len(rows) != len(indexes):
                    raise AssertionError(f"missing rollback progress: {rows!r}")
                for i, row in zip(indexes, rows):
                    done = min(4 * i * MIB, total)
                    if tuple(map(int, row[:4])) != (i, count, done, total) or (int(row[4]) == 0) != (i == count):
                        raise AssertionError(f"incorrect rollback progress: {row!r}")
        if case == "late-battery" and not cap.exists():
            raise AssertionError("recovery never waited for battery telemetry")
        if (b"RELOCATE_ROLLBACK_OK" if rollback else b"RELOCATE_OK") not in result.stdout:
            raise AssertionError("hook did not complete the selected action")
        final = verify_dual_gpt_entries(img, ss)
        for n, (first, size) in old.items():
            dest = first if rollback or n in (10, 14) else first + delta // ss
            length = target * MIB // ss if n == 10 and not rollback else size
            if final[n] != (dest, length) or sha256_range(img, dest * ss, size * ss) != hashes[n]:
                raise AssertionError(f"partition {n} geometry or content changed")
        status, detail = "PASS", f"shift {delta // 1024} KiB, both GPTs and all original payload hashes"
    except Exception as exc:
        status, detail = "FAIL", str(exc)[-300:]
    return CaseResult(name, "image", "LUKS2", ss, case, expected, status, time.monotonic() - start, detail)


def trace_partition_refresh(work: Path, env: dict[str, str]) -> Path:
    """Record updates in the cold hook while executing the real util-linux tools."""
    tools = work / "trace-refresh"
    tools.mkdir()
    trace = tools / "calls"
    for name in ("partx", "blockdev"):
        program = shutil.which(name)
        if not program:
            raise RuntimeError(f"missing {name} for refresh test")
        env[f"REAL_{name}"] = program
        script = tools / name
        script.write_text(
            '#!/bin/sh\nset -eu\n'
            'case "$1" in -u|--rereadpt) echo "$*" >>"$REFRESH_LOG" ;; esac\n'
            f'exec "$REAL_{name}" "$@"\n'
        )
        script.chmod(0o755)
    env.update(PATH=f"{tools}:{env['PATH']}", REFRESH_LOG=str(trace))
    return trace


def check_refresh_order(trace: Path, loop: str, numbers: list[int]) -> None:
    expected = [f"-u --nr {n} {loop}" for n in numbers]
    calls = trace.read_text().splitlines()
    if calls != expected:
        raise AssertionError(f"expected {expected}, got {calls}")


def case_loop_relocate(
    aurora_stub: Path,
    apfuse_bin: Path,
    initramfs_hook: Path,
    case_dir: Path,
    *,
    name: str,
    layout: str,
    sector_size: int,
    root_kind: str = "luks2-btrfs",
    open_mode: str = "dm-crypt",
    external_journal: bool = False,
    journal_vm: bool = False,
    fault_at: str | None = None,
    rollback: bool = False,
    rollback_fault: str | None = None,
    mid_ac_drop: bool = False,
    desktop_chassis: bool = False,
) -> CaseResult:
    t0 = time.monotonic()
    env = LoopEnv()
    try:
        fix = build_multi_partition_fixture(
            case_dir, apfuse_bin, layout=layout, sector_size=sector_size, root_kind=root_kind
        )
        shrink_fixture_root(aurora_stub, fix, case_dir, open_mode=open_mode)
        if external_journal and journal_vm:
            # The CI checkout may itself be on a virtual block stack.
            # Keep the same loop fixture and cold host checks, but supply
            # two persistent disks to the production mover in a guest.
            exercise_external_journal(aurora_stub, apfuse_bin, initramfs_hook, fix, case_dir, fault_at)
            verify_fixture_cold(apfuse_bin, fix, case_dir, expect_grown=True)
            return CaseResult(
                name, "loop", f"{layout} ({root_kind})", sector_size,
                f"cut@{fault_at}->resume" if fault_at else "full", "grow+verify",
                "PASS", time.monotonic() - t0,
                "QEMU two-disk journal, loop verification of GPT, APFS, ESP, boot, root and protected partitions",
            )

        pwr = case_dir / "power"
        if desktop_chassis:
            write_synthetic_power(pwr, ac_online=True, battery_cap="none")
        else:
            # Use 51% + AC online as the live laptop control condition!
            write_synthetic_power(pwr, ac_online=True, battery_cap=51, battery_present=1)
        jfile = case_dir / "ext.journal" if external_journal else None
        chassis_args = ["--chassis-type", "desktop"] if desktop_chassis else ["--chassis-type", "laptop"]

        # Offline relocation phase (LUKS LOCKED, nothing mounted!)
        loop = env.attach_loop(fix.img, fix.sector_size)
        cmd = [
            str(aurora_stub), "relocate-grow",
            "--disk", loop,
            "--device", f"{loop}p{fix.stub_part}",
            "--target-mb", str(fix.stub_target_mib),
            "--chunk-mb", "4",
            "--power-supply-root", str(pwr),
            *chassis_args,
            "--commit",
        ]
        if jfile:
            cmd += ["--journal-file", str(jfile)]

        run_env = os.environ.copy()
        run_env["AURORA_STUB"] = str(aurora_stub)
        if fault_at:
            run_env["AURORA_STUB_RELOCATE_FAULT_AT"] = fault_at

        p1 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run_env, timeout=240)
        out1 = (p1.stdout + p1.stderr).decode(errors="replace")

        if fault_at:
            if p1.returncode == 0 or f"RELOCATE_CHECKPOINT {fault_at}" not in out1:
                raise AssertionError(
                    f"expected SIGKILL at {fault_at}, got rc={p1.returncode}:\n{out1[-600:]}"
                )
            # Detach loop completely to simulate cold reboot!
            env.detach_loop(loop)
            sync_path(fix.img)

            # Cold reattach
            loop = env.attach_loop(fix.img, fix.sector_size)
            if mid_ac_drop:
                # Verify resume AND rollback both refuse on unsafe laptop telemetry (#502)!
                unsafe_states = [
                    ("ac-offline", dict(ac_online=False, battery_cap=80, battery_present=1)),
                    ("empty-dir", dict(ac_online=None, battery_cap="none")),
                    ("mains-only", dict(ac_online=True, battery_cap="none")),
                    ("present-0", dict(ac_online=True, battery_cap=80, battery_present=0)),
                    ("periph-only", dict(ac_online=True, peripheral_only=True)),
                    ("unknown-type", dict(ac_online=True, unknown_type=True)),
                ]
                j_args = ["--journal-file", str(jfile)] if jfile else []
                disk_sha_cut = sha256_file(fix.img)
                fast_env = os.environ.copy()
                fast_env["AURORA_STUB"] = str(aurora_stub)
                fast_env["AURORA_POWER_WAIT_SECS"] = "0"
                for ulabel, kwargs in unsafe_states:
                    write_synthetic_power(pwr, **kwargs)
                    p_res = subprocess.run(
                        [str(initramfs_hook), loop, "--power-supply-root", str(pwr), *chassis_args, *j_args],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=fast_env, timeout=60,
                    )
                    if p_res.returncode == 0:
                        raise AssertionError(f"resume unexpectedly succeeded under {ulabel}")
                    p_rb = subprocess.run(
                        [str(aurora_stub), "relocate-grow", "--rollback", "--disk", loop, "--power-supply-root", str(pwr), *chassis_args, *j_args, "--commit"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=fast_env, timeout=60,
                    )
                    if p_rb.returncode == 0:
                        raise AssertionError(f"rollback unexpectedly succeeded under {ulabel}")
                if sha256_file(fix.img) != disk_sha_cut:
                    raise AssertionError("disk image modified during refused resume/rollback power checks")
                write_synthetic_power(pwr, ac_online=True, battery_cap=51, battery_present=1)

            if rollback:
                rb_cmd = [
                    str(aurora_stub), "relocate-grow", "--rollback",
                    "--disk", loop, "--power-supply-root", str(pwr), *chassis_args, "--commit",
                ]
                if jfile:
                    rb_cmd += ["--journal-file", str(jfile)]
                if rollback_fault:
                    check_intent = rollback_fault == "after-rollback-intent"
                    if check_intent:
                        committed_gpt = verify_dual_gpt_entries(fix.img, fix.sector_size)
                    rb_env = run_env.copy()
                    rb_env["AURORA_STUB_RELOCATE_FAULT_AT"] = rollback_fault
                    prb = subprocess.run(rb_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=rb_env, timeout=240)
                    rb_out = (prb.stdout + prb.stderr).decode(errors="replace")
                    if prb.returncode == 0 or f"RELOCATE_CHECKPOINT {rollback_fault}" not in rb_out:
                        raise AssertionError(f"expected rollback kill at {rollback_fault}, rc={prb.returncode}:\n{rb_out[-500:]}")
                    env.detach_loop(loop)
                    sync_path(fix.img)
                    if check_intent and verify_dual_gpt_entries(fix.img, fix.sector_size) != committed_gpt:
                        raise AssertionError("rollback published the original GPT before restoring the payload")
                    # Cold reboot 2: initramfs hook must auto-detect phase=rolling-back and finish rollback!
                    loop = env.attach_loop(fix.img, fix.sector_size)
                    clean_env = os.environ.copy()
                    clean_env["AURORA_STUB"] = str(aurora_stub)
                    clean_env["AURORA_POWER_WAIT_SECS"] = "0"
                    j_args = ["--journal-file", str(jfile)] if jfile else []
                    if check_intent:
                        trace = trace_partition_refresh(case_dir, clean_env)
                    run_cmd([str(initramfs_hook), loop, "--power-supply-root", str(pwr), *chassis_args, *j_args], env=clean_env)
                    if check_intent:
                        check_refresh_order(trace, loop, [10, 11, 12, 13])
                else:
                    clean_env = os.environ.copy()
                    run_cmd(rb_cmd, env=clean_env)
            else:
                clean_env = os.environ.copy()
                clean_env["AURORA_STUB"] = str(aurora_stub)
                clean_env["AURORA_POWER_WAIT_SECS"] = "0"
                j_args = ["--journal-file", str(jfile)] if jfile else []
                # Cold resume has no --device hint. With a persistent disk
                # link, the APFS grow step must derive the real stub node.
                resume_disk = loop
                if name == "cut-after-journal-init":
                    link = case_dir / "resume-by-id"
                    link.symlink_to(loop)
                    resume_disk = str(link)
                if name == "cut-external-journal":
                    trace = trace_partition_refresh(case_dir, clean_env)
                res = run_cmd(
                    [str(initramfs_hook), resume_disk, "--power-supply-root", str(pwr), *chassis_args, *j_args],
                    env=clean_env,
                )
                if name == "cut-external-journal":
                    check_refresh_order(trace, loop, [13, 12, 11, 10])
                if "RELOCATE_OK" not in res.stdout.decode(errors="replace"):
                    raise AssertionError(f"initramfs resume missing RELOCATE_OK:\n{res.stdout.decode()}")
        else:
            if p1.returncode != 0 or "RELOCATE_OK" not in out1:
                raise AssertionError(f"relocate-grow failed rc={p1.returncode}:\n{out1[-600:]}")
            if "RELOCATE_PROGRESS" not in out1 or "eta=" not in out1:
                raise AssertionError("relocate-grow missing progress/ETA output")

        env.detach_loop(loop)
        sync_path(fix.img)

        verify_fixture_cold(apfuse_bin, fix, case_dir, expect_grown=not rollback)

        phase_desc = (
            f"cut@{fault_at}+rb_cut@{rollback_fault}" if rollback_fault
            else (f"cut@{fault_at}->rollback" if rollback else (f"cut@{fault_at}->resume" if fault_at else "full"))
        )
        detail = (
            f"{'rollback' if rollback else f'grow {fix.stub_orig_mib}->{fix.stub_target_mib} MiB'} OK; dual GPT + apfuse verify + "
            f"fsck.fat + {'e2fsck + ' if fix.boot_part else ''}cold root check + p1/p14 untouched"
        )
        return CaseResult(
            name, "loop", f"{layout} ({root_kind})", sector_size,
            phase_desc, "rollback+verify" if rollback else "grow+verify",
            "PASS", time.monotonic() - t0, detail,
        )
    except Exception as e:
        return CaseResult(
            name, "loop", f"{layout} ({root_kind})", sector_size,
            fault_at or "none", "pass", "FAIL", time.monotonic() - t0,
            " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-220:],
        )
    finally:
        env.cleanup()


def case_loop_refusal(
    aurora_stub: Path,
    apfuse_bin: Path,
    case_dir: Path,
    *,
    name: str,
    kind: str,
) -> CaseResult:
    """Verify clean refusal with ZERO bytes written to disk (full raw disk SHA-256 unchanged)."""
    t0 = time.monotonic()
    env = LoopEnv()
    try:
        fix = build_multi_partition_fixture(
            case_dir, apfuse_bin, layout="j616s-4k", sector_size=4096, root_kind="luks2-btrfs"
        )
        if kind != "insufficient-space":
            shrink_fixture_root(aurora_stub, fix, case_dir)

        disk_sha_before = sha256_file(fix.img)
        pwr = case_dir / "power"
        write_synthetic_power(pwr, ac_online=True, battery_cap=80)

        loop = env.attach_loop(fix.img, fix.sector_size)
        if kind == "power-battery-50":
            write_synthetic_power(pwr, ac_online=True, battery_cap=50, battery_present=1)
        elif kind == "power-missing-capacity":
            write_synthetic_power(pwr, ac_online=True, battery_cap=None, battery_present=1)
        elif kind == "power-ac-offline":
            write_synthetic_power(pwr, ac_online=False, battery_cap=90, battery_present=1)
        elif kind == "power-laptop-empty-dir":
            write_synthetic_power(pwr, ac_online=None, battery_cap="none")
        elif kind == "power-laptop-mains-only":
            write_synthetic_power(pwr, ac_online=True, battery_cap="none")
        elif kind == "power-laptop-present-0":
            write_synthetic_power(pwr, ac_online=True, battery_cap=80, battery_present=0)
        elif kind == "power-laptop-periph-only":
            write_synthetic_power(pwr, ac_online=True, peripheral_only=True)
        elif kind == "power-laptop-unknown-type":
            write_synthetic_power(pwr, ac_online=True, unknown_type=True)
        elif kind == "luks-unlocked":
            mapper = f"aurrel_open_{os.getpid()}"
            run_cmd(
                ["cryptsetup", "open", "--type", "luks2", "--key-file", "-", f"{loop}p13", mapper],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            env.crypts.append(mapper)
        elif kind == "esp-mounted":
            env.mount_fs(f"{loop}p11", case_dir / "esp_mnt", "vfat")
        elif kind == "insufficient-space":
            pass
        else:
            raise ValueError(kind)

        # A persistent disk alias is not a prefix of the kernel partition
        # nodes. Exercise both the alias and the direct path in this matrix.
        disk, stub = loop, f"{loop}p10"
        if name.endswith("-alias"):
            disk_link = case_dir / "by-id"
            part_link = case_dir / "by-id-part10"
            disk_link.symlink_to(loop)
            part_link.symlink_to(stub)
            disk, stub = str(disk_link), str(part_link)

        p = subprocess.run(
            [
                str(aurora_stub), "relocate-grow",
                "--disk", disk, "--device", stub,
                "--target-mb", str(fix.stub_target_mib),
                "--power-supply-root", str(pwr),
                "--chassis-type", "laptop",
                "--commit",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
        )
        out = (p.stdout + p.stderr).decode(errors="replace")
        env.cleanup()
        sync_path(fix.img)

        if p.returncode == 0:
            raise AssertionError(f"relocate-grow unexpectedly succeeded for {kind}:\n{out}")

        if name.endswith("-alias"):
            expected = "active holder" if kind == "luks-unlocked" else "currently mounted"
            if expected not in out:
                raise AssertionError(f"expected {expected} for {name}, got {out[-400:]}")

        disk_sha_after = sha256_file(fix.img)
        if disk_sha_after != disk_sha_before:
            raise AssertionError(f"raw disk image modified on refused case {kind}!")

        return CaseResult(
            name, "loop", f"j616s-4k ({kind})", 4096, kind, "refuse-clean",
            "PASS", time.monotonic() - t0,
            f"refused cleanly (rc={p.returncode}); raw disk SHA-256 byte-identical",
        )
    except Exception as e:
        return CaseResult(
            name, "loop", f"j616s-4k ({kind})", 4096, kind, "refuse-clean",
            "FAIL", time.monotonic() - t0,
            " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-220:],
        )
    finally:
        env.cleanup()


# --- Minimal CPIO + QEMU/KVM VM backend ---

class CpioArchive:
    def __init__(self):
        self.buf = bytearray()
        self.ino = 1
        self.seen: set[str] = set()

    def _entry(self, name: str, mode: int, data: bytes = b"", nlink: int = 1):
        name = name.lstrip("/")
        if not name or name in self.seen:
            return
        self.seen.add(name)
        name_b = name.encode() + b"\x00"
        hdr = "070701" + "".join(
            f"{v:08X}"
            for v in (self.ino, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(name_b), 0)
        )
        self.ino += 1
        self.buf.extend(hdr.encode())
        self.buf.extend(name_b)
        self.buf.extend(b"\x00" * (-(110 + len(name_b)) % 4))
        self.buf.extend(data)
        self.buf.extend(b"\x00" * (-len(data) % 4))

    def directory(self, name: str, mode: int = 0o755):
        parts = name.strip("/").split("/")
        for i in range(1, len(parts) + 1):
            self._entry("/".join(parts[:i]), stat.S_IFDIR | mode, nlink=2)

    def symlink(self, name: str, target: str):
        parent = os.path.dirname(name.strip("/"))
        if parent:
            self.directory(parent)
        self._entry(name, stat.S_IFLNK | 0o777, target.encode())

    def file(self, name: str, data: bytes, mode: int = 0o644):
        parent = os.path.dirname(name.strip("/"))
        if parent:
            self.directory(parent)
        self._entry(name, stat.S_IFREG | mode, data)

    def host(self, src: str, dest: str):
        real = os.path.realpath(src)
        if os.path.isdir(real):
            self.directory(dest)
            return
        st = os.stat(real)
        with open(real, "rb") as f:
            self.file(dest, f.read(), st.st_mode & 0o777)

    def finish(self) -> bytes:
        self._entry("TRAILER!!!", 0)
        return bytes(self.buf)


def collect_ldd_libs(binaries: list[str]) -> list[str]:
    libs: set[str] = set()
    for b in binaries:
        p = subprocess.run(["ldd", b], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for line in p.stdout.splitlines():
            m = re.search(r"(/\S+)", line.split("=>")[-1])
            if m and os.path.exists(m.group(1)):
                libs.add(m.group(1))
                libs.add(os.path.realpath(m.group(1)))
    return sorted(libs)


def find_host_kernel() -> Path | None:
    krel = os.uname().release
    for cand in (
        Path(f"/usr/lib/modules/{krel}/vmlinuz"),
        Path(f"/boot/vmlinuz-{krel}"),
        Path("/boot/vmlinuz-linux"),
    ):
        if cand.is_file() and os.access(cand, os.R_OK):
            return cand
    return None


def build_kvm_initrd(
    aurora_stub: Path,
    apfuse_bin: Path,
    initramfs_hook: Path,
    cache_dir: Path,
) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    progs = []
    for name in KVM_PROGRAMS:
        w = shutil.which(name)
        if w:
            progs.append((name, w))
    sc = find_systemd_cryptsetup()
    if sc:
        progs.append(("systemd-cryptsetup", sc))

    krel = os.uname().release
    mod_files: list[str] = []
    seen: set[str] = set()
    for m in KVM_MODULES:
        p = subprocess.run(
            ["modprobe", "-S", krel, "--show-depends", m],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for line in p.stdout.splitlines():
            if line.startswith("insmod "):
                mp = line.split()[1]
                if mp not in seen and os.path.isfile(mp):
                    seen.add(mp)
                    mod_files.append(mp)

    bin_paths = [p for _, p in progs] + [str(aurora_stub), str(apfuse_bin)]
    pyver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    pylib = Path("/usr/lib") / pyver
    dynload = [str(p) for p in pylib.glob("lib-dynload/*.so")] if pylib.is_dir() else []
    extra_libs = collect_ldd_libs(bin_paths + dynload)

    key = hashlib.sha256()
    for ps in sorted(bin_paths + [str(initramfs_hook)] + mod_files):
        st = os.stat(ps)
        key.update(f"{ps}:{st.st_size}:{st.st_mtime_ns}\n".encode())
    out_path = cache_dir / f"relocate-kvm-base-{key.hexdigest()[:16]}.cpio.gz"
    if out_path.is_file():
        return out_path

    a = CpioArchive()
    for d in ("proc", "sys", "dev", "tmp", "run", "mnt", "sysroot", "root", "test", "etc", "usr/bin", "usr/lib"):
        a.directory(d)
    a.symlink("bin", "usr/bin")
    a.symlink("sbin", "usr/bin")
    a.symlink("usr/sbin", "bin")
    a.symlink("lib", "usr/lib")
    a.symlink("lib64", "usr/lib")

    for name, ps in progs:
        a.host(ps, f"usr/bin/{name}")
    a.host(str(aurora_stub), "usr/bin/aurora-stub")
    a.host(str(apfuse_bin), "usr/bin/apfuse")
    a.host(str(initramfs_hook), "usr/bin/aurora-relocate-initramfs.sh")
    if sc:
        a.symlink("usr/lib/systemd/systemd-cryptsetup", "/usr/bin/systemd-cryptsetup")

    for lib in extra_libs:
        real = os.path.realpath(lib)
        dest = lib.lstrip("/")
        if dest.startswith("lib/"):
            dest = "usr/" + dest
        elif dest.startswith("lib64/"):
            dest = "usr/lib/" + dest[6:]
        a.host(real, dest)
        real_dest = real.lstrip("/")
        if real_dest != dest:
            a.host(real, real_dest)

    py_skip = {"site-packages", "test", "idlelib", "tkinter", "ensurepip", "__pycache__", "turtledemo", "pydoc_data"}
    if pylib.is_dir():
        for root_d, dirs, files in os.walk(pylib):
            dirs[:] = [d for d in dirs if d not in py_skip]
            for fn in files:
                if fn.endswith((".py", ".so")):
                    full = os.path.join(root_d, fn)
                    a.host(full, full.lstrip("/"))

    mod_base = Path(f"/usr/lib/modules/{krel}")
    for mf in mod_files:
        rel = os.path.relpath(os.path.realpath(mf), os.path.realpath(mod_base))
        a.host(mf, f"usr/lib/modules/{krel}/{rel}")
    for meta in ("modules.dep", "modules.dep.bin", "modules.alias", "modules.alias.bin", "modules.builtin", "modules.builtin.bin", "modules.order"):
        mp = mod_base / meta
        if mp.is_file():
            a.host(str(mp), f"usr/lib/modules/{krel}/{meta}")

    a.file("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n")
    a.file("etc/group", b"root:x:0:\n")
    a.file("etc/mtab", b"")

    init_script = """#!/bin/bash
export PATH=/usr/bin HOME=/root LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /dev/pts /dev/shm /run/udev /run/cryptsetup /tmp /dev/mapper
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
ln -sf /proc/self/fd /dev/fd
ln -sf /proc/self/mounts /etc/mtab
exec </dev/console >/dev/console 2>&1
for m in dm_mod dm_crypt vfat fat nls_cp437 nls_iso8859-1 af_alg algif_skcipher aesni_intel essiv; do
    modprobe "$m" 2>/dev/null || true
done
echo KVM_GUEST_START
bash /test/run.sh
rc=$?
echo "KVM_GUEST_EXIT $rc"
sync
echo o > /proc/sysrq-trigger
sleep 10
"""
    a.file("init", init_script.encode(), 0o755)
    tmp = out_path.with_suffix(".tmp")
    with gzip.open(tmp, "wb", compresslevel=2) as f:
        f.write(a.finish())
    tmp.rename(out_path)
    return out_path


def run_kvm_guest(
    base_initrd: Path,
    kernel: Path,
    disk_img: Path,
    sector_size: int,
    guest_script: str,
    *,
    journal_img: Path | None = None,
    extra_disks: list[Path] | None = None,
    kill_on_line: str | None = None,
    timeout: int = 180,
) -> tuple[int, str, bool]:
    overlay = CpioArchive()
    overlay.file("test/run.sh", guest_script.encode(), 0o755)
    overlay_gz = gzip.compress(overlay.finish(), compresslevel=1)

    with tempfile.NamedTemporaryFile(prefix="reloc-initrd-", suffix=".gz", delete=False) as tf:
        initrd_path = Path(tf.name)
        tf.write(base_initrd.read_bytes())
        tf.write(overlay_gz)

    qemu = [
        "qemu-system-x86_64",
        "-nodefaults",
        "-machine", "q35,accel=kvm:tcg",
        "-cpu", "host" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "max",
        "-m", "1024M",
        "-smp", "2",
        "-nographic",
        "-serial", "stdio",
        "-no-reboot",
        "-nic", "none",
        "-kernel", str(kernel),
        "-initrd", str(initrd_path),
        "-append", "console=ttyS0 panic=-1 oops=panic quiet loglevel=3",
        "-drive", f"file={disk_img},if=none,id=d0,format=raw,cache=none",
        "-device", f"virtio-blk-pci,drive=d0,logical_block_size={sector_size},physical_block_size={sector_size}",
    ]
    if journal_img is not None:
        qemu += [
            "-drive", f"file={journal_img},if=none,id=d1,format=raw,cache=none",
            "-device", "virtio-blk-pci,drive=d1",
        ]
    for idx, extra_img in enumerate(extra_disks or []):
        qemu += [
            "-drive", f"file={extra_img},if=none,id=extra{idx},format=raw,cache=none",
            "-device", f"virtio-blk-pci,drive=extra{idx}",
        ]
    proc = subprocess.Popen(qemu, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    lines: list[str] = []
    guest_rc = None
    killed_at_marker = False
    deadline = time.monotonic() + timeout
    try:
        assert proc.stdout is not None
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                proc.kill()
                tail = "\n".join(lines[-20:])
                raise TimeoutError(f"KVM guest timed out; tail:\n{tail}")
            r, _, _ = select.select([proc.stdout], [], [], min(0.5, rem))
            if r:
                raw = proc.stdout.readline()
                if not raw:
                    break
                line = raw.decode(errors="replace").rstrip("\r\n")
                lines.append(line)
                if kill_on_line and kill_on_line in line:
                    killed_at_marker = True
                    proc.kill()
                    break
                m = re.match(r"KVM_GUEST_EXIT (\d+)", line)
                if m:
                    guest_rc = int(m.group(1))
            elif proc.poll() is not None:
                break
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=15)
        initrd_path.unlink(missing_ok=True)

    output = "\n".join(lines)
    if killed_at_marker:
        return 137, output, True
    if guest_rc is None:
        return proc.returncode if proc.returncode is not None else 255, output, False
    return guest_rc, output, False


def kvm_power_setup_bash(
    ac_online: bool | None,
    bat_cap: int | None | str,
    *,
    bat_present: int | None = 1,
    periph_only: bool = False,
    unknown_type: bool = False,
) -> str:
    lines = ["rm -rf /tmp/pwr && mkdir -p /tmp/pwr"]
    if ac_online is not None:
        lines += [
            "mkdir -p /tmp/pwr/AC",
            "echo Mains > /tmp/pwr/AC/type",
            f"echo {'1' if ac_online else '0'} > /tmp/pwr/AC/online",
        ]
    if periph_only:
        lines += [
            "mkdir -p /tmp/pwr/hid-mouse",
            "echo Battery > /tmp/pwr/hid-mouse/type",
            "echo Device > /tmp/pwr/hid-mouse/scope",
            "echo 90 > /tmp/pwr/hid-mouse/capacity",
        ]
        return "\n".join(lines)
    if unknown_type:
        lines += [
            "mkdir -p /tmp/pwr/mystery",
            "echo Unknown > /tmp/pwr/mystery/type",
            "echo 90 > /tmp/pwr/mystery/capacity",
        ]
        return "\n".join(lines)
    if bat_cap != "none":
        lines += ["mkdir -p /tmp/pwr/BAT0", "echo Battery > /tmp/pwr/BAT0/type"]
        if bat_present is not None:
            lines.append(f"echo {bat_present} > /tmp/pwr/BAT0/present")
        if bat_cap is not None:
            lines.append(f"echo {bat_cap} > /tmp/pwr/BAT0/capacity")
    return "\n".join(lines)


def exercise_external_journal(
    aurora_stub: Path, apfuse_bin: Path, hook: Path, fix: FixtureInfo,
    work: Path, fault_at: str | None,
) -> None:
    """Use a real second block device even when the runner uses virtual storage."""
    kernel = find_host_kernel()
    if kernel is None:
        raise RuntimeError("external journal VM needs the running kernel and its modules")
    initrd = build_kvm_initrd(aurora_stub, apfuse_bin, hook, work.parent / "kvm-cache")
    journal = work / "journal.img"
    with journal.open("xb") as f:
        f.truncate(64 * MIB)
    run_cmd(["mkfs.ext4", "-q", "-F", str(journal)])
    setup = f"""set -euo pipefail
for m in virtio_pci virtio_blk ext4; do modprobe "$m" || true; done
for i in {{1..50}}; do
    if test -b /dev/vda{fix.stub_part} && test -b /dev/vdb; then break; fi
    sleep 0.1
done
mount -t ext4 /dev/vdb /mnt
{kvm_power_setup_bash(True, 51)}
args=(--chassis-type laptop --power-supply-root /tmp/pwr --journal-file /mnt/ext.journal)
"""
    start = f"""move=(aurora-stub relocate-grow --disk /dev/vda --device /dev/vda{fix.stub_part}
      --target-mb {fix.stub_target_mib} --chunk-mb 4 --commit)
# Volatile storage must still refuse before the first disk write.
before=$(sha256sum /dev/vda)
if msg=$("${{move[@]}}" --power-supply-root /tmp/pwr --chassis-type laptop --journal-file /tmp/unsafe 2>&1); then
    exit 1
fi
[[ $msg == *"external journal needs persistent storage"* ]]
[[ ! -e /tmp/unsafe && $(sha256sum /dev/vda) == "$before" ]]
"${{move[@]}}" "${{args[@]}}"
"""
    marker = None
    if fault_at:
        marker = f"RELOCATE_CHECKPOINT {fault_at}"
        start = f"""export AURORA_STUB_RELOCATE_FAULT_AT={fault_at}
export AURORA_STUB_RELOCATE_FAULT_MODE=marker-wait
""" + start
    finish = """
test -s /mnt/ext.journal
aurora-stub relocate-grow --status --disk /dev/vda "${args[@]}" | grep 'active=false phase=completed'
umount /mnt
echo JOURNAL_VERIFIED
"""
    rc, out, killed = run_kvm_guest(
        initrd, kernel, fix.img, fix.sector_size, setup + start + finish,
        journal_img=journal, kill_on_line=marker,
    )
    if fault_at:
        if not killed:
            raise AssertionError(f"missing {marker}, rc={rc}: {out[-600:]}")
        # Record the real util-linux invocations on the cold boot.
        resume = """
test -s /mnt/ext.journal
mkdir /tmp/tools
for tool in partx blockdev; do
    cat >"/tmp/tools/$tool" <<'SCRIPT'
#!/bin/sh
case "$1" in -u|--rereadpt) echo "REFRESH $*" >> /tmp/calls ;; esac
exec "/usr/bin/${0##*/}" "$@"
SCRIPT
    chmod 755 "/tmp/tools/$tool"
done
PATH=/tmp/tools:$PATH aurora-relocate-initramfs.sh /dev/vda "${args[@]}"
cat /tmp/calls
"""
        rc, out, _ = run_kvm_guest(
            initrd, kernel, fix.img, fix.sector_size, setup + resume + finish, journal_img=journal,
        )
        if "RELOCATE_STATUS active=true phase=shifting" not in out:
            raise AssertionError(f"cold boot missed the external journal: {out[-600:]}")
        calls = [line.removeprefix("REFRESH ") for line in out.splitlines() if line.startswith("REFRESH ")]
        if calls != [f"-u --nr {n} /dev/vda" for n in (13, 12, 11, 10)]:
            raise AssertionError(f"unexpected cold refresh: {calls} {out[-400:]}")
    required = ("RELOCATE_OK", "RELOCATE_PROGRESS", "eta=", "JOURNAL_VERIFIED")
    if rc or any(token not in out for token in required):
        raise AssertionError(f"external journal VM failed rc={rc}: {out[-600:]}")
    run_cmd(["e2fsck", "-fn", str(journal)])


def case_kvm_relocate(
    aurora_stub: Path,
    apfuse_bin: Path,
    base_initrd: Path,
    kernel: Path,
    case_dir: Path,
    *,
    name: str,
    layout: str,
    sector_size: int,
    fault_at: str | None = None,
    rollback_double_cut: bool = False,
    test_power_refusals: bool = False,
) -> CaseResult:
    """Real QEMU/KVM VM test:
    - VM1: unlock LUKS via systemd-cryptsetup -> shrink-root (PTY) -> close/lock LUKS ->
           optional power refusal checks -> offline relocate-grow (optional real QEMU SIGKILL!)
    - VM2 (after power cut): cold initramfs boot -> aurora-relocate-initramfs.sh (LUKS still LOCKED)
           resumes or rolls back -> unlock LUKS + full verify!
    - Host-side independent verification of dual GPT + APFS + ESP + /boot + LUKS + protected p1/p14.
    """
    t0 = time.monotonic()
    try:
        fix = build_multi_partition_fixture(
            case_dir, apfuse_bin, layout=layout, sector_size=sector_size, root_kind="luks2-btrfs"
        )
        p_stub = f"/dev/vda{fix.stub_part}"
        p_root = f"/dev/vda{fix.root_part}"

        power_refusal_block = ""
        if test_power_refusals:
            power_refusal_block = f"""
# Verify ALL #502 & #501 power refusals on laptop/unknown chassis
{kvm_power_setup_bash(True, 50)}
if aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --commit; then
    echo "FAIL_ACCEPTED_50"; exit 1
fi
{kvm_power_setup_bash(True, None)}
if aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --commit; then
    echo "FAIL_ACCEPTED_MISSING_CAP"; exit 1
fi
{kvm_power_setup_bash(False, 90)}
if aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --commit; then
    echo "FAIL_ACCEPTED_AC_OFFLINE"; exit 1
fi
{kvm_power_setup_bash(None, "none")}
if aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --commit; then
    echo "FAIL_ACCEPTED_EMPTY_DIR"; exit 1
fi
{kvm_power_setup_bash(True, "none")}
if aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --commit; then
    echo "FAIL_ACCEPTED_MAINS_ONLY"; exit 1
fi
{kvm_power_setup_bash(True, 80, bat_present=0)}
if aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --commit; then
    echo "FAIL_ACCEPTED_PRESENT_0"; exit 1
fi
{kvm_power_setup_bash(True, "none", periph_only=True)}
if aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --commit; then
    echo "FAIL_ACCEPTED_PERIPH_ONLY"; exit 1
fi
{kvm_power_setup_bash(True, "none", unknown_type=True)}
if aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --power-supply-root /tmp/pwr --commit; then
    echo "FAIL_ACCEPTED_UNKNOWN_TYPE"; exit 1
fi
echo "VM_POWER_REFUSALS_OK"
"""

        fault_env = ""
        if fault_at:
            fault_env = (
                f"export AURORA_STUB_RELOCATE_FAULT_AT={fault_at}\n"
                f"export AURORA_STUB_RELOCATE_FAULT_MODE=marker-wait\n"
            )

        vm1_script = f"""set -euo pipefail
printf '%s' '{TEST_PASSPHRASE}' > /tmp/k && chmod 600 /tmp/k
systemd-cryptsetup attach root {p_root} /tmp/k luks
rm -f /tmp/k
mount -t btrfs /dev/mapper/root /sysroot
python3 - <<'PYEOF'
import errno, fcntl, os, pty, re, select, subprocess, sys, termios, time
cmd = ["aurora-stub", "shrink-root", "--disk", "/dev/vda", "--device", "{p_root}", "--mount", "/sysroot", "--target-mb", "{fix.root_shrink_mib}", "--commit"]
mfd, sfd = pty.openpty()
def pre():
    os.setsid()
    fcntl.ioctl(sfd, termios.TIOCSCTTY, 0)
p = subprocess.Popen(cmd, stdin=sfd, stdout=sfd, stderr=sfd, preexec_fn=pre, close_fds=True)
os.close(sfd)
buf = bytearray()
replied = False
while True:
    r, _, _ = select.select([mfd], [], [], 0.25)
    if r:
        try:
            c = os.read(mfd, 4096)
        except OSError as e:
            if e.errno == errno.EIO:
                break
            raise
        if not c:
            break
        sys.stdout.buffer.write(c); sys.stdout.buffer.flush()
        buf.extend(c)
        if not replied and re.search(rb"Enter passphrase[^:\\n]*:", buf):
            replied = True
            t_end = time.monotonic() + 0.5
            while time.monotonic() < t_end:
                try:
                    if (termios.tcgetattr(mfd)[3] & termios.ECHO) == 0:
                        break
                except termios.error:
                    break
                time.sleep(0.01)
            time.sleep(0.02)
            os.write(mfd, b"{TEST_PASSPHRASE}\\n")
    if p.poll() is not None:
        break
os.close(mfd)
sys.exit(p.wait())
PYEOF
# Go strictly OFFLINE: unmount root and LOCK LUKS before raw relocation!
umount /sysroot
cryptsetup close root
sync
{power_refusal_block}
{kvm_power_setup_bash(True, 51)}
{fault_env}
aurora-stub relocate-grow --disk /dev/vda --device {p_stub} --target-mb {fix.stub_target_mib} --chunk-mb 4 --power-supply-root /tmp/pwr --commit
echo "VM1_RELOCATE_DONE"
"""
        kill_marker = f"RELOCATE_CHECKPOINT {fault_at}" if fault_at else None
        rc1, out1, killed1 = run_kvm_guest(
            base_initrd, kernel, fix.img, sector_size, vm1_script, kill_on_line=kill_marker
        )
        if fault_at:
            if not killed1:
                raise AssertionError(f"VM1 did not hit {kill_marker} (rc={rc1}):\n{out1[-600:]}")
        else:
            if rc1 != 0 or "VM1_RELOCATE_DONE" not in out1:
                raise AssertionError(f"VM1 failed rc={rc1}:\n{out1[-600:]}")
            if test_power_refusals and "VM_POWER_REFUSALS_OK" not in out1:
                raise AssertionError("VM1 power refusal checks did not pass")

        if rollback_double_cut:
            # Cold VM2: start rollback with a SECOND real QEMU SIGKILL mid-rollback!
            vm2_rb = f"""set -euo pipefail
{kvm_power_setup_bash(True, 51)}
export AURORA_STUB_RELOCATE_FAULT_AT=mid-rollback-chunk:2
export AURORA_STUB_RELOCATE_FAULT_MODE=marker-wait
aurora-stub relocate-grow --rollback --disk /dev/vda --power-supply-root /tmp/pwr --commit
"""
            rc2, out2, killed2 = run_kvm_guest(
                base_initrd, kernel, fix.img, sector_size, vm2_rb,
                kill_on_line="RELOCATE_CHECKPOINT mid-rollback-chunk:2",
            )
            if not killed2:
                raise AssertionError(f"VM2 rollback did not hit mid-rollback-chunk:2 (rc={rc2}):\n{out2[-600:]}")

        # Cold verification VM (VM2 or VM3): runs initramfs hook BEFORE unlocking LUKS, then unlocks & verifies inside guest!
        cold_power_refusals = ""
        if fault_at == "after-primary-gpt-write":
            cold_power_refusals = f"""
# Simulate a recovery image that contains the mover but lacks blockdev.
if msg=$(PATH=/nonexistent AURORA_STUB=/usr/bin/aurora-stub /usr/bin/aurora-relocate-initramfs.sh /dev/vda 2>&1); then
  echo "FAIL_MISSING_BLOCKDEV"; exit 1
fi
case "$msg" in
  *"missing blockdev. Keep volumes locked and offline."*) echo "VM_MISSING_BLOCKDEV_OK" ;;
  *) echo "$msg"; exit 1 ;;
esac
# Verify #502 fail-closed power refusals on BOTH cold resume and rollback after torn primary GPT!
for mode in resume rollback; do
  for state in empty mains_only present0 periph unknown; do
    case "$state" in
      empty) {kvm_power_setup_bash(None, "none").replace(chr(10), "; ")} ;;
      mains_only) {kvm_power_setup_bash(True, "none").replace(chr(10), "; ")} ;;
      present0) {kvm_power_setup_bash(True, 80, bat_present=0).replace(chr(10), "; ")} ;;
      periph) {kvm_power_setup_bash(True, "none", periph_only=True).replace(chr(10), "; ")} ;;
      unknown) {kvm_power_setup_bash(True, "none", unknown_type=True).replace(chr(10), "; ")} ;;
    esac
    if aurora-stub relocate-grow --"$mode" --disk /dev/vda --power-supply-root /tmp/pwr --commit; then
      echo "FAIL_COLD_${{mode}}_${{state}}"; exit 1
    fi
  done
done
echo "VM_COLD_502_REFUSALS_OK"
"""
        vm_final_script = f"""set -euo pipefail
export AURORA_POWER_WAIT_SECS=0
{cold_power_refusals}
{kvm_power_setup_bash(True, 51)}
# Pre-cryptsetup initramfs stage: LUKS is LOCKED; auto-resume or auto-finish rollback!
aurora-relocate-initramfs.sh /dev/vda --power-supply-root /tmp/pwr
partx -u /dev/vda || true
apfuse verify {p_stub}
fsck.fat -n /dev/vda{fix.esp_part}
{f'e2fsck -fn /dev/vda{fix.boot_part}' if fix.boot_part else ''}
printf '%s' '{TEST_PASSPHRASE}' > /tmp/k && chmod 600 /tmp/k
systemd-cryptsetup attach root {p_root} /tmp/k luks
rm -f /tmp/k
btrfs check --readonly /dev/mapper/root
mount -t btrfs /dev/mapper/root /sysroot
test -f /sysroot/etc/aurora-relocate-marker
umount /sysroot
cryptsetup close root
echo "VM_FINAL_VERIFY_OK"
"""
        rc_f, out_f, _ = run_kvm_guest(base_initrd, kernel, fix.img, sector_size, vm_final_script)
        if rc_f != 0 or "VM_FINAL_VERIFY_OK" not in out_f:
            raise AssertionError(f"Cold verify VM failed rc={rc_f}:\n{out_f[-700:]}")

        # Host-side exhaustive SHA-256 + dual GPT + APFS + ESP + /boot + LUKS + p1/p14 verification!
        verify_fixture_cold(apfuse_bin, fix, case_dir, expect_grown=not rollback_double_cut)

        phase_desc = (
            f"kvm-cut@{fault_at}+rb-cut" if rollback_double_cut
            else (f"kvm-cut@{fault_at}" if fault_at else ("power-refusals+51%" if test_power_refusals else "full"))
        )
        detail = (
            f"KVM {'double-cut rollback' if rollback_double_cut else ('hard kill @ ' + fault_at + ' -> initramfs resume' if fault_at else 'shrink+relocate+grow')} "
            f"-> cold VM unlock + apfuse/fsck.fat/e2fsck/btrfs/SHA + p1/p14 untouched"
        )
        return CaseResult(
            name, "kvm", f"{layout} (luks2-btrfs)", sector_size, phase_desc,
            "rollback+verify" if rollback_double_cut else "grow+verify",
            "PASS", time.monotonic() - t0, detail,
        )
    except Exception as e:
        return CaseResult(
            name, "kvm", f"{layout} (luks2-btrfs)", sector_size, fault_at or "none",
            "pass", "FAIL", time.monotonic() - t0,
            " | ".join(l.strip() for l in str(e).splitlines() if l.strip())[-220:],
        )


def format_markdown(results: list[CaseResult]) -> str:
    lines = [
        "| Case | Backend | Layout | Sector | Phase / Cut | Expected | Result | Time | Notes |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        lines.append(
            f"| `{r.name}` | {r.backend} | {r.layout} | {r.sector_size}B | {r.phase_or_cut} | "
            f"{r.expected} | **{r.status}** | {r.duration_s:.1f}s | {r.detail.replace('|', '/')} |"
        )
    passed = sum(1 for r in results if r.status == "PASS")
    failed = len(results) - passed
    lines.append("")
    lines.append(f"**Summary:** {passed}/{len(results)} PASS, {failed} FAIL")
    return "\n".join(lines) + "\n"


def format_tsv(results: list[CaseResult]) -> str:
    rows = ["\t".join(["case", "backend", "layout", "sector_size", "phase_or_cut", "expected", "status", "duration_s", "detail"])]
    for r in results:
        rows.append("\t".join([
            r.name, r.backend, r.layout, str(r.sector_size), r.phase_or_cut,
            r.expected, r.status, f"{r.duration_s:.2f}", r.detail.replace("\t", " "),
        ]))
    return "\n".join(rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Crash-safe in-place stub grow & relocation VM/loop matrix")
    ap.add_argument("--backend", choices=["image", "loop", "kvm", "both"], default="loop")
    ap.add_argument("--bin", type=Path, required=True, help="Path to aurora-stub binary")
    ap.add_argument("--apfuse-bin", type=Path, help="Path to apfuse binary")
    ap.add_argument("--workdir", type=Path, help="Scratch directory for disposable disk images (loop needs persistent storage, defaults to the current directory)")
    ap.add_argument("--report-md", type=Path)
    ap.add_argument("--report-tsv", type=Path)
    ap.add_argument("--journal-vm", action="store_true",
                    help="Run external loop journal cases with a second persistent QEMU disk")
    ap.add_argument("--only", help="Comma-separated list of case names")
    args = ap.parse_args()

    if args.backend != "image" and os.geteuid() != 0:
        print("error: loop and KVM backends require root (sudo)", file=sys.stderr)
        return 2

    aurora_stub = args.bin.resolve()
    if args.backend != "image" and not args.apfuse_bin:
        ap.error("--apfuse-bin is required for loop or KVM")
    apfuse_bin = args.apfuse_bin.resolve() if args.apfuse_bin else None
    initramfs_hook = (Path(__file__).resolve().parent / "aurora-relocate-initramfs.sh").resolve()
    only_set = set(args.only.split(",")) if args.only else None

    if args.workdir:
        args.workdir.mkdir(parents=True, exist_ok=True)
        work_root = args.workdir.resolve()
        cleanup_work = False
    else:
        # Loop cases exercise a real external journal. TMPDIR is often
        # tmpfs, which must remain ineligible for live recovery.
        parent = Path.cwd() if args.backend in ("loop", "both") else None
        work_root = Path(tempfile.mkdtemp(prefix="aurora-relocate-matrix-", dir=parent))
        cleanup_work = True

    results: list[CaseResult] = []

    def want(name: str) -> bool:
        return only_set is None or name in only_set

    def record(res: CaseResult):
        results.append(res)
        print(
            f"[{res.status:4s}] {res.name:36s} ({res.backend}, {res.sector_size}B, {res.phase_or_cut}) "
            f"{res.duration_s:.1f}s -- {res.detail}",
            flush=True,
        )

    try:
        if args.backend in ("image", "loop", "both"):
            for case in ("forward-sector", "rollback-sector", "partial-rollback", "short-shift", "primary-crc",
                         "backup-crc", "repeat-resume", "journal-slot", "late-battery"):
                if want("image-" + case):
                    with tempfile.TemporaryDirectory(dir=work_root) as tmp:
                        record(case_image_recovery(aurora_stub, initramfs_hook, Path(tmp), case))

        if args.backend in ("loop", "both"):
            loop_cases = [
                # Layouts
                ("j616s-4k-full-grow", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="j616s-4k-full-grow", layout="j616s-4k", sector_size=4096)),
                ("j616s-4k-keyring-systemd-grow", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="j616s-4k-keyring-systemd-grow", layout="j616s-4k", sector_size=4096, open_mode="systemd-cryptsetup")),
                ("j616s-4k-external-journal", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="j616s-4k-external-journal", layout="j616s-4k", sector_size=4096, external_journal=True, journal_vm=args.journal_vm)),
                ("cut-external-journal", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-external-journal", layout="j616s-4k", sector_size=4096, external_journal=True, journal_vm=args.journal_vm, fault_at="after-chunk-checkpoint:1")),
                ("multi-512-luks2-grow", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="multi-512-luks2-grow", layout="multi-512", sector_size=512)),
                ("plain-btrfs-4k-grow", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="plain-btrfs-4k-grow", layout="j616s-4k", sector_size=4096, root_kind="plain-btrfs")),
                ("plain-ext4-4k-grow", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="plain-ext4-4k-grow", layout="plain-ext4-4k", sector_size=4096, root_kind="plain-ext4")),
                ("desktop-chassis-battery-free", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="desktop-chassis-battery-free", layout="j616s-4k", sector_size=4096, desktop_chassis=True)),
                # Power-cut resume at EVERY phase
                ("cut-after-journal-init", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-after-journal-init", layout="j616s-4k", sector_size=4096, fault_at="after-journal-init")),
                ("cut-mid-chunk-before-checkpoint", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-mid-chunk-before-checkpoint", layout="j616s-4k", sector_size=4096, fault_at="mid-chunk-before-checkpoint:3")),
                ("cut-mid-luks-p13", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-mid-luks-p13", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:part:13")),
                ("cut-mid-boot-p12", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-mid-boot-p12", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:part:12")),
                ("cut-mid-esp-p11", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-mid-esp-p11", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:part:11")),
                ("cut-after-copy-complete", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-after-copy-complete", layout="j616s-4k", sector_size=4096, fault_at="after-copy-complete")),
                ("cut-after-primary-gpt-write", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-after-primary-gpt-write", layout="j616s-4k", sector_size=4096, fault_at="after-primary-gpt-write")),
                ("cut-after-gpt-update", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-after-gpt-update", layout="j616s-4k", sector_size=4096, fault_at="after-gpt-update")),
                ("cut-after-apfs-grow", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="cut-after-apfs-grow", layout="j616s-4k", sector_size=4096, fault_at="after-apfs-grow")),
                # Crash-safe rollback (including power cut DURING rollback and torn GPT rollback)
                ("rollback-after-mid-luks-cut", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="rollback-after-mid-luks-cut", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:mid", rollback=True)),
                ("rollback-cut-mid-rollback", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="rollback-cut-mid-rollback", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:mid", rollback=True, rollback_fault="mid-rollback-chunk:2")),
                ("rollback-cut-after-intent", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="rollback-cut-after-intent", layout="j616s-4k", sector_size=4096, fault_at="after-gpt-update", rollback=True, rollback_fault="after-rollback-intent")),
                ("rollback-after-primary-gpt-torn", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="rollback-after-primary-gpt-torn", layout="j616s-4k", sector_size=4096, fault_at="after-primary-gpt-write", rollback=True)),
                # Mid-move AC drop refusal + resume after AC restored
                ("pause-resume-mid-move-ac-loss", lambda d: case_loop_relocate(aurora_stub, apfuse_bin, initramfs_hook, d, name="pause-resume-mid-move-ac-loss", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:3", mid_ac_drop=True)),
                # Clean refusals (zero disk writes)
                ("refuse-power-battery-50", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-power-battery-50", kind="power-battery-50")),
                ("refuse-power-missing-capacity", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-power-missing-capacity", kind="power-missing-capacity")),
                ("refuse-power-ac-offline", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-power-ac-offline", kind="power-ac-offline")),
                ("refuse-power-laptop-empty-dir", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-power-laptop-empty-dir", kind="power-laptop-empty-dir")),
                ("refuse-power-laptop-mains-only", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-power-laptop-mains-only", kind="power-laptop-mains-only")),
                ("refuse-power-laptop-present-0", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-power-laptop-present-0", kind="power-laptop-present-0")),
                ("refuse-power-laptop-periph-only", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-power-laptop-periph-only", kind="power-laptop-periph-only")),
                ("refuse-power-laptop-unknown-type", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-power-laptop-unknown-type", kind="power-laptop-unknown-type")),
                ("refuse-luks-unlocked", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-luks-unlocked", kind="luks-unlocked")),
                ("refuse-luks-unlocked-alias", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-luks-unlocked-alias", kind="luks-unlocked")),
                ("refuse-esp-mounted", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-esp-mounted", kind="esp-mounted")),
                ("refuse-esp-mounted-alias", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-esp-mounted-alias", kind="esp-mounted")),
                ("refuse-insufficient-space", lambda d: case_loop_refusal(aurora_stub, apfuse_bin, d, name="refuse-insufficient-space", kind="insufficient-space")),
            ]
            for cname, fn in loop_cases:
                if not want(cname):
                    continue
                cdir = work_root / f"loop-{cname}"
                cdir.mkdir(parents=True, exist_ok=True)
                try:
                    record(fn(cdir))
                finally:
                    shutil.rmtree(cdir, ignore_errors=True)

        if args.backend in ("kvm", "both"):
            kernel = find_host_kernel()
            if kernel is None or not shutil.which("qemu-system-x86_64"):
                print("error: KVM backend needs qemu-system-x86_64 and readable host vmlinuz", file=sys.stderr)
                return 2
            base_initrd = build_kvm_initrd(aurora_stub, apfuse_bin, initramfs_hook, work_root / "kvm-cache")
            kvm_cases = [
                ("kvm-j616s-4k-full", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-j616s-4k-full", layout="j616s-4k", sector_size=4096)),
                ("kvm-j616s-4k-power-refusals", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-j616s-4k-power-refusals", layout="j616s-4k", sector_size=4096, test_power_refusals=True)),
                ("kvm-j616s-4k-cut-mid-chunk", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-j616s-4k-cut-mid-chunk", layout="j616s-4k", sector_size=4096, fault_at="mid-chunk-before-checkpoint:3")),
                ("kvm-j616s-4k-cut-mid-luks", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-j616s-4k-cut-mid-luks", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:part:13")),
                ("kvm-j616s-4k-cut-mid-esp", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-j616s-4k-cut-mid-esp", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:part:11")),
                ("kvm-j616s-4k-cut-torn-gpt", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-j616s-4k-cut-torn-gpt", layout="j616s-4k", sector_size=4096, fault_at="after-primary-gpt-write")),
                ("kvm-j616s-4k-cut-after-gpt", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-j616s-4k-cut-after-gpt", layout="j616s-4k", sector_size=4096, fault_at="after-gpt-update")),
                ("kvm-j616s-4k-cut-rollback", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-j616s-4k-cut-rollback", layout="j616s-4k", sector_size=4096, fault_at="after-chunk-checkpoint:mid", rollback_double_cut=True)),
                ("kvm-512b-multi-full", lambda d: case_kvm_relocate(aurora_stub, apfuse_bin, base_initrd, kernel, d, name="kvm-512b-multi-full", layout="multi-512", sector_size=512)),
            ]
            for cname, fn in kvm_cases:
                if not want(cname):
                    continue
                cdir = work_root / f"kvm-{cname}"
                cdir.mkdir(parents=True, exist_ok=True)
                try:
                    record(fn(cdir))
                finally:
                    shutil.rmtree(cdir, ignore_errors=True)

        md = format_markdown(results)
        tsv = format_tsv(results)
        print("\n" + md)
        if args.report_md:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            args.report_md.write_text(md)
        if args.report_tsv:
            args.report_tsv.parent.mkdir(parents=True, exist_ok=True)
            args.report_tsv.write_text(tsv)

        failed = sum(1 for r in results if r.status != "PASS")
        return 0 if failed == 0 and len(results) > 0 else 1
    finally:
        if cleanup_work:
            shutil.rmtree(work_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
