#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Upgrade-stub LUKS2 & root shrink VM/loop test matrix.

Exercises `aurora-stub shrink-root` end-to-end across:
  - LUKS2 + btrfs-in-LUKS: key location dm-crypt vs keyring, 512B vs 4096B sectors
  - Auth behaviour: try non-interactive first, --token-only (refusal without token
    and success with enrolled luks2-keyring token), and ONE local PTY passphrase
    prompt fallback (success, EOF, foreground Ctrl-C and terminal hangup)
  - systemd-cryptsetup / initramfs-opened root (512B and 4K sectors)
  - Clean refusals (zero disk writes): LVM (raw PV and LVM-on-LUKS),
    detached LUKS2 header, LUKS1, mounted ext4
  - Plain filesystems: plain btrfs (512B and 4K), plain unmounted ext4 (512B and 4K)
  - Power-cut simulation at EVERY step boundary (after-fs-shrink,
    after-crypt-resize, after-gpt-write, after-partx) with cold reattach/reboot,
    unlock, btrfs check --readonly / e2fsck -fn, payload SHA-256, LUKS2 header
    SHA-256, and dual primary+backup GPT verification.

Supports both `--backend loop` (runs in GitHub Actions CI & locally with sudo)
and `--backend kvm` (boots real QEMU/KVM guests with virtio-blk 512B/4K disks,
initramfs systemd-cryptsetup unlock, and real QEMU SIGKILL power cuts).
"""

import argparse
import errno
import fcntl
import gzip
import hashlib
import io
import json
import os
import pty
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
from dataclasses import dataclass
from pathlib import Path

TEST_PASSPHRASE = "aurora-luks-matrix-test-pass"
WRONG_PASSPHRASE = "aurora-luks-matrix-wrong-pass"
DISK_MIB = 640
PART_START_MIB = 16
PART_ORIG_MIB = 512
PART_TARGET_MIB = 384
MIB = 1024 * 1024


@dataclass
class CaseResult:
    name: str
    backend: str
    layout: str
    sector_size: int
    key_loc: str
    auth_path: str
    power_cut: str
    expected: str
    status: str
    duration_s: float
    detail: str


def run_cmd(argv, *, input_bytes=None, check=True, env=None, timeout=180):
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


def read_gpt_snapshot(img: Path, sector_size: int) -> bytes:
    """Read primary GPT (LBA 0..34) and backup GPT (last 34 LBAs) for exact diffing."""
    size = img.stat().st_size
    span = min(34 * sector_size, size // 2)
    with open(img, "rb") as f:
        head = f.read(span)
        f.seek(size - span)
        tail = f.read(span)
    return head + tail


def crc32_ieee(data: bytes) -> int:
    import zlib
    return zlib.crc32(data) & 0xFFFFFFFF


def verify_dual_gpt_image(img: Path, sector_size: int, expected_part1_bytes: int | None = None):
    """Independent dual primary+backup GPT CRC32 and partition-1 size check on the raw image."""
    size = img.stat().st_size
    total_lbas = size // sector_size
    with open(img, "rb") as f:
        f.seek(sector_size)
        pri_hdr = f.read(sector_size)
        f.seek((total_lbas - 1) * sector_size)
        bak_hdr = f.read(sector_size)

        def check_hdr(hdr, exp_my_lba, label):
            if hdr[:8] != b"EFI PART":
                raise AssertionError(f"{label} GPT missing EFI PART")
            hsz = struct.unpack_from("<I", hdr, 12)[0]
            stored = struct.unpack_from("<I", hdr, 16)[0]
            copy = bytearray(hdr[:hsz])
            copy[16:20] = b"\x00\x00\x00\x00"
            if crc32_ieee(copy) != stored:
                raise AssertionError(f"{label} GPT header CRC32 mismatch")
            my_lba, alt_lba = struct.unpack_from("<QQ", hdr, 24)
            entries_lba, num_ent, ent_sz, arr_crc = struct.unpack_from("<QIII", hdr, 72)
            if my_lba != exp_my_lba:
                raise AssertionError(f"{label} GPT my_lba={my_lba} != {exp_my_lba}")
            return alt_lba, entries_lba, num_ent, ent_sz, arr_crc

        p_alt, p_elba, p_num, p_esz, p_acrc = check_hdr(pri_hdr, 1, "primary")
        b_alt, b_elba, b_num, b_esz, b_acrc = check_hdr(bak_hdr, total_lbas - 1, "backup")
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
        start_lba, end_lba = struct.unpack_from("<QQ", p_arr, 32)
        part1_bytes = (end_lba - start_lba + 1) * sector_size
        if expected_part1_bytes is not None and part1_bytes != expected_part1_bytes:
            raise AssertionError(
                f"GPT partition 1 size {part1_bytes} != expected {expected_part1_bytes}"
            )
        return part1_bytes


def find_systemd_cryptsetup() -> str | None:
    for cand in (
        "/usr/lib/systemd/systemd-cryptsetup",
        "/lib/systemd/systemd-cryptsetup",
        "/usr/bin/systemd-cryptsetup",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("systemd-cryptsetup")


def detect_crypt_key_location(mapper_name: str) -> str:
    p = run_cmd(["cryptsetup", "status", mapper_name])
    for line in p.stdout.decode(errors="replace").splitlines():
        if "key location:" in line.lower():
            return line.split(":", 1)[1].strip()
    return "unknown"


def detect_luks_payload_offset(part_dev: str) -> int:
    p = run_cmd(["cryptsetup", "luksDump", "--dump-json-metadata", part_dev])
    doc = json.loads(p.stdout.decode())
    seg = next(iter(doc["segments"].values()))
    return int(seg["offset"])


def read_part_prefix_sha(part_dev: str, length: int) -> str:
    h = hashlib.sha256()
    rem = length
    with open(part_dev, "rb") as f:
        while rem > 0:
            chunk = f.read(min(rem, 1024 * 1024))
            if not chunk:
                break
            h.update(chunk)
            rem -= len(chunk)
    return h.hexdigest()


def run_with_pty(argv, *, passphrase_reply: bytes | None, cancel="eof", env=None, timeout=120):
    """Run argv attached to a real controlling PTY, count passphrase prompts, and reply once."""
    master_fd, slave_fd = pty.openpty()
    prompt_count = 0
    replied = False
    captured = bytearray()

    def preexec():
        os.setsid()
        fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        argv,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        preexec_fn=preexec,
        env=env,
        close_fds=True,
    )
    os.close(slave_fd)
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise TimeoutError(f"PTY command timed out: {' '.join(argv)}")
            r, _, _ = select.select([master_fd], [], [], min(0.25, remaining))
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
                text = captured.decode(errors="replace")
                prompts_now = len(re.findall(r"Enter passphrase[^:\n]*:", text))
                if prompts_now > prompt_count:
                    prompt_count = prompts_now
                    if not replied:
                        replied = True
                        # Wait until cryptsetup finishes tcsetattr(..., TCSAFLUSH) to disable ECHO,
                        # otherwise TCSAFLUSH can discard an immediate write on the PTY.
                        echo_deadline = time.monotonic() + 0.5
                        while time.monotonic() < echo_deadline:
                            try:
                                if (termios.tcgetattr(master_fd)[3] & termios.ECHO) == 0:
                                    break
                            except termios.error:
                                break
                            time.sleep(0.01)
                        time.sleep(0.02)
                        if passphrase_reply is None:
                            attrs = termios.tcgetattr(master_fd)
                            if attrs[3] & termios.ECHO or os.tcgetpgrp(master_fd) != proc.pid:
                                raise AssertionError("not at a foreground, no-echo prompt")
                            if cancel == "hangup":
                                os.close(master_fd)
                                master_fd = None
                                break
                            if cancel == "interrupt" and not attrs[3] & termios.ISIG:
                                raise AssertionError("foreground interrupts disabled")
                            index = termios.VINTR if cancel == "interrupt" else termios.VEOF
                            os.write(master_fd, attrs[6][index])
                        else:
                            os.write(master_fd, passphrase_reply + b"\n")
            if proc.poll() is not None:
                # Drain any remaining bytes.
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        c2 = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not c2:
                        break
                    captured.extend(c2)
                break
        # A closed PTY can precede the parent's mapping audit and rollback.
        proc.wait(timeout=max(0.1, deadline - time.monotonic()))
    finally:
        if master_fd is not None:
            os.close(master_fd)
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=15)
    text = captured.decode(errors="replace")
    prompt_count = len(re.findall(r"Enter passphrase[^:\n]*:", text))
    return proc.returncode, text, prompt_count


class LoopEnv:
    """Tracks resources created for one loop-device test case and tears them down safely."""

    def __init__(self, case_dir: Path, prefix: str):
        self.case_dir = case_dir
        self.prefix = prefix
        self.mounts: list[Path] = []
        self.vgs: list[str] = []
        self.dm_raw: list[str] = []
        self.crypts: list[str] = []
        self.loops: list[str] = []
        self.key_ids: list[str] = []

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

    def umount_fs(self, mp: Path, lazy: bool = False):
        cmd = ["umount"]
        if lazy:
            cmd.append("-l")
        cmd.append(str(mp))
        run_cmd(cmd, check=False)
        if mp in self.mounts:
            self.mounts.remove(mp)

    def cleanup(self):
        for mp in reversed(list(self.mounts)):
            run_cmd(["umount", "-l", str(mp)], check=False)
        self.mounts.clear()
        for vg in reversed(list(self.vgs)):
            run_cmd(["vgchange", "-an", vg], check=False)
        self.vgs.clear()
        for dm in reversed(list(self.dm_raw)):
            run_cmd(["dmsetup", "remove", "--force", dm], check=False)
        self.dm_raw.clear()
        for cr in reversed(list(self.crypts)):
            run_cmd(["cryptsetup", "close", cr], check=False)
            run_cmd(["dmsetup", "remove", "--force", cr], check=False)
        self.crypts.clear()
        for lp in reversed(list(self.loops)):
            run_cmd(["losetup", "-d", lp], check=False)
        self.loops.clear()
        for kid in reversed(list(self.key_ids)):
            run_cmd(["keyctl", "unlink", kid, "@u"], check=False)
            run_cmd(["keyctl", "unlink", kid, "@s"], check=False)
        self.key_ids.clear()


def create_gpt_disk(img: Path, sector_size: int, disk_mib: int = DISK_MIB, part_mib: int = PART_ORIG_MIB):
    with open(img, "wb") as f:
        f.truncate(disk_mib * MIB)
    start_sec = (PART_START_MIB * MIB) // sector_size
    size_sec = (part_mib * MIB) // sector_size
    script = f"label: gpt\nstart={start_sec}, size={size_sec}, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"AuroraRoot\"\n"
    # Partition via a temporary loop device configured with --sector-size so
    # util-linux < 2.40 (Ubuntu 24.04 CI, where sfdisk lacks --sector-size) works.
    loop = run_cmd([
        "losetup", "--find", "--show", "--sector-size", str(sector_size), str(img),
    ]).stdout.decode().strip()
    try:
        run_cmd(["sfdisk", "--no-reread", loop], input_bytes=script.encode())
    finally:
        run_cmd(["losetup", "-d", loop], check=False)


def populate_payload(mp: Path) -> dict[str, str]:
    """Write deterministic files inside root and return {relpath: sha256}."""
    sums = {}
    (mp / "etc").mkdir(exist_ok=True)
    sentinel = b"aurora-luks-shrink-matrix-sentinel-v1\n" * 64
    (mp / "etc" / "aurora-marker").write_bytes(sentinel)
    sums["etc/aurora-marker"] = sha256_bytes(sentinel)

    # 12 MiB pseudo-random payload so btrfs has real data extents beyond metadata.
    blob = bytearray()
    seed = hashlib.sha256(b"aurora-matrix-seed").digest()
    while len(blob) < 12 * MIB:
        seed = hashlib.sha256(seed).digest()
        blob.extend(seed * 1024)
    blob_bytes = bytes(blob[: 12 * MIB])
    (mp / "payload.bin").write_bytes(blob_bytes)
    sums["payload.bin"] = sha256_bytes(blob_bytes)
    run_cmd(["sync"])
    return sums


def verify_payload(mp: Path, expected: dict[str, str]):
    for rel, exp_sha in expected.items():
        got = sha256_file(mp / rel)
        if got != exp_sha:
            raise AssertionError(f"payload digest mismatch for {rel}: {got} != {exp_sha}")


def open_luks2(env: LoopEnv, part: str, mapper: str, mode: str, keyfile: Path | None = None):
    """Open a LUKS2 partition in keyring, dm-crypt, or systemd-cryptsetup mode."""
    if mode == "dm-crypt":
        run_cmd(
            ["cryptsetup", "open", "--type", "luks2", "--disable-keyring", "--key-file", "-", part, mapper],
            input_bytes=TEST_PASSPHRASE.encode(),
        )
        env.crypts.append(mapper)
    elif mode == "keyring":
        run_cmd(
            ["cryptsetup", "open", "--type", "luks2", "--key-file", "-", part, mapper],
            input_bytes=TEST_PASSPHRASE.encode(),
        )
        env.crypts.append(mapper)
    elif mode == "systemd-cryptsetup":
        sc = find_systemd_cryptsetup()
        if not sc:
            raise RuntimeError("systemd-cryptsetup binary not found")
        assert keyfile is not None
        keyfile.write_bytes(TEST_PASSPHRASE.encode())
        os.chmod(keyfile, 0o600)
        run_cmd([sc, "attach", mapper, part, str(keyfile), "luks"])
        env.crypts.append(mapper)
    else:
        raise ValueError(f"unknown open mode {mode}")


def mounted_lengths(mp: Path, mdev: str) -> tuple[int, int]:
    show = run_cmd(["btrfs", "filesystem", "show", "--raw", str(mp)]).stdout
    sizes = re.findall(rb"devid\s+\d+\s+size\s+(\d+)", show)
    if len(sizes) != 1:
        raise AssertionError("expected one Btrfs device")
    mapping = run_cmd(["blockdev", "--getsize64", mdev]).stdout
    return int(sizes[0]), int(mapping)


def cold_reopen_and_verify_luks2(
    env: LoopEnv,
    img: Path,
    sector_size: int,
    mapper: str,
    open_mode: str,
    expected_part_bytes: int,
    expected_hdr_sha: str,
    payload_offset: int,
    expected_sums: dict[str, str],
    keyfile: Path | None = None,
    expected_lengths: tuple[int, int] | None = None,
):
    """Simulate a cold reboot: detach loop, verify dual GPT, reattach, unlock, btrfs check, verify SHA-256."""
    verify_dual_gpt_image(img, sector_size, expected_part_bytes)
    loop = env.attach_loop(img, sector_size)
    part = f"{loop}p1"
    got_hdr_sha = read_part_prefix_sha(part, payload_offset)
    if got_hdr_sha != expected_hdr_sha:
        raise AssertionError(f"LUKS2 header/keyslot SHA changed: {got_hdr_sha} != {expected_hdr_sha}")
    open_luks2(env, part, mapper, open_mode, keyfile=keyfile)
    mdev = f"/dev/mapper/{mapper}"
    run_cmd(["btrfs", "check", "--readonly", mdev])
    mp = env.case_dir / "verify_mnt"
    env.mount_fs(mdev, mp, "btrfs")
    verify_payload(mp, expected_sums)
    if expected_lengths is not None:
        actual = mounted_lengths(mp, mdev)
        if actual != expected_lengths:
            raise AssertionError(f"reopened lengths {actual}, expected {expected_lengths}")
    env.umount_fs(mp)
    run_cmd(["cryptsetup", "close", mapper])
    env.crypts.remove(mapper)
    env.detach_loop(loop)


def parse_auth_from_output(output: str) -> str:
    m = re.search(r"SHRINK_OK .*auth=(\S+)", output)
    return m.group(1) if m else "none"


def case_luks2_shrink(
    aurora_stub: Path,
    case_dir: Path,
    *,
    name: str,
    sector_size: int,
    open_mode: str,
    auth_mode: str,
    power_cut: str | None = None,
    initial_fs_mib: int | None = None,
) -> CaseResult:
    t0 = time.monotonic()
    env = LoopEnv(case_dir, name)
    img = case_dir / "disk.img"
    mapper = f"aurmat_{name.replace('-', '_')}_{os.getpid()}"[:48]
    keyfile = case_dir / "test.key"
    key_loc = "?"
    cancel = {"pty-cancel": "eof", "pty-interrupt": "interrupt", "pty-hangup": "hangup"}.get(auth_mode)
    refusal = auth_mode == "token-only-refuse" or bool(cancel)
    auth_used = "none"
    try:
        create_gpt_disk(img, sector_size)
        loop = env.attach_loop(img, sector_size)
        part = f"{loop}p1"
        run_cmd(
            [
                "cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
                "--sector-size", str(sector_size),
                "--key-file", "-", part,
            ],
            input_bytes=TEST_PASSPHRASE.encode(),
        )
        payload_offset = detect_luks_payload_offset(part)

        # Optional enrolled luks2-keyring token before opening (stored in session keyring @s).
        if auth_mode == "token-enrolled":
            key_desc = f"aurora-matrix-tok-{os.getpid()}"
            kp = run_cmd(
                ["keyctl", "padd", "user", key_desc, "@s"],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            env.key_ids.append(kp.stdout.decode().strip())
            run_cmd([
                "cryptsetup", "token", "add",
                "--key-description", key_desc,
                "--key-slot", "0",
                part,
            ])

        hdr_sha_before = read_part_prefix_sha(part, payload_offset)
        open_luks2(env, part, mapper, open_mode, keyfile=keyfile)
        key_loc = detect_crypt_key_location(mapper)
        mdev = f"/dev/mapper/{mapper}"
        run_cmd(["mkfs.btrfs", "-q", "-f", mdev])
        mp = case_dir / "mnt"
        env.mount_fs(mdev, mp, "btrfs")
        expected_sums = populate_payload(mp)
        if initial_fs_mib is not None:
            run_cmd(["btrfs", "filesystem", "resize", f"{initial_fs_mib}M", str(mp)])
            run_cmd(["btrfs", "filesystem", "sync", str(mp)])
        lengths_before = mounted_lengths(mp, mdev)
        if cancel and lengths_before[0] <= PART_TARGET_MIB * MIB - payload_offset:
            raise AssertionError(f"test requires a shrinkable filesystem {lengths_before}")
        if initial_fs_mib is not None and lengths_before[0] != initial_fs_mib * MIB:
            raise AssertionError(f"unexpected initial filesystem size {lengths_before}")
        gpt_before = read_gpt_snapshot(img, sector_size)

        cmd = [
            str(aurora_stub), "shrink-root",
            "--disk", loop,
            "--device", part,
            "--mount", str(mp),
            "--target-mb", str(PART_TARGET_MIB),
            "--commit",
        ]
        if auth_mode in ("token-only-refuse", "token-enrolled"):
            cmd.append("--token-only")

        sub_env = os.environ.copy()
        if power_cut:
            sub_env["AURORA_STUB_SHRINK_FAULT_AT"] = power_cut
            sub_env["AURORA_STUB_SHRINK_FAULT_MODE"] = "sigkill"

        if cancel or auth_mode in ("pty-prompt", "auto-pty"):
            reply = None if cancel else TEST_PASSPHRASE.encode()
            rc, out, prompts = run_with_pty(cmd, passphrase_reply=reply, cancel=cancel, env=sub_env)
        else:
            p = run_cmd(cmd, check=False, env=sub_env)
            rc = p.returncode
            out = (p.stdout + p.stderr).decode(errors="replace")
            prompts = len(re.findall(r"Enter passphrase[^:\n]*:", out))

        if power_cut:
            # SIGKILL returns -9 in Python subprocess / Popen.
            if rc != -signal.SIGKILL and rc != 137:
                raise AssertionError(f"expected SIGKILL at {power_cut}, got rc={rc}\n{out}")
            if f"SHRINK_CHECKPOINT {power_cut}" not in out:
                raise AssertionError(f"missing checkpoint marker for {power_cut}\n{out}")
            # Abrupt teardown simulating power loss (lazy unmount + force dm remove + detach loop).
            env.umount_fs(mp, lazy=True)
            run_cmd(["dmsetup", "remove", "--force", mapper], check=False)
            if mapper in env.crypts:
                env.crypts.remove(mapper)
            env.detach_loop(loop)
            run_cmd(["sync"])

            if power_cut in ("after-fs-shrink", "after-crypt-resize"):
                gpt_after = read_gpt_snapshot(img, sector_size)
                if gpt_after != gpt_before:
                    raise AssertionError(f"GPT changed despite power cut at {power_cut}")
                exp_part_bytes = PART_ORIG_MIB * MIB
            else:
                exp_part_bytes = PART_TARGET_MIB * MIB

            cold_reopen_and_verify_luks2(
                env, img, sector_size, mapper, open_mode,
                exp_part_bytes, hdr_sha_before, payload_offset, expected_sums,
                keyfile=keyfile,
            )
            detail = (
                f"killed at {power_cut}; cold reopen + btrfs check + payload/header SHA OK; "
                f"part={exp_part_bytes // MIB} MiB"
            )
            return CaseResult(
                name, "loop", f"luks2-btrfs ({open_mode})", sector_size, key_loc,
                f"prompts={prompts}", power_cut, "recover", "PASS",
                time.monotonic() - t0, detail,
            )

        if refusal:
            if rc == 0:
                raise AssertionError(f"expected clean refusal for {auth_mode}, but succeeded:\n{out}")
            if cancel and prompts != 1:
                raise AssertionError(f"expected exactly 1 prompt on cancel, got {prompts}\n{out}")
            if auth_mode == "token-only-refuse" and prompts != 0:
                raise AssertionError(f"expected 0 prompts with --token-only, got {prompts}\n{out}")
            lengths_after = mounted_lengths(mp, mdev)
            gpt_after = read_gpt_snapshot(img, sector_size)
            if gpt_after != gpt_before:
                raise AssertionError("GPT modified on refused auth")
            env.umount_fs(mp)
            run_cmd(["cryptsetup", "close", mapper])
            env.crypts.remove(mapper)
            env.detach_loop(loop)
            cold_reopen_and_verify_luks2(
                env, img, sector_size, mapper, open_mode,
                PART_ORIG_MIB * MIB, hdr_sha_before, payload_offset, expected_sums,
                keyfile=keyfile, expected_lengths=lengths_after,
            )
            if lengths_after != lengths_before:
                raise AssertionError(f"rc={rc} changed lengths {lengths_before} -> {lengths_after} after reopen")
            if cancel and rc != 1:
                raise AssertionError(f"expected controlled refusal, got rc={rc}")
            return CaseResult(
                name, "loop", f"luks2-btrfs ({open_mode})", sector_size, key_loc,
                f"refused (prompts={prompts}, rc={rc})", "none", "refuse-clean", "PASS",
                time.monotonic() - t0,
                f"restored {lengths_before} bytes; GPT byte-identical, reopen, btrfs check and hashes OK",
            )

        # Normal shrink success expected.
        if rc != 0:
            raise AssertionError(f"shrink failed rc={rc}:\n{out}")
        auth_used = parse_auth_from_output(out)
        if auth_mode == "non-interactive" and prompts != 0:
            raise AssertionError(f"expected 0 prompts, got {prompts}")
        if auth_mode == "pty-prompt" and prompts != 1:
            raise AssertionError(f"expected 1 local prompt for keyring, got {prompts}\n{out}")
        if auth_mode == "token-enrolled" and auth_used != "token-only":
            raise AssertionError(f"expected auth=token-only, got {auth_used}\n{out}")

        env.umount_fs(mp)
        run_cmd(["cryptsetup", "close", mapper])
        env.crypts.remove(mapper)
        env.detach_loop(loop)

        cold_reopen_and_verify_luks2(
            env, img, sector_size, mapper, open_mode,
            PART_TARGET_MIB * MIB, hdr_sha_before, payload_offset, expected_sums,
            keyfile=keyfile,
        )
        return CaseResult(
            name, "loop", f"luks2-btrfs ({open_mode})", sector_size, key_loc,
            f"{auth_used} (prompts={prompts})", "none", "shrink+verify", "PASS",
            time.monotonic() - t0,
            f"512->{PART_TARGET_MIB} MiB; dual GPT + cold reopen + btrfs check + SHA OK",
        )
    except Exception as e:
        return CaseResult(
            name, "loop", f"luks2-btrfs ({open_mode})", sector_size, key_loc,
            auth_used, power_cut or "none", "refuse-clean" if refusal else "pass", "FAIL",
            time.monotonic() - t0, str(e).splitlines()[0][:180],
        )
    finally:
        env.cleanup()


def write_lvm2_pv_signature(dev: str):
    """Write a genuine LVM2 physical volume label (LABELONE + LVM2 001) at sector 1."""
    buf = bytearray(512)
    buf[0:8] = b"LABELONE"
    struct.pack_into("<Q", buf, 8, 1)  # sector number 1
    struct.pack_into("<I", buf, 20, 32)  # offset to data
    buf[24:32] = b"LVM2 001"
    with open(dev, "r+b") as f:
        f.seek(512)
        f.write(buf)
        f.flush()
        os.fsync(f.fileno())


def case_refusal(
    aurora_stub: Path,
    case_dir: Path,
    *,
    name: str,
    kind: str,
    sector_size: int = 4096,
) -> CaseResult:
    t0 = time.monotonic()
    env = LoopEnv(case_dir, name)
    img = case_dir / "disk.img"
    mapper = f"aurref_{name.replace('-', '_')}_{os.getpid()}"[:48]
    try:
        create_gpt_disk(img, sector_size)
        loop = env.attach_loop(img, sector_size)
        part = f"{loop}p1"
        has_lvm_cli = shutil.which("pvcreate") and shutil.which("vgcreate") and shutil.which("lvcreate")

        if kind == "lvm-raw":
            if has_lvm_cli:
                vg = f"aurmat_vg_{os.getpid()}"
                run_cmd(["pvcreate", "-ff", "-y", part])
                run_cmd(["vgcreate", vg, part])
                env.vgs.append(vg)
                run_cmd(["lvcreate", "-y", "-L", "256M", "-n", "root", vg])
                lvm_note = "real lvm2 PV/VG/LV"
            else:
                write_lvm2_pv_signature(part)
                dm_name = f"aurmat_lvm_{os.getpid()}"
                p_secs = int(run_cmd(["blockdev", "--getsz", part]).stdout.decode().strip())
                run_cmd(
                    ["dmsetup", "create", dm_name, "--uuid", f"LVM-testvg-{os.getpid()}-root"],
                    input_bytes=f"0 {p_secs} linear {part} 0\n".encode(),
                )
                env.dm_raw.append(dm_name)
                lvm_note = "LVM2 PV magic + LVM- dm holder"
            expect_pat = r"LVM"
        elif kind == "lvm-on-luks":
            run_cmd(
                [
                    "cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                    "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
                    "--sector-size", str(sector_size), "--key-file", "-", part,
                ],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            open_luks2(env, part, mapper, "dm-crypt")
            mdev = f"/dev/mapper/{mapper}"
            if has_lvm_cli:
                vg = f"aurmat_lvg_{os.getpid()}"
                run_cmd(["pvcreate", "-ff", "-y", mdev])
                run_cmd(["vgcreate", vg, mdev])
                env.vgs.append(vg)
                run_cmd(["lvcreate", "-y", "-L", "256M", "-n", "root", vg])
                lvm_note = "real lvm2 on LUKS2"
            else:
                write_lvm2_pv_signature(mdev)
                dm_name = f"aurmat_llvm_{os.getpid()}"
                m_secs = int(run_cmd(["blockdev", "--getsz", mdev]).stdout.decode().strip())
                run_cmd(
                    ["dmsetup", "create", dm_name, "--uuid", f"LVM-luksvg-{os.getpid()}-root"],
                    input_bytes=f"0 {m_secs} linear {mdev} 0\n".encode(),
                )
                env.dm_raw.append(dm_name)
                lvm_note = "LVM2 PV + LVM- holder on LUKS2"
            expect_pat = r"LVM"
        elif kind == "detached-header":
            hdr = case_dir / "detached.hdr"
            with open(hdr, "wb") as f:
                f.truncate(32 * MIB)
            run_cmd(
                [
                    "cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                    "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
                    "--sector-size", str(sector_size),
                    "--header", str(hdr), "--key-file", "-", part,
                ],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            run_cmd(
                [
                    "cryptsetup", "open", "--type", "luks2", "--disable-keyring",
                    "--header", str(hdr), "--key-file", "-", part, mapper,
                ],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            env.crypts.append(mapper)
            run_cmd(["mkfs.btrfs", "-q", "-f", f"/dev/mapper/{mapper}"])
            mp = case_dir / "mnt"
            env.mount_fs(f"/dev/mapper/{mapper}", mp, "btrfs")
            lvm_note = "detached LUKS2 header"
            expect_pat = r"detached|inline LUKS"
        elif kind == "luks1":
            run_cmd(
                [
                    "cryptsetup", "luksFormat", "--type", "luks1", "--batch-mode",
                    "--iter-time", "10", "--key-file", "-", part,
                ],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            run_cmd(
                ["cryptsetup", "open", "--type", "luks1", "--key-file", "-", part, mapper],
                input_bytes=TEST_PASSPHRASE.encode(),
            )
            env.crypts.append(mapper)
            run_cmd(["mkfs.btrfs", "-q", "-f", f"/dev/mapper/{mapper}"])
            mp = case_dir / "mnt"
            env.mount_fs(f"/dev/mapper/{mapper}", mp, "btrfs")
            lvm_note = "LUKS1 header"
            expect_pat = r"LUKS1"
        elif kind == "mounted-ext4":
            run_cmd(["mkfs.ext4", "-q", "-F", part])
            mp = case_dir / "mnt"
            env.mount_fs(part, mp, "ext4")
            lvm_note = "mounted ext4"
            expect_pat = r"mounted ext4"
        else:
            raise ValueError(f"unknown refusal kind {kind}")

        gpt_before = read_gpt_snapshot(img, sector_size)
        part_head_before = read_part_prefix_sha(part, 4 * MIB)

        p = run_cmd(
            [
                str(aurora_stub), "shrink-root",
                "--disk", loop,
                "--device", part,
                "--target-mb", str(PART_TARGET_MIB),
                "--commit",
            ],
            check=False,
        )
        out = (p.stdout + p.stderr).decode(errors="replace").strip()
        if p.returncode == 0:
            raise AssertionError(f"expected refusal for {kind}, but succeeded:\n{out}")
        if not re.search(expect_pat, out, re.IGNORECASE):
            raise AssertionError(f"refusal message did not match /{expect_pat}/:\n{out}")
        if read_gpt_snapshot(img, sector_size) != gpt_before:
            raise AssertionError("GPT was modified despite refusal")
        if read_part_prefix_sha(part, 4 * MIB) != part_head_before:
            raise AssertionError("partition prefix was modified despite refusal")
        verify_dual_gpt_image(img, sector_size, PART_ORIG_MIB * MIB)

        return CaseResult(
            name, "loop", kind, sector_size, "n/a", "refused", "none",
            "refuse-clean", "PASS", time.monotonic() - t0,
            f"{lvm_note}: {out.splitlines()[-1][:120]}",
        )
    except Exception as e:
        return CaseResult(
            name, "loop", kind, sector_size, "n/a", "error", "none",
            "refuse-clean", "FAIL", time.monotonic() - t0, str(e).splitlines()[0][:180],
        )
    finally:
        env.cleanup()


def case_plain_fs(
    aurora_stub: Path,
    case_dir: Path,
    *,
    name: str,
    fstype: str,
    sector_size: int,
    power_cut: str | None = None,
) -> CaseResult:
    t0 = time.monotonic()
    env = LoopEnv(case_dir, name)
    img = case_dir / "disk.img"
    try:
        create_gpt_disk(img, sector_size)
        loop = env.attach_loop(img, sector_size)
        part = f"{loop}p1"
        mp = case_dir / "mnt"

        if fstype == "btrfs":
            run_cmd(["mkfs.btrfs", "-q", "-f", part])
            env.mount_fs(part, mp, "btrfs")
            expected_sums = populate_payload(mp)
        elif fstype == "ext4":
            run_cmd(["mkfs.ext4", "-q", "-F", part])
            env.mount_fs(part, mp, "ext4")
            expected_sums = populate_payload(mp)
            env.umount_fs(mp)
        else:
            raise ValueError(fstype)

        gpt_before = read_gpt_snapshot(img, sector_size)
        cmd = [
            str(aurora_stub), "shrink-root",
            "--disk", loop,
            "--device", part,
            "--target-mb", str(PART_TARGET_MIB),
            "--commit",
        ]
        if fstype == "btrfs":
            cmd += ["--mount", str(mp)]

        sub_env = os.environ.copy()
        if power_cut:
            sub_env["AURORA_STUB_SHRINK_FAULT_AT"] = power_cut
            sub_env["AURORA_STUB_SHRINK_FAULT_MODE"] = "sigkill"

        p = run_cmd(cmd, check=False, env=sub_env)
        out = (p.stdout + p.stderr).decode(errors="replace")

        if power_cut:
            if p.returncode != -signal.SIGKILL and p.returncode != 137:
                raise AssertionError(f"expected SIGKILL at {power_cut}, got {p.returncode}\n{out}")
            if f"SHRINK_CHECKPOINT {power_cut}" not in out:
                raise AssertionError(f"missing checkpoint {power_cut}\n{out}")
            if fstype == "btrfs":
                env.umount_fs(mp, lazy=True)
            env.detach_loop(loop)
            run_cmd(["sync"])
            if power_cut == "after-fs-shrink":
                if read_gpt_snapshot(img, sector_size) != gpt_before:
                    raise AssertionError("GPT changed despite power cut before GPT write")
                exp_bytes = PART_ORIG_MIB * MIB
            else:
                exp_bytes = PART_TARGET_MIB * MIB
        else:
            if p.returncode != 0:
                raise AssertionError(f"plain {fstype} shrink failed rc={p.returncode}:\n{out}")
            if fstype == "btrfs":
                env.umount_fs(mp)
            env.detach_loop(loop)
            exp_bytes = PART_TARGET_MIB * MIB

        # Cold reattach & fsck + payload digest verification.
        verify_dual_gpt_image(img, sector_size, exp_bytes)
        loop2 = env.attach_loop(img, sector_size)
        part2 = f"{loop2}p1"
        if fstype == "btrfs":
            run_cmd(["btrfs", "check", "--readonly", part2])
            mp2 = case_dir / "verify_mnt"
            env.mount_fs(part2, mp2, "btrfs")
            verify_payload(mp2, expected_sums)
            env.umount_fs(mp2)
        else:
            run_cmd(["e2fsck", "-f", "-n", part2])
            mp2 = case_dir / "verify_mnt"
            env.mount_fs(part2, mp2, "ext4")
            verify_payload(mp2, expected_sums)
            env.umount_fs(mp2)
        env.detach_loop(loop2)

        return CaseResult(
            name, "loop", f"plain-{fstype}", sector_size, "n/a", "none",
            power_cut or "none", "recover" if power_cut else "shrink+verify", "PASS",
            time.monotonic() - t0,
            f"part={exp_bytes // MIB} MiB; dual GPT + cold reattach + fsck + payload SHA OK",
        )
    except Exception as e:
        return CaseResult(
            name, "loop", f"plain-{fstype}", sector_size, "n/a", "none",
            power_cut or "none", "pass", "FAIL",
            time.monotonic() - t0, str(e).splitlines()[0][:180],
        )
    finally:
        env.cleanup()


# ---------------------------------------------------------------------------
# Real KVM VM backend (x86_64 QEMU/KVM booting host kernel + minimal initramfs)
# ---------------------------------------------------------------------------

KVM_PROGRAMS = [
    "bash", "sh", "cat", "cp", "mv", "rm", "ln", "ls", "mkdir", "rmdir",
    "chmod", "stat", "sync", "dd", "sha256sum", "head", "tail", "grep",
    "sed", "awk", "sleep", "env", "true", "false", "mount", "umount",
    "blockdev", "dmsetup", "cryptsetup", "btrfs", "mkfs.btrfs", "sfdisk",
    "partx", "blkid", "lsblk", "findmnt", "modprobe", "insmod", "python3",
    "keyctl", "udevadm",
]

KVM_MODULES = [
    "dm_mod", "dm_crypt", "af_alg", "algif_skcipher", "aesni_intel", "essiv", "loop",
]


class CpioArchive:
    def __init__(self):
        self.buf = io.BytesIO()
        self.ino = 1
        self.seen: set[str] = set()

    def _entry(self, name: str, mode: int, data: bytes = b"", nlink: int = 1):
        name = name.lstrip("/")
        if not name or name in self.seen:
            return
        self.seen.add(name)
        enc = name.encode() + b"\x00"
        hdr = "070701" + "".join(
            f"{v:08X}"
            for v in (self.ino, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(enc), 0)
        )
        self.ino += 1
        self.buf.write(hdr.encode() + enc)
        self.buf.write(b"\x00" * (-(110 + len(enc)) % 4))
        self.buf.write(data)
        self.buf.write(b"\x00" * (-len(data) % 4))

    def directory(self, name: str):
        parts = name.strip("/").split("/")
        for i in range(1, len(parts) + 1):
            self._entry("/".join(parts[:i]), stat.S_IFDIR | 0o755, nlink=2)

    def file(self, name: str, data: bytes, mode: int = 0o644):
        parent = os.path.dirname(name.strip("/"))
        if parent:
            self.directory(parent)
        self._entry(name, stat.S_IFREG | mode, data)

    def symlink(self, name: str, target: str):
        parent = os.path.dirname(name.strip("/"))
        if parent:
            self.directory(parent)
        self._entry(name, stat.S_IFLNK | 0o777, target.encode())

    def host(self, path: str, dest: str | None = None):
        dest = dest or path
        real = os.path.realpath(path)
        if os.path.isdir(real):
            self.directory(dest)
            return
        with open(real, "rb") as f:
            self.file(dest, f.read(), os.stat(real).st_mode & 0o777)

    def finish(self) -> bytes:
        self._entry("TRAILER!!!", 0)
        return self.buf.getvalue()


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


def build_kvm_base_initrd(aurora_stub: Path, cache_dir: Path) -> Path:
    """Build a cached minimal x86_64 initramfs containing cryptsetup, systemd-cryptsetup, btrfs, aurora-stub."""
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
    seen_mods: set[str] = set()
    for m in KVM_MODULES:
        p = subprocess.run(
            ["modprobe", "-S", krel, "--show-depends", m],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for line in p.stdout.splitlines():
            if line.startswith("insmod "):
                mp = line.split()[1]
                if mp not in seen_mods and os.path.isfile(mp):
                    seen_mods.add(mp)
                    mod_files.append(mp)

    # Include cryptsetup/systemd dynamic libraries + libcryptsetup plugins if present.
    bin_paths = [p for _, p in progs] + [str(aurora_stub)]
    pyver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    pylib = Path("/usr/lib") / pyver
    dynload = [str(p) for p in pylib.glob("lib-dynload/*.so")] if pylib.is_dir() else []
    extra_libs = collect_ldd_libs(bin_paths + dynload)

    key = hashlib.sha256()
    for path_s in sorted(bin_paths + mod_files):
        st = os.stat(path_s)
        key.update(f"{path_s}:{st.st_size}:{st.st_mtime_ns}\n".encode())
    out_path = cache_dir / f"luks-kvm-base-{key.hexdigest()[:16]}.cpio.gz"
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

    for name, path_s in progs:
        a.host(path_s, f"usr/bin/{name}")
    a.host(str(aurora_stub), "usr/bin/aurora-stub")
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

    # Copy minimal Python stdlib (excluding huge unused packages).
    py_skip = {"site-packages", "test", "idlelib", "tkinter", "ensurepip", "__pycache__", "turtledemo", "pydoc_data"}
    if pylib.is_dir():
        for root_d, dirs, files in os.walk(pylib):
            dirs[:] = [d for d in dirs if d not in py_skip]
            for fn in files:
                if fn.endswith((".py", ".so")):
                    full = os.path.join(root_d, fn)
                    a.host(full, full.lstrip("/"))

    # Copy kernel modules + modules.dep/alias so modprobe works cleanly inside guest.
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

    init_script = f"""#!/bin/bash
export PATH=/usr/bin HOME=/root LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /dev/pts /dev/shm /run/udev /run/cryptsetup /tmp
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
ln -sf /proc/self/fd /dev/fd
ln -sf /proc/self/mounts /etc/mtab
exec </dev/console >/dev/console 2>&1
for m in dm_mod dm_crypt af_alg algif_skcipher aesni_intel essiv; do
    modprobe "$m" 2>/dev/null || true
done
mkdir -p /dev/mapper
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
    kill_on_line: str | None = None,
    timeout: int = 120,
) -> tuple[int, str, bool]:
    """Boot a single QEMU/KVM x86_64 guest with virtio-blk disk and optional hard power-cut."""
    overlay = CpioArchive()
    overlay.file("test/run.sh", guest_script.encode(), 0o755)
    overlay_gz = gzip.compress(overlay.finish(), compresslevel=1)

    with tempfile.NamedTemporaryFile(prefix="luks-initrd-", suffix=".gz", delete=False) as tf:
        initrd_path = Path(tf.name)
        tf.write(base_initrd.read_bytes())
        tf.write(overlay_gz)

    qemu = [
        "qemu-system-x86_64",
        "-machine", "q35,accel=kvm:tcg",
        "-cpu", "host" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "max",
        "-m", "1024M",
        "-smp", "2",
        "-nographic",
        "-no-reboot",
        "-nic", "none",
        "-kernel", str(kernel),
        "-initrd", str(initrd_path),
        "-append", "console=ttyS0 panic=-1 oops=panic quiet loglevel=3",
        "-drive", f"file={disk_img},if=none,id=d0,format=raw,cache=none",
        "-device", (
            f"virtio-blk-pci,drive=d0,logical_block_size={sector_size},"
            f"physical_block_size={sector_size}"
        ),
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
                raise TimeoutError("KVM guest timed out")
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


def case_kvm_luks2(
    aurora_stub: Path,
    base_initrd: Path,
    kernel: Path,
    case_dir: Path,
    *,
    name: str,
    sector_size: int,
    open_mode: str,
    power_cut: str | None = None,
) -> CaseResult:
    """Real KVM VM test: prepare disk -> boot VM1 (open + shrink or hard kill) -> boot VM2 (cold unlock + btrfs check + SHA)."""
    t0 = time.monotonic()
    img = case_dir / "vm-disk.img"
    env = LoopEnv(case_dir, name)
    key_loc = "?"
    auth_used = "none"
    try:
        # Prepare pristine disk image using loop setup on host (fast & exact), then close & detach cleanly.
        create_gpt_disk(img, sector_size)
        loop = env.attach_loop(img, sector_size)
        part = f"{loop}p1"
        mapper = f"aurkvm_{name.replace('-', '_')}_{os.getpid()}"[:44]
        run_cmd(
            [
                "cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
                "--sector-size", str(sector_size), "--key-file", "-", part,
            ],
            input_bytes=TEST_PASSPHRASE.encode(),
        )
        payload_offset = detect_luks_payload_offset(part)
        hdr_sha_before = read_part_prefix_sha(part, payload_offset)
        open_luks2(env, part, mapper, "dm-crypt")
        run_cmd(["mkfs.btrfs", "-q", "-f", f"/dev/mapper/{mapper}"])
        mp = case_dir / "prep_mnt"
        env.mount_fs(f"/dev/mapper/{mapper}", mp, "btrfs")
        expected_sums = populate_payload(mp)
        env.umount_fs(mp)
        run_cmd(["cryptsetup", "close", mapper])
        env.crypts.remove(mapper)
        env.detach_loop(loop)
        run_cmd(["sync"])
        gpt_before = read_gpt_snapshot(img, sector_size)

        # Boot 1: open LUKS2 inside the VM, mount btrfs, run aurora-stub shrink-root (in PTY if needed).
        if open_mode == "dm-crypt":
            open_block = f"printf '%s' '{TEST_PASSPHRASE}' | cryptsetup open --type luks2 --disable-keyring --key-file - /dev/vda1 root"
        elif open_mode == "keyring":
            open_block = f"printf '%s' '{TEST_PASSPHRASE}' | cryptsetup open --type luks2 --key-file - /dev/vda1 root"
        elif open_mode == "systemd-cryptsetup":
            open_block = (
                f"printf '%s' '{TEST_PASSPHRASE}' > /tmp/k && chmod 600 /tmp/k && "
                f"systemd-cryptsetup attach root /dev/vda1 /tmp/k luks && rm -f /tmp/k"
            )
        else:
            raise ValueError(open_mode)

        fault_env = ""
        if power_cut:
            fault_env = f"export AURORA_STUB_SHRINK_FAULT_AT={power_cut}\nexport AURORA_STUB_SHRINK_FAULT_MODE=marker-wait\n"

        # Python helper inside VM runs aurora-stub shrink-root attached to a real PTY and counts prompts.
        vm1_script = f"""set -euo pipefail
{open_block}
KLOC=$(cryptsetup status root | awk -F: '/key location:/ {{gsub(/^ +| +$/,"",$2); print $2}}')
echo "VM_KEY_LOC=$KLOC"
mount -t btrfs /dev/mapper/root /sysroot
{fault_env}
python3 - <<'PYEOF'
import errno, fcntl, os, pty, re, select, subprocess, sys, termios, time
cmd = ["aurora-stub", "shrink-root", "--disk", "/dev/vda", "--device", "/dev/vda1", "--mount", "/sysroot", "--target-mb", "{PART_TARGET_MIB}", "--commit"]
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
        sys.stdout.buffer.write(c)
        sys.stdout.buffer.flush()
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
prompts = len(re.findall(rb"Enter passphrase[^:\\n]*:", buf))
print(f"VM_PROMPTS={{prompts}}", flush=True)
sys.exit(p.wait())
PYEOF
umount /sysroot
cryptsetup close root
sync
"""
        kill_marker = f"SHRINK_CHECKPOINT {power_cut}" if power_cut else None
        rc1, out1, killed = run_kvm_guest(
            base_initrd, kernel, img, sector_size, vm1_script, kill_on_line=kill_marker
        )
        m_kloc = re.search(r"VM_KEY_LOC=(\S+)", out1)
        if m_kloc:
            key_loc = m_kloc.group(1)
        m_pr = re.search(r"VM_PROMPTS=(\d+)", out1)
        prompts = int(m_pr.group(1)) if m_pr else 0

        if power_cut:
            if not killed:
                raise AssertionError(f"KVM guest did not hit {kill_marker} (rc={rc1}):\n{out1[-600:]}")
            if power_cut in ("after-fs-shrink", "after-crypt-resize"):
                if read_gpt_snapshot(img, sector_size) != gpt_before:
                    raise AssertionError(f"GPT changed despite KVM power cut at {power_cut}")
                exp_part_bytes = PART_ORIG_MIB * MIB
            else:
                exp_part_bytes = PART_TARGET_MIB * MIB
        else:
            if rc1 != 0:
                raise AssertionError(f"KVM VM1 shrink failed rc={rc1}:\n{out1[-600:]}")
            auth_used = f"{parse_auth_from_output(out1)} (prompts={prompts})"
            exp_part_bytes = PART_TARGET_MIB * MIB

        # Host-side dual GPT CRC32 check before cold Boot 2.
        verify_dual_gpt_image(img, sector_size, exp_part_bytes)

        # Boot 2: fresh cold KVM guest -> unlock -> btrfs check --readonly -> mount -> verify payload & header SHA-256!
        sums_checks = "\n".join(
            f'got=$(sha256sum "/sysroot/{rel}" | awk "{{print \\$1}}"); '
            f'[ "$got" = "{sha}" ] || {{ echo "SHA_MISMATCH {rel} $got != {sha}"; exit 1; }}'
            for rel, sha in expected_sums.items()
        )
        vm2_script = f"""set -euo pipefail
hdr_sha=$(dd if=/dev/vda1 bs=1M count={payload_offset // MIB} status=none | sha256sum | awk '{{print $1}}')
[ "$hdr_sha" = "{hdr_sha_before}" ] || {{ echo "HDR_MISMATCH $hdr_sha != {hdr_sha_before}"; exit 1; }}
{open_block}
btrfs check --readonly /dev/mapper/root
mount -t btrfs /dev/mapper/root /sysroot
{sums_checks}
umount /sysroot
cryptsetup close root
echo "VM2_VERIFY_OK"
"""
        rc2, out2, _ = run_kvm_guest(base_initrd, kernel, img, sector_size, vm2_script)
        if rc2 != 0 or "VM2_VERIFY_OK" not in out2:
            raise AssertionError(f"KVM VM2 cold verify failed rc={rc2}:\n{out2[-600:]}")

        detail = (
            f"KVM {'hard kill at ' + power_cut if power_cut else 'shrink'} -> cold VM2 unlock + "
            f"btrfs check + payload/header SHA OK; part={exp_part_bytes // MIB} MiB"
        )
        return CaseResult(
            name, "kvm", f"luks2-btrfs ({open_mode})", sector_size, key_loc,
            auth_used if not power_cut else f"killed@{power_cut}",
            power_cut or "none",
            "recover" if power_cut else "shrink+reboot+verify",
            "PASS", time.monotonic() - t0, detail,
        )
    except Exception as e:
        return CaseResult(
            name, "kvm", f"luks2-btrfs ({open_mode})", sector_size, key_loc,
            auth_used, power_cut or "none", "pass", "FAIL",
            time.monotonic() - t0, " | ".join(line.strip() for line in str(e).splitlines() if line.strip())[-220:],
        )
    finally:
        env.cleanup()


def format_markdown_table(results: list[CaseResult]) -> str:
    lines = [
        "| Case | Backend | Layout | Sector | Key Location | Auth Path | Power-Cut | Expected | Result | Time | Notes |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        notes = r.detail.replace("|", "/")
        lines.append(
            f"| `{r.name}` | {r.backend} | {r.layout} | {r.sector_size}B | {r.key_loc} | "
            f"{r.auth_path} | {r.power_cut} | {r.expected} | **{r.status}** | {r.duration_s:.1f}s | {notes} |"
        )
    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status != "PASS")
    lines.append("")
    lines.append(f"**Summary:** {passed}/{len(results)} PASS, {failed} FAIL")
    return "\n".join(lines) + "\n"


def format_tsv(results: list[CaseResult]) -> str:
    hdr = "\t".join([
        "case", "backend", "layout", "sector_size", "key_location",
        "auth_path", "power_cut", "expected", "status", "duration_s", "detail",
    ])
    rows = [hdr]
    for r in results:
        rows.append("\t".join([
            r.name, r.backend, r.layout, str(r.sector_size), r.key_loc,
            r.auth_path, r.power_cut, r.expected, r.status, f"{r.duration_s:.2f}",
            r.detail.replace("\t", " "),
        ]))
    return "\n".join(rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Upgrade-stub LUKS2 & root shrink VM/loop test matrix")
    ap.add_argument("--backend", choices=["loop", "kvm", "both"], default="loop")
    ap.add_argument("--bin", type=Path, help="Path to aurora-stub binary")
    ap.add_argument("--workdir", type=Path, help="Scratch directory for disposable images")
    ap.add_argument("--report-md", type=Path, help="Write Markdown summary table here")
    ap.add_argument("--report-tsv", type=Path, help="Write TSV results here")
    ap.add_argument("--only", help="Comma-separated list of case names to run")
    args = ap.parse_args()

    if os.geteuid() != 0:
        print("error: luks-shrink-matrix.py requires root (sudo) for loop/dm-crypt/mount operations", file=sys.stderr)
        return 2

    repo_root = Path(__file__).resolve().parents[2]
    aurora_stub = args.bin
    if aurora_stub is None:
        for cand in (
            repo_root / "target/release/aurora-stub",
            repo_root / "target/debug/aurora-stub",
        ):
            if cand.is_file() and os.access(cand, os.X_OK):
                aurora_stub = cand
                break
    if aurora_stub is None or not aurora_stub.is_file():
        print("error: aurora-stub binary not found; build it or pass --bin <path>", file=sys.stderr)
        return 2
    aurora_stub = aurora_stub.resolve()

    only_set = set(args.only.split(",")) if args.only else None

    if args.workdir:
        args.workdir.mkdir(parents=True, exist_ok=True)
        work_root = args.workdir.resolve()
        cleanup_work = False
    else:
        work_root = Path(tempfile.mkdtemp(prefix="aurora-luks-matrix-"))
        cleanup_work = True

    results: list[CaseResult] = []

    def want(name: str) -> bool:
        return only_set is None or name in only_set

    def record(res: CaseResult):
        results.append(res)
        print(
            f"[{res.status:4s}] {res.name:36s} ({res.backend}, {res.sector_size}B, "
            f"key={res.key_loc}, auth={res.auth_path}, cut={res.power_cut}) "
            f"{res.duration_s:.1f}s -- {res.detail}",
            flush=True,
        )

    try:
        if args.backend in ("loop", "both"):
            loop_cases = [
                # 1. LUKS2 + btrfs-in-LUKS: dm-crypt key location (non-interactive)
                ("luks2-dmcrypt-512", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-dmcrypt-512", sector_size=512, open_mode="dm-crypt", auth_mode="non-interactive")),
                ("luks2-dmcrypt-4k", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-dmcrypt-4k", sector_size=4096, open_mode="dm-crypt", auth_mode="non-interactive")),
                # 2. LUKS2 + btrfs-in-LUKS: keyring key location (1 local PTY prompt + token-only + cancel)
                ("luks2-keyring-512-prompt", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-keyring-512-prompt", sector_size=512, open_mode="keyring", auth_mode="pty-prompt")),
                ("luks2-keyring-4k-prompt", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-keyring-4k-prompt", sector_size=4096, open_mode="keyring", auth_mode="pty-prompt")),
                ("luks2-keyring-4k-token-only-refuse", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-keyring-4k-token-only-refuse", sector_size=4096, open_mode="keyring", auth_mode="token-only-refuse")),
                ("luks2-keyring-4k-token-enrolled", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-keyring-4k-token-enrolled", sector_size=4096, open_mode="keyring", auth_mode="token-enrolled")),
                ("luks2-keyring-4k-prompt-cancel", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-keyring-4k-prompt-cancel", sector_size=4096, open_mode="keyring", auth_mode="pty-cancel")),
                # A refusal must restore the filesystem length, even if smaller than the mapping.
                *[
                    (name, lambda d, n=name, a=action, size=initial: case_luks2_shrink(
                        aurora_stub, d, name=n, sector_size=4096, open_mode="keyring",
                        auth_mode=f"pty-{a}", initial_fs_mib=size,
                    ))
                    for action in ("interrupt", "hangup")
                    for initial in (None, 460)
                    for name in [f"luks2-keyring-4k-{action}-{initial or 'full'}"]
                ],
                # 3. systemd-cryptsetup / initramfs-opened root (512B and 4K)
                ("luks2-systemd-cryptsetup-512", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-systemd-cryptsetup-512", sector_size=512, open_mode="systemd-cryptsetup", auth_mode="auto-pty")),
                ("luks2-systemd-cryptsetup-4k", lambda d: case_luks2_shrink(aurora_stub, d, name="luks2-systemd-cryptsetup-4k", sector_size=4096, open_mode="systemd-cryptsetup", auth_mode="auto-pty")),
                # 4. Clean refusals (zero disk modification)
                ("refuse-lvm-raw-pv", lambda d: case_refusal(aurora_stub, d, name="refuse-lvm-raw-pv", kind="lvm-raw")),
                ("refuse-lvm-on-luks", lambda d: case_refusal(aurora_stub, d, name="refuse-lvm-on-luks", kind="lvm-on-luks")),
                ("refuse-detached-header", lambda d: case_refusal(aurora_stub, d, name="refuse-detached-header", kind="detached-header")),
                ("refuse-luks1", lambda d: case_refusal(aurora_stub, d, name="refuse-luks1", kind="luks1")),
                ("refuse-mounted-ext4", lambda d: case_refusal(aurora_stub, d, name="refuse-mounted-ext4", kind="mounted-ext4")),
                # 5. Plain btrfs and unmounted plain ext4 (512B and 4K)
                ("plain-btrfs-512", lambda d: case_plain_fs(aurora_stub, d, name="plain-btrfs-512", fstype="btrfs", sector_size=512)),
                ("plain-btrfs-4k", lambda d: case_plain_fs(aurora_stub, d, name="plain-btrfs-4k", fstype="btrfs", sector_size=4096)),
                ("plain-ext4-offline-512", lambda d: case_plain_fs(aurora_stub, d, name="plain-ext4-offline-512", fstype="ext4", sector_size=512)),
                ("plain-ext4-offline-4k", lambda d: case_plain_fs(aurora_stub, d, name="plain-ext4-offline-4k", fstype="ext4", sector_size=4096)),
                # 6. Power-cut simulations at every step boundary
                ("powercut-luks2-after-fs-shrink", lambda d: case_luks2_shrink(aurora_stub, d, name="powercut-luks2-after-fs-shrink", sector_size=4096, open_mode="dm-crypt", auth_mode="non-interactive", power_cut="after-fs-shrink")),
                ("powercut-luks2-after-crypt-resize", lambda d: case_luks2_shrink(aurora_stub, d, name="powercut-luks2-after-crypt-resize", sector_size=4096, open_mode="dm-crypt", auth_mode="non-interactive", power_cut="after-crypt-resize")),
                ("powercut-luks2-after-gpt-write", lambda d: case_luks2_shrink(aurora_stub, d, name="powercut-luks2-after-gpt-write", sector_size=4096, open_mode="dm-crypt", auth_mode="non-interactive", power_cut="after-gpt-write")),
                ("powercut-luks2-after-partx", lambda d: case_luks2_shrink(aurora_stub, d, name="powercut-luks2-after-partx", sector_size=4096, open_mode="dm-crypt", auth_mode="non-interactive", power_cut="after-partx")),
                ("powercut-plain-btrfs-after-fs-shrink", lambda d: case_plain_fs(aurora_stub, d, name="powercut-plain-btrfs-after-fs-shrink", fstype="btrfs", sector_size=4096, power_cut="after-fs-shrink")),
                ("powercut-plain-btrfs-after-gpt-write", lambda d: case_plain_fs(aurora_stub, d, name="powercut-plain-btrfs-after-gpt-write", fstype="btrfs", sector_size=4096, power_cut="after-gpt-write")),
                ("powercut-plain-btrfs-after-partx", lambda d: case_plain_fs(aurora_stub, d, name="powercut-plain-btrfs-after-partx", fstype="btrfs", sector_size=4096, power_cut="after-partx")),
                ("powercut-plain-ext4-after-fs-shrink", lambda d: case_plain_fs(aurora_stub, d, name="powercut-plain-ext4-after-fs-shrink", fstype="ext4", sector_size=4096, power_cut="after-fs-shrink")),
                ("powercut-plain-ext4-after-gpt-write", lambda d: case_plain_fs(aurora_stub, d, name="powercut-plain-ext4-after-gpt-write", fstype="ext4", sector_size=4096, power_cut="after-gpt-write")),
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
                print("error: KVM backend needs qemu-system-x86_64 and a readable host vmlinuz", file=sys.stderr)
                return 2
            base_initrd = build_kvm_base_initrd(aurora_stub, work_root / "kvm-cache")
            kvm_cases = [
                ("kvm-luks2-dmcrypt-4k", lambda d: case_kvm_luks2(aurora_stub, base_initrd, kernel, d, name="kvm-luks2-dmcrypt-4k", sector_size=4096, open_mode="dm-crypt")),
                ("kvm-luks2-keyring-4k-prompt", lambda d: case_kvm_luks2(aurora_stub, base_initrd, kernel, d, name="kvm-luks2-keyring-4k-prompt", sector_size=4096, open_mode="keyring")),
                ("kvm-luks2-systemd-initramfs-4k", lambda d: case_kvm_luks2(aurora_stub, base_initrd, kernel, d, name="kvm-luks2-systemd-initramfs-4k", sector_size=4096, open_mode="systemd-cryptsetup")),
                ("kvm-luks2-systemd-initramfs-512", lambda d: case_kvm_luks2(aurora_stub, base_initrd, kernel, d, name="kvm-luks2-systemd-initramfs-512", sector_size=512, open_mode="systemd-cryptsetup")),
                ("kvm-powercut-after-fs-shrink", lambda d: case_kvm_luks2(aurora_stub, base_initrd, kernel, d, name="kvm-powercut-after-fs-shrink", sector_size=4096, open_mode="dm-crypt", power_cut="after-fs-shrink")),
                ("kvm-powercut-after-crypt-resize", lambda d: case_kvm_luks2(aurora_stub, base_initrd, kernel, d, name="kvm-powercut-after-crypt-resize", sector_size=4096, open_mode="dm-crypt", power_cut="after-crypt-resize")),
                ("kvm-powercut-after-gpt-write", lambda d: case_kvm_luks2(aurora_stub, base_initrd, kernel, d, name="kvm-powercut-after-gpt-write", sector_size=4096, open_mode="dm-crypt", power_cut="after-gpt-write")),
                ("kvm-powercut-after-partx", lambda d: case_kvm_luks2(aurora_stub, base_initrd, kernel, d, name="kvm-powercut-after-partx", sector_size=4096, open_mode="dm-crypt", power_cut="after-partx")),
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

        md = format_markdown_table(results)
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
