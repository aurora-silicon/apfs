# Hardening Harnesses

Reusable crash-consistency, `xfstests`, and Syzkaller fuzzing harnesses for
the `apfs` Linux kernel module. All tools operate exclusively on disposable
image files and loop devices (never touching host disks or host macOS mounts).

## Contents

- `log_mutations.py` — Pure-Python `dm-log-writes` v1 log parser and
  crash-mutation generator: ordered prefixes, single-write omissions/inclusions,
  512-byte sector-boundary tears, exhaustive tail subsets, double/triple
  omissions, double sector tears, omission+tear pairs, and post-flush write-loss
  containment models.
- `tree_manifest.py` — Portable file/directory/symlink/hardlink/mode/xattr
  manifest helper used to verify untouched seed trees and sibling volumes.
- `dm-log-writes-crash.py` — Linux `dm-log-writes` runner executing workloads
  (`create`, `rewrite-writeback`, `metadata`), checking `FLUSH`/`FUA` ordering,
  replaying all requested crash-mutation campaigns (including FUA checkpoint
  superblock sector tears), and validating every recovered state with `apfuse`
  (and optionally `apfsck`), read-only Linux mounts, sibling-volume isolation,
  and `dmesg` scanning for kernel bugs/KASAN/lockdep findings.
- `cgroup-writeback-hardening.py` — Linux cgroup v2 writeback accounting,
  `io.max` throttling isolation, memory reclaim/OOM pressure, offline-CSS
  writeback & teardown churn, and offline-cgroup block-`EIO` (`dm-flakey`)
  hardening runner for both plain and passphrase-only (`ONEKEY`) RW volumes,
  with `apfuse verify`/`space`, optional `apfsck`, sibling-volume isolation,
  and `dmesg` scanning.
- `xfstests-loop.sh` — Disposable-loop `xfstests` wrapper (`4 KiB` and `16 KiB`
  kernels) with an `apfs-safe-target` guard that verifies `/sys/class/block`
  loop backing files before formatting, checking, or mounting writable APFS.
- `syzkaller/apfs.txt` — Syzkaller `syz_mount_image$apfs` syscall description.
- `syzkaller/pack-seeds.py` — Offline, mount-free packer converting raw APFS
  containers (`NXSB` at offset 32) or GPT-wrapped APFS images into compressed
  `.syz` seed programs.
- `test_hardening.py` — Offline `unittest` suite covering the log parser,
  mutation/sharding math, tree manifest, and Syzkaller seed packer.

## Quick Usage

### Offline unit tests

```sh
python3 -m unittest discover -s harness/hardening -v
```

### `dm-log-writes` crash-mutation campaign (Linux, root)

```sh
sudo python3 harness/hardening/dm-log-writes-crash.py \
  --work-dir /tmp/apfs-crash-run \
  --image /path/to/disposable-apfs.raw \
  --module /path/to/apfs.ko \
  --apfuse /path/to/apfuse \
  --workload create
```

Pass `--sibling-vol 1` for multi-volume containers to assert sibling-volume
non-interference across every cut and mutation, `--apfsck /path/to/apfsck`
to add independent `apfsck` checks (`-uw` on crashed states and `-cuw` after
clean RW-remount unmounts) alongside `apfuse verify` and
`apfuse space --check-allocation`, and `--verify-rw-remount` to mount each
recovered state read-write via a transient `dm-snapshot`, write and `fsync` a
recovery probe, and re-verify offline and read-only.

For passphrase-only (`ONEKEY`) encrypted volumes, pass `--mount-apfs` and
`--passphrase-file` (passed via `--passphrase-fd` to `mount.apfs` and
`--password_file` to `apfuse`):

```sh
sudo python3 harness/hardening/dm-log-writes-crash.py \
  --work-dir /tmp/apfs-crash-onekey \
  --image /path/to/disposable-encrypted.img \
  --module /path/to/apfs.ko \
  --mount-apfs /path/to/mount.apfs \
  --passphrase-file /path/to/passphrase \
  --apfuse /path/to/apfuse \
  --vol 1 --sibling-vol 0 \
  --workload create --verify-rw-remount
```

The runner prints its per-run results directory under `--work-dir`. A run that
cannot unmount or remove its own mounts, mappers or loop devices fails and lists
them under `cleanup_leftovers` in `guest.json`.

### Cgroup v2 writeback, `io.max`, memory/OOM, and block-`EIO` hardening (Linux, root)

```sh
sudo python3 harness/hardening/cgroup-writeback-hardening.py \
  --work-dir /tmp/apfs-cgwb-run \
  --image /path/to/disposable-apfs.raw \
  --module /path/to/apfs.ko \
  --apfuse /path/to/apfuse \
  --cycles 16
```

Pass `--mount-apfs` and `--passphrase-file` (plus `--vol` / `--sibling-vol` and
optional `--apfsck`) to run the same cgroup v2 writeback, `io.max`, memory/OOM,
offline-CSS churn, and offline-cgroup `dm-flakey` block-`EIO` matrix against a
passphrase-only (`ONEKEY`) encrypted APFS volume. `--module` expects no `apfs`
module to be loaded beforehand and unloads the module it inserts on exit.

### `xfstests` on disposable loop devices (Linux, root)

```sh
sudo harness/hardening/xfstests-loop.sh \
  --xfstests /path/to/xfstests-dev \
  --module /path/to/apfs.ko \
  --mkapfs /path/to/mkapfs \
  --apfuse /path/to/apfuse \
  generic/001 generic/002 generic/013
```

`--run-dir` names the parent for a new private run directory. The wrapper
prints the path before running any tests.

### Pack Syzkaller seeds (Linux or macOS, offline)

```sh
python3 harness/hardening/syzkaller/pack-seeds.py \
  --out-dir /tmp/apfs-syz-seeds \
  harness/corpus/written.img
```

Copy `harness/hardening/syzkaller/apfs.txt` into Syzkaller's `sys/linux/`
tree, rebuild `syz-extract` / `syz-sysgen`, and feed the generated `.syz`
files via `syz-db pack`.
