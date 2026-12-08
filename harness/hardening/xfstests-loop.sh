#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Disposable-loop xfstests runner for apfs-linux-rs (4 KiB and 16 KiB kernels).
set -uo pipefail

usage() {
    cat >&2 <<EOF
usage: $0 [OPTIONS] [--] TEST...

Options (or matching environment variables):
  --xfstests DIR   Path to built xfstests-dev tree (env: XFSTESTS_DIR)
  --run-dir DIR    Parent for a private run directory (env: RUN_DIR)
  --module KO      Path to apfs.ko to reload (env: APFS_MODULE; optional)
  --mkapfs BIN     Path to mkapfs binary (env: MKAPFS; default: PATH lookup)
  --apfsck BIN     Optional path to independent apfsck binary (env: APFSCK)
  --apfuse BIN     Optional path to apfuse binary (env: APFUSE; default: PATH)
  --size SIZE      Sparse image size for test/scratch loops (default: 4G)
EOF
    exit 2
}

xfstests_src=${XFSTESTS_DIR:-}
run=${RUN_DIR:-}
module=${APFS_MODULE:-}
mkapfs=${MKAPFS:-}
checker=${APFSCK:-}
apfuse=${APFUSE:-}
image_size=${IMAGE_SIZE:-4G}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --xfstests) xfstests_src=${2:?}; shift 2 ;;
        --run-dir) run=${2:?}; shift 2 ;;
        --module) module=${2:?}; shift 2 ;;
        --mkapfs) mkapfs=${2:?}; shift 2 ;;
        --apfsck) checker=${2:?}; shift 2 ;;
        --apfuse) apfuse=${2:?}; shift 2 ;;
        --size) image_size=${2:?}; shift 2 ;;
        -h|--help) usage ;;
        --) shift; break ;;
        -*) echo "unknown option: $1" >&2; usage ;;
        *) break ;;
    esac
done

[ "$#" -ge 1 ] || usage
[ -n "$xfstests_src" ] || { echo "missing --xfstests / XFSTESTS_DIR" >&2; exit 2; }

if [ -z "$mkapfs" ]; then
    mkapfs=$(command -v mkapfs 2>/dev/null || true)
fi
if [ -z "$checker" ]; then
    checker=$(command -v apfsck 2>/dev/null || true)
fi
if [ -z "$apfuse" ]; then
    apfuse=$(command -v apfuse 2>/dev/null || true)
fi

if [ -z "$mkapfs" ] || [ ! -x "$mkapfs" ]; then
    echo "missing executable mkapfs (pass --mkapfs or install on PATH)" >&2
    exit 3
fi
if [ -z "$checker" ] && [ -z "$apfuse" ]; then
    echo "need at least one checker (--apfsck or --apfuse)" >&2
    exit 3
fi

if [ -z "$run" ]; then
    run=$(mktemp -d "${TMPDIR:-/tmp}/apfs-xfstests.XXXXXX")
else
    mkdir -p "$run"
    run=$(readlink -f -- "$run")
    case "$run" in
        /|/tmp|/var|/var/tmp|/mnt|/dev)
            echo "refusing top-level run directory: $run" >&2
            exit 2
            ;;
    esac
    run=$(mktemp -d "$run/apfs-xfstests.XXXXXX")
fi
run=$(readlink -f -- "$run")
echo "Run directory: $run"

system_mount=$(command -v mount)
system_blkid=$(command -v blkid)

results=$run/results
private_bin=$run/bin
scratch_dir=$(mktemp -d "$run/run.XXXXXX")
mount_root=$scratch_dir/mnt
test_mnt=$mount_root/test
scratch_mnt=$mount_root/scratch
test_img=$scratch_dir/test.raw
scratch_img=$scratch_dir/scratch.raw
test_loop=
scratch_loop=
status=1

mkdir -p "$results" "$private_bin" "$test_mnt" "$scratch_mnt" "$run/xfstests-results"
# Non-root and userns xfstests (e.g. generic/079, generic/318) traverse down
# to the mount points; mktemp -d creates 0700 directories by default.
chmod 0755 "$run" "$scratch_dir" "$mount_root"
exec > >(tee -a "$results/worker.log") 2>&1

# shellcheck disable=SC2329 # invoked via trap
cleanup() {
    set +e
    sync
    mountpoint -q "$scratch_mnt" && umount "$scratch_mnt"
    mountpoint -q "$test_mnt" && umount "$test_mnt"
    [ -n "$scratch_loop" ] && losetup -d "$scratch_loop"
    [ -n "$test_loop" ] && losetup -d "$test_loop"
    rm -f "$test_img" "$scratch_img"
    rmdir "$scratch_mnt" "$test_mnt" "$mount_root" "$scratch_dir" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for p in "$xfstests_src/check" "$xfstests_src/ltp/fsstress" "$xfstests_src/ltp/fsx"; do
    if [ ! -e "$p" ]; then
        echo "missing required xfstests path: $p" >&2
        exit 3
    fi
done
if [ -n "$module" ] && [ ! -f "$module" ]; then
    echo "missing module: $module" >&2
    exit 3
fi

if findmnt -rn -t apfs | grep -q .; then
    echo "refusing to run while another APFS filesystem is mounted" >&2
    findmnt -rn -t apfs
    exit 4
fi

dmesg_marker=apfs-xfstests-start-$(basename "$run")
printf '<6>%s\n' "$dmesg_marker" > /dev/kmsg 2>/dev/null || true

if [ -n "$module" ]; then
    if [ -d /sys/module/apfs ]; then
        rmmod apfs || { echo "cannot unload apfs" >&2; exit 4; }
    fi
    insmod "$module" || exit 4
elif [ ! -d /sys/module/apfs ]; then
    modprobe apfs || exit 4
fi

truncate -s "$image_size" "$test_img"
truncate -s "$image_size" "$scratch_img"
chmod 0600 "$test_img" "$scratch_img"
test_loop=$(losetup --find --show "$test_img")
scratch_loop=$(losetup --find --show "$scratch_img")
case "$test_loop:$scratch_loop" in
    /dev/loop[0-9]*:/dev/loop[0-9]*) ;;
    *) echo "unexpected loops: $test_loop $scratch_loop" >&2; exit 5 ;;
esac

printf -v safe_target_q '%q' "$private_bin/apfs-safe-target"
printf -v test_img_q '%q' "$test_img"
printf -v scratch_img_q '%q' "$scratch_img"
printf -v test_relative_q '%q' "${test_img#/}"
printf -v scratch_relative_q '%q' "${scratch_img#/}"
printf -v mkapfs_q '%q' "$mkapfs"
printf -v checker_q '%q' "$checker"
printf -v apfuse_q '%q' "$apfuse"
printf -v system_blkid_q '%q' "$system_blkid"
printf -v system_mount_q '%q' "$system_mount"

cat > "$private_bin/apfs-safe-target" <<EOF
#!/bin/bash
set -eu
safe_loop() {
    loop=\$1
    case "\$loop" in loop[0-9]*) ;; *) return 1;; esac
    backing=\$(cat "/sys/class/block/\$loop/loop/backing_file")
    case "\$backing" in
        $test_img_q|$scratch_img_q|$test_relative_q|$scratch_relative_q) return 0;;
        *) return 1;;
    esac
}
# A device-mapper target is safe when every device under it, through any
# depth of stacking (a thin volume on a pool on linear targets, as
# generic/347 builds), ends in one of this run's two loops.
safe_block() {
    local block=\$1 depth=\$2 found=false slave
    [ "\$depth" -le 8 ] || return 1
    case "\$block" in
        loop[0-9]*) safe_loop "\$block" ;;
        dm-[0-9]*)
            for slave in "/sys/class/block/\$block/slaves/"*; do
                test -e "\$slave" || return 1
                found=true
                safe_block "\${slave##*/}" \$((depth + 1)) || return 1
            done
            \$found
            ;;
        *) return 1 ;;
    esac
}
device=\$(readlink -f -- "\$1")
safe_block "\${device##*/}" 0
EOF

cat > "$private_bin/mkfs.apfs" <<EOF
#!/bin/bash
set -eu
device=\${!#}
$safe_target_q "\$device" || { echo "unsafe mkfs target: \$device" >&2; exit 2; }
cuuid=\$(cat /proc/sys/kernel/random/uuid)
vuuid=\$(cat /proc/sys/kernel/random/uuid)
# xfstests passes -f (MKFS_OPTIONS and its own force); apfsprogs' mkapfs has no
# such option and always writes a new container, so options are not forwarded.
$mkapfs_q -L APFS-XFSTEST -U "\$cuuid" -u "\$vuuid" "\$device"
EOF

cat > "$private_bin/fsck.apfs" <<EOF
#!/bin/bash
set -eu
device=\${!#}
$safe_target_q "\$device" || { echo "unsafe fsck target: \$device" >&2; exit 2; }
if [ -n $checker_q ]; then
    exec $checker_q "\$device"
fi
$apfuse_q verify "\$device"
exec $apfuse_q space --check-allocation "\$device"
EOF

cat > "$private_bin/mount" <<EOF
#!/bin/bash
set -eu
is_apfs=false
read_only=false
has_exp=false
expect_type=false
expect_opts=false
device=
for arg in "\$@"; do
    if \$expect_type; then [ "\$arg" = apfs ] && is_apfs=true; expect_type=false; continue; fi
    if \$expect_opts; then
        case ",\$arg," in *,ro,*) read_only=true;; esac
        case ",\$arg," in *,experiment,*) has_exp=true;; esac
        expect_opts=false; continue
    fi
    case "\$arg" in
        -t) expect_type=true;;
        -tapfs) is_apfs=true;;
        -o) expect_opts=true;;
        -o*)
            opts=\${arg#-o}
            case ",\$opts," in *,ro,*) read_only=true;; esac
            case ",\$opts," in *,experiment,*) has_exp=true;; esac
            ;;
        -r|--read-only) read_only=true;;
        /dev/*) [ -z "\$device" ] && device=\$arg;;
    esac
done
if ! \$is_apfs && [ -n "\$device" ] && $safe_target_q "\$device" 2>/dev/null; then
    fstype=\$($system_blkid_q -s TYPE -o value "\$device" 2>/dev/null || true)
    [ "\$fstype" = apfs ] && is_apfs=true
fi
if \$is_apfs && ! \$read_only && ! \$has_exp; then
    $safe_target_q "\$device" || { echo "unsafe mount target: \$device" >&2; exit 2; }
    exec $system_mount_q -o rw,experiment,vol=0 "\$@"
fi
exec $system_mount_q "\$@"
EOF

chmod 0755 \
    "$private_bin/apfs-safe-target" \
    "$private_bin/mkfs.apfs" \
    "$private_bin/fsck.apfs" \
    "$private_bin/mount"

PATH="$private_bin:$PATH" "$private_bin/mkfs.apfs" -f "$test_loop"
PATH="$private_bin:$PATH" "$private_bin/mkfs.apfs" -f "$scratch_loop"
"$private_bin/fsck.apfs" "$test_loop"
"$private_bin/fsck.apfs" "$scratch_loop"
mount -t apfs -o rw,experiment,vol=0 "$test_loop" "$test_mnt"

printf -v test_mnt_q '%q' "$test_mnt"
printf -v scratch_mnt_q '%q' "$scratch_mnt"
printf -v results_q '%q' "$run/xfstests-results"
printf -v private_bin_q '%q' "$private_bin"
cat > "$run/local.config" <<EOF
export FSTYP=apfs
export TEST_DEV=$test_loop
export TEST_DIR=$test_mnt_q
export SCRATCH_DEV=$scratch_loop
export SCRATCH_MNT=$scratch_mnt_q
export MOUNT_OPTIONS="-o rw,experiment,vol=0"
export TEST_FS_MOUNT_OPTS="-o rw,experiment,vol=0"
export MIN_FSSIZE=536870912
export MKFS_OPTIONS="-f"
export FSCK_OPTIONS=
export RESULT_BASE=$results_q
export FSX_AVOID="-J -E"
export PATH=$private_bin_q:\$PATH
export FSCK_PATH=$private_bin_q
EOF

set +e
(
    cd "$xfstests_src" || exit 1
    PATH="$private_bin:$PATH" FSCK_PATH="$private_bin" \
        HOST_OPTIONS="$run/local.config" ./check "$@"
) 2>&1 | tee "$results/check.log"
status=${PIPESTATUS[0]}

sync
mountpoint -q "$scratch_mnt" && umount "$scratch_mnt"
mountpoint -q "$test_mnt" && umount "$test_mnt"

test_ck=skipped
if [ -n "$checker" ]; then
    "$checker" "$test_loop" > "$results/apfsck-test-final.log" 2>&1
    test_ck=$?
fi
test_afv=skipped
test_afs=skipped
if [ -n "$apfuse" ]; then
    "$apfuse" verify "$test_loop" > "$results/apfuse-verify-test-final.log" 2>&1
    test_afv=$?
    "$apfuse" space --check-allocation "$test_loop" > "$results/apfuse-space-test-final.log" 2>&1
    test_afs=$?
fi
dmesg | sed -n "/$dmesg_marker/,\$p" > "$results/dmesg.txt"

echo "SUMMARY xfstests_exit=$status apfsck=$test_ck apfuse_verify=$test_afv apfuse_space=$test_afs"
grep -iE "BUG:|Oops|KASAN|lockdep|WARNING:|Call trace|cut here" "$results/dmesg.txt" || echo "DMESG_CLEAN"

if [ "$status" -eq 0 ]; then
    [ "$test_ck" = skipped ] || [ "$test_ck" -eq 0 ] || status=1
    [ "$test_afv" = skipped ] || [ "$test_afv" -eq 0 ] || status=1
    [ "$test_afs" = skipped ] || [ "$test_afs" -eq 0 ] || status=1
fi
exit "$status"
