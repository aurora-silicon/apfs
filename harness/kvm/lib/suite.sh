# SPDX-License-Identifier: MIT OR GPL-2.0-only
# What the write suites share on the host. Each suite sources this file and
# is run as `harness/kvm/SUITE MODULE [OPTIONS]`, MODULE being the apfs.ko
# under test: the C module now, the Rust engine's once it can write.
#
#   APFS_MOUNT_OPTS  what a writable mount needs besides rw   default: experiment
#   APFUSE           the CLI that re-reads every image    default: target/release/apfuse
#   APFS_KVM_CACHE   images and results                   default: ~/.cache/apfs-kvm
#   APFS_KVM_KEEP    set to keep the suite's images when it ends
#
# A suite keeps its images under $IMAGES, removed when it ends, and its
# results under $RUN, kept until the next run: results.txt, each guest's
# console log and whatever the guests handed back.
set -euo pipefail
KVM=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
LIB=$KVM/lib
ROOT=$(cd "$KVM/../.." && pwd)
export APFS_MOUNT_OPTS=${APFS_MOUNT_OPTS-experiment}

# suite_init NAME MODULE: paths, tools and the cleanup of images.
suite_init() {
    SUITE=$1
    [ -f "${2:-}" ] || { echo "usage: $0 MODULE [OPTIONS]" >&2; exit 2; }
    MODULE=$(realpath "$2")
    WORK=${APFS_KVM_CACHE:-$HOME/.cache/apfs-kvm}/$SUITE
    IMAGES=$WORK/images
    RUN=$WORK/run
    rm -rf "$IMAGES" "$RUN"
    mkdir -p "$IMAGES" "$RUN"
    local tools
    tools=$("$KVM/tools.sh")
    export APFSCK=$tools/apfsck/apfsck MKAPFS=$tools/mkapfs/mkapfs
    export APFUSE=${APFUSE:-$ROOT/target/release/apfuse}
    if [ ! -x "$APFUSE" ]; then
        (cd "$ROOT" && nice -n 19 ionice -c2 -n7 cargo build -q --release -p apfuse-cli -j4)
    fi
    GUESTS=0
    [ -n "${APFS_KVM_KEEP:-}" ] || trap 'rm -rf "$IMAGES"' EXIT
}

# new_image NAME MIB [MKAPFS FLAGS...]: a fresh sparse volume; prints its path.
new_image() {
    local path=$IMAGES/$1.img mib=$2
    shift 2
    truncate -s "${mib}M" "$path"
    "$MKAPFS" "$@" -L "${path##*/}" "$path" >/dev/null
    echo "$path"
}

# snapshot SOURCE NAME: a copy of an image that shares its blocks until
# either is written, for a trial that must not touch the original.
snapshot() {
    local path=$IMAGES/$2.img
    cp --reflink=auto --sparse=always "$1" "$path"
    echo "$path"
}

# guest OUT [GUEST.PY OPTIONS...] -- COMMAND: run COMMAND in a guest with the
# module, the suite's files under /test and the shared library under
# /test/lib; what the guest left in apfstest.OUT is unpacked into OUT.
#
# COMMAND reports its checks as result lines and exits 0 once it has run
# them all. Anything else guest.py says, a kernel warning (2), a command
# that never finished (3) or one that stopped (any other), is a FAIL here;
# so is being killed (137) unless --kill-after asked for it. GUEST_STATUS
# holds guest.py's status.
guest() {
    local out=$1 opts=() expected=0
    shift
    while [ "$1" != -- ]; do
        [ "$1" = --kill-after ] && expected=137
        opts+=("$1")
        shift
    done
    shift
    GUESTS=$((GUESTS + 1))
    GUEST_STATUS=0
    local box=$RUN/outbox-$GUESTS.img
    truncate -s 64M "$box"
    python3 "$KVM/guest.py" --module "$MODULE" --mem 1024M --file "$LIB:lib" \
        --file "$ROOT/harness/linux/walk.py:lib/walk.py" --disk "outbox=$box" \
        --log "$RUN/console-$GUESTS.log" "${opts[@]}" -- \
        "date -s @$(date +%s) >/dev/null; export APFS_MOUNT_OPTS='$APFS_MOUNT_OPTS'
         $*
         s=\$?; python3 lib/apfstest.py pack /dev/disk/outbox; exit \$s" || GUEST_STATUS=$?
    python3 "$LIB/host.py" unpack "$box" "$out"
    rm -f "$box"
    if [ "$GUEST_STATUS" != 0 ] && [ "$GUEST_STATUS" != "$expected" ]; then
        local why="the command exited $GUEST_STATUS"
        case $GUEST_STATUS in
        2) why="the kernel reported trouble" ;;
        3) why="the command never finished" ;;
        137) why="the guest was killed" ;;
        esac
        echo "FAIL guest/$SUITE-$GUESTS $why; console in $RUN/console-$GUESTS.log"
    fi
}

# check_image LABEL IMAGE [REREAD OPTIONS...]: apfsck, then the apfuse CLI.
check_image() {
    local label=$1 image=$2
    shift 2
    python3 "$LIB/host.py" fsck "$label" "$image"
    python3 "$LIB/host.py" reread "$label" "$image" "$@"
}

# suite_run FUNCTION [ARGS...]: run the suite's body and judge its output.
suite_run() {
    { "$@"; echo "SUITE_EXIT $?"; } 2>&1 |
        python3 "$LIB/results.py" --suite "$SUITE" --module "$MODULE" \
            --known "$LIB/known-failures" --log "$RUN/results.txt"
}
