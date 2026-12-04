#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Drive the Linux virtual machine: start it, run commands in it, stop it.
#
#   vm.sh start                boot and wait for the agent
#   vm.sh run '<command>'      run a shell command in the guest
#   vm.sh stop
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
Q=$ROOT/harness/vm/queue
IMAGES=$ROOT/harness/vm/images
LOG=$IMAGES/console.log
PIDFILE=$IMAGES/vm.pid

start() {
    [[ -f $IMAGES/ubuntu.raw ]] || { echo "no guest image; see harness/vm/README" >&2; exit 1; }
    if pgrep -f "apfusevm --disk" >/dev/null; then
        echo "already running"; return
    fi
    rm -rf "$Q"; mkdir -p "$Q"
    ./apfusevm --disk "$IMAGES/ubuntu.raw" --seed "$IMAGES/seed.iso" \
        --share "$ROOT" --cpus "${VM_CPUS:-12}" --memory "${VM_MEMORY:-24}" \
        --console "$LOG" &
    echo $! > "$PIDFILE"
    echo -n "waiting for the guest"
    for _ in $(seq 600); do
        [[ -f $Q/ready ]] && { echo " ok"; return; }
        sleep 1; echo -n .
    done
    echo " timed out; console at $LOG" >&2
    exit 1
}

run() {
    local id=$$-$RANDOM
    # Commands run with the repository as the working directory, so the same
    # scripts work here and on the host.
    { echo 'cd /mnt/share'; printf '%s\n' "$1"; } > "$Q/$id.cmd.tmp"
    mv "$Q/$id.cmd.tmp" "$Q/$id.cmd"
    for _ in $(seq "${VM_TIMEOUT:-3000}"); do
        [[ -f $Q/$id.rc ]] && break
        sleep 0.1
    done
    [[ -f $Q/$id.rc ]] || { echo "guest did not answer" >&2; exit 1; }
    cat "$Q/$id.out"
    local rc; rc=$(cat "$Q/$id.rc")
    rm -f "$Q/$id.out" "$Q/$id.rc"
    return "$rc"
}

stop() {
    [[ -f $PIDFILE ]] || return 0
    kill "$(cat "$PIDFILE")" 2>/dev/null || true
    rm -f "$PIDFILE"
}

case "${1:-}" in
    start) start ;;
    run)   run "$2" ;;
    stop)  stop ;;
    *) echo "usage: vm.sh {start|run <command>|stop}" >&2; exit 2 ;;
esac
