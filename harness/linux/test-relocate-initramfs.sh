#!/bin/sh
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Exercise the initramfs handoff without a disk or a real clock.
set -eu
hook=$(dirname "$0")/aurora-relocate-initramfs.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH" AURORA_STUB="$tmp/stub" AURORA_POWER_WAIT_SECS=3
export ticks="$tmp/ticks" calls="$tmp/calls"
export settled="$tmp/settled" observed="$tmp/observed"
cat >"$tmp/udevadm" <<'UDEV'
#!/bin/sh
set -eu
test "$*" = "settle --timeout=5"
test ! -e "$observed"
test "${settle_failure:-0}" = 0 || exit 7
touch "$settled"
UDEV
printf '#!/bin/sh\necho tick >>"$ticks"\n' >"$tmp/sleep"
cat >"$tmp/stub" <<'STUB'
#!/bin/sh
set -eu
touch "$observed"
test -f "$settled" || exit 12
# The same journal and chassis must be selected for every call.
case "$*" in
    "relocate-grow "*" --journal-file state --chassis-type desktop") ;;
    *) exit 8 ;;
esac
case "$2" in
    --status) echo "$status" ;;
    --resume|--rollback)
        echo "$2 $5" >>"$calls"
        if [ "$(wc -l <"$ticks")" -lt "$ready" ]; then
            echo 'waiting for host battery' >&2
            exit 9
        fi ;;
    *) exit 8 ;;
esac
STUB
chmod +x "$tmp/stub" "$tmp/sleep" "$tmp/udevadm"

run_hook() {
    rm -f "$observed" "$settled"
    : >"$ticks"
    : >"$calls"
    rc=0
    sh "$hook" disk --journal-file state --chassis-type desktop >"$tmp/log" 2>&1 || rc=$?
}
export status ready
ready=0
status='RELOCATE_STATUS active=false disk=disk'
export settle_failure=1
run_hook
test "$rc" = 7
test ! -e "$observed"
unset settle_failure
AURORA_STUB="$tmp/missing-stub" run_hook
test "$rc" = 1
grep -F 'missing-stub. Keep volumes locked and offline.' "$tmp/log" >/dev/null
test ! -e "$observed"
test ! -s "$calls"
AURORA_POWER_WAIT_SECS=0 run_hook
test "$rc" = 0
test -e "$observed"
run_hook
test "$rc" = 0
test ! -s "$calls"
status='unrecognized'
run_hook
test "$rc" = 1
test ! -s "$calls"

for phase in shifting rolling-back; do
    status="RELOCATE_STATUS active=true phase=$phase gen=3"
    action=--resume
    if [ "$phase" = rolling-back ]; then action=--rollback; fi
    for ready in 0 3 4; do
        run_hook
        waits=$ready
        if [ "$ready" = 4 ]; then waits=3; fi
        test "$(wc -l <"$ticks")" -eq "$waits"
        test "$(grep -c -e "^$action --dry-run$" "$calls")" -eq "$((waits + 1))"
        if [ "$ready" = 4 ]; then
            test "$rc" = 9
            grep -q 'waiting for host battery' "$tmp/log"
            test "$(wc -l <"$calls")" -eq 4
        else
            test "$rc" = 0
            test "$(wc -l <"$calls")" -eq "$((waits + 2))"
            test "$(tail -n 1 "$calls")" = "$action --commit"
        fi
    done
done
