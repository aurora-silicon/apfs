#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise the shipped Recovery script with an isolated command path and fake volume."""
from pathlib import Path
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "crates/aurora-stub/data/step2-execute-window.sh.in"


def exercise(failure, answers, expected, fault="retry"):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        volume = root / "Aurora Alarm"
        app = volume / "Finish.app/Contents/Resources"
        core = volume / "System/Library/CoreServices"
        commands = root / "commands"
        for directory in (app, core, commands):
            directory.mkdir(parents=True)
        script = app / "step2.sh"
        script.write_text(SOURCE.read_text())
        ia = volume / ".IAPhysicalMedia"
        sv = core / "SystemVersion-disabled.plist"
        ia.write_text("media")
        sv.write_text("version")
        for tool in ("dirname", "awk"):
            (commands / tool).symlink_to("/usr/bin/" + tool)
        for tool in ("bputil", "kmutil", "mv", "shutdown", "reboot", "sleep"):
            fake = commands / tool
            fake.write_text("""#!/bin/sh
name=${0##*/}
echo "$name $*" >> "$LOG"
case "$name" in
    kmutil) [ "$FAIL" != kmutil ] || exit 1 ;;
    bputil)
        if [ "$1" = -nc ] && [ "$FAIL" = bputil ]; then exit 1; fi
        echo 'Current OS environment: One True recoveryOS
OS Pairing Status: Paired' ;;
    mv)
        case "$2" in
            *"$FAIL")
                if [ ! -f "$LOG.once" ]; then
                    : > "$LOG.once"
                    case "$FAULT" in
                        directory) /bin/mkdir "$3" ;;
                        symlink) /bin/ln -s "$OTHER" "$3" ;;
                        noop) exit 0 ;;
                        changed) /bin/mv "$MEDIA" "$OTHER/" ;;
                    esac
                    exit 1
                fi ;;
        esac
        exec /bin/mv "$@" ;;
esac
""")
            fake.chmod(0o755)
        if expected == "refused":
            (core / "SystemVersion.plist").mkdir()
        log = root / "log"
        other = root / "other"
        other.mkdir()
        media = volume / "IAPhysicalMedia-disabled.plist"
        version = core / "SystemVersion.plist"
        result = subprocess.run(["/bin/sh", str(script)], text=True, capture_output=True,
                                input=answers, timeout=5,
                                env=dict(PATH=str(commands), LOG=str(log), FAIL=failure,
                                         FAULT=fault, OTHER=str(other), MEDIA=str(media)))
        calls = log.read_text().splitlines()
        if expected == "refused":
            assert result.returncode != 0 and len(calls) == 1 and calls[0].startswith("bputil -d ")
            assert ia.is_file() and sv.is_file()
            return
        assert sum(c.startswith("kmutil ") for c in calls) == (0 if failure == "bputil" else 1)
        assert sum(c.startswith("bputil -nc ") for c in calls) == 1
        success = expected == "installed"
        assert (result.returncode == 0) == success, (failure, result.stdout)
        assert any(c.startswith("reboot ") for c in calls) == success
        assert ("Done. Restarting" in result.stdout) == success
        if fault != "retry":
            assert "Installation is incomplete" in result.stdout
            assert sum(c.startswith("mv ") for c in calls) == (1 if failure == ia.name else 2)
            src, dest = (ia, media) if failure == ia.name else (sv, version)
            assert src.is_file()
            if fault in ("directory", "symlink"):
                assert dest.is_dir() and not any(dest.iterdir())
                assert dest.is_symlink() == (fault == "symlink")
            if fault == "changed":
                assert (other / media.name).is_file()
            return
        assert ia.exists() == (expected == "armed")
        assert sv.exists() == (not success)
        assert media.exists() != ia.exists() and version.exists() != sv.exists()
        assert (ia if ia.exists() else media).read_text() == "media"
        assert (sv if sv.exists() else version).read_text() == "version"


exercise("none", "", "installed")
exercise("none", "", "refused")
exercise("bputil", "", "armed")
exercise("kmutil", "", "armed")
for suffix, state in ((".IAPhysicalMedia", "armed"), ("SystemVersion-disabled.plist", "partial")):
    exercise(suffix, "", state)
    exercise(suffix, "\n", "installed")
    for fault in ("directory", "symlink", "noop"):
        exercise(suffix, "\n", state, fault)
exercise("SystemVersion-disabled.plist", "\n", "partial", "changed")
print("All 15 Recovery launcher cases passed")
