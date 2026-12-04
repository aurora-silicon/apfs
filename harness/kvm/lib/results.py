#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Judge a suite's output: pass it through, mark the failures already known
for the module under test, and end with a summary.

    SUITE-COMMAND 2>&1 | results.py --suite NAME --module KO --known FILE --log LOG

Result lines are `STATUS ID [DETAIL]` (lib/apfstest.py). A FAIL whose ID
matches an entry of FILE for the module's SHA-256 is shown as KNOWN with the
entry's reason, and does not fail the run; for any other module it stays a
FAIL. The suite prints `SUITE_EXIT STATUS` last: a suite that stops without
it, or with a non-zero status, failed whatever its lines said.

FILE holds `SHA256-PREFIX ID-PATTERN REASON` lines; the pattern is a shell
glob over IDs and the prefix is at least 16 hex digits of the module's hash.
"""

import argparse
import collections
import fnmatch
import hashlib
import re
import sys
import time

LINE = re.compile(r"(PASS|FAIL|SKIP) (\S+)(?: (.*))?$")


def known_failures(path, module):
    digest = hashlib.sha256(open(module, "rb").read()).hexdigest()
    entries = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            prefix, pattern, reason = line.split(None, 2)
            if len(prefix) >= 16 and digest.startswith(prefix):
                entries.append((pattern, reason))
    return digest, entries


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--suite", required=True)
    ap.add_argument("--module", required=True)
    ap.add_argument("--known", required=True)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    digest, known = known_failures(a.known, a.module)
    counts = collections.Counter()
    start = time.monotonic()
    exit_status = None
    with open(a.log, "w") as log:
        def say(text):
            print(text, flush=True)
            log.write(text + "\n")

        say(f"suite {a.suite}: module {a.module} sha256 {digest[:16]}")
        for raw in sys.stdin:
            line = raw.rstrip("\n")
            m = re.match(r"SUITE_EXIT (\d+)$", line)
            if m:
                exit_status = int(m.group(1))
                continue
            m = LINE.match(line)
            if m and m.group(1) == "FAIL":
                reason = next((r for p, r in known if fnmatch.fnmatchcase(m.group(2), p)), None)
                if reason:
                    line = f"KNOWN {m.group(2)} {m.group(3) or ''} [known: {reason}]"
                    counts["KNOWN"] += 1
                else:
                    counts["FAIL"] += 1
            elif m:
                counts[m.group(1)] += 1
            say(line)
        if exit_status != 0:
            counts["FAIL"] += 1
            say(f"FAIL suite/{a.suite} the suite " +
                ("stopped before its end" if exit_status is None else f"exited {exit_status}"))
        say(f"SUMMARY {a.suite}: {counts['PASS']} passed, {counts['FAIL']} failed, "
            f"{counts['KNOWN']} known, {counts['SKIP']} skipped in {time.monotonic() - start:.0f}s")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
