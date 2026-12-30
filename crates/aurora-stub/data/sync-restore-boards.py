#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Add missing 27.2 board identities without manufacturing qualification receipts.

Run qualify-from-release.py afterwards to qualify them.
Pass aurora-installer/macOS/scripts/restore-image-firmware.json from 75eeb669
or a newer inventory. Existing qualification evidence is preserved.
"""
import json
import sys
from pathlib import Path

source = json.loads(Path(sys.argv[1]).read_text())
target = Path(__file__).with_name("qualified-firmware.json")
table = json.loads(target.read_text())
rows = table["rows"]
existing = {(r["soc"], r["board"], r["build"]) for r in rows if r["firmware"] == "27.2"}
incoming = set()
for image in source["images"]:
    build = image["build"]
    if not image["url"].endswith(f"/UniversalMac_27.2_{build}_Restore.ipsw"):
        continue
    for board, identity in image["identities"].items():
        soc = f"t{int(identity['chip_id'], 0):x}"
        incoming.add((soc, board, build))

if not incoming or existing - incoming:
    sys.exit(f"Missing restore identities, check inventory before updating: {existing - incoming}")

for soc, board, build in sorted(incoming - existing):
    rows.append({
        "soc": soc,
        "board": board,
        "firmware": "27.2",
        "build": build,
        "kernel_sha": "unknown",
        "aura_sha": "unknown",
        "fwabi": {name: "unknown" for name in table["expected_blocks"]},
        "hardware": {name: "missing" for name in table["expected_checks"]},
        "evidence": [],
        "qualified": False,
    })
target.write_text(json.dumps(table, indent=2) + "\n")
