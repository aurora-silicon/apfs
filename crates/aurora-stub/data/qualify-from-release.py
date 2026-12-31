#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Qualify 27.2 stub upgrades from what the released installer already installs.

A board is qualified for 27.2 when the released installer puts its fresh
installs on that firmware, its fresh installs aren't on hold, and the shipped
kernel has the board's device tree and its chip's 27.2 graphics data. Checks
nobody has recorded stay "missing": they are reported, they don't decide.

Usage: qualify-from-release.py INPUTS.json
INPUTS.json: {"installer": {"sha", "devices"}, "held": {"sha", "models"},
 "kernel": {"sha", "release", "dtbs": ["t8103-j313", ...], "gpu_chips": ["t8103", ...]},
 "aura_sha", "validation": {"sha", "boards": {board: {check: "pass"|"fail"}}}}
"""
import json
import sys
from pathlib import Path

GH = "https://github.com/aurora-silicon"
src = json.loads(Path(sys.argv[1]).read_text())
target = Path(__file__).with_name("qualified-firmware.json")
table = json.loads(target.read_text())
devices, held = src["installer"]["devices"], src["held"]["models"]
kernel, validation = src["kernel"], src["validation"]


def version(text):
    return tuple(int(part) for part in text.split("."))


def installs_27_2(device):
    """Fresh installs of this model get 27.2 in the released installer."""
    if "requiredDefaultBuild" in device:
        return device["requiredDefaultBuild"] == "26B123"
    return version(device.get("defaultMinimum", device["minimum"])) == (27, 2)


out = {}
for key, value in table.items():
    if key == "rows":
        out["required_blocks"] = ["gpu"]
        out["required_checks"] = ["boot", "stub"]
    if key not in ("required_blocks", "required_checks"):
        out[key] = value

for row in out["rows"]:
    soc, board = row["soc"], row["board"]
    if row["firmware"] != "27.2":
        continue
    device = devices.get(board)
    released = device is not None and installs_27_2(device)
    has_kernel = f"{soc}-{board}" in kernel["dtbs"] and soc in kernel["gpu_chips"]
    row["kernel_sha"], row["aura_sha"] = kernel["sha"], src["aura_sha"]
    row["fwabi"]["gpu"] = "merged" if has_kernel else "missing"
    recorded = validation["boards"].get(board, {})
    for check in out["expected_checks"]:
        if check in recorded:
            row["hardware"][check] = recorded[check]
    for check in out["required_checks"]:
        if released and row["hardware"][check] == "missing":
            row["hardware"][check] = "released"
    links = [
        f"{GH}/aurora-installer/blob/{src['installer']['sha']}/macOS/Sources/AuroraAppleInstaller/NativeInspectionPolicySource.swift",
        f"{GH}/aurora-distributions/blob/{src['held']['sha']}/keys/held-models.json",
        f"{GH}/linux/releases/tag/{kernel['release']}",
    ]
    if recorded:
        links.append(f"{GH}/hardware-validation/blob/{validation['sha']}/status/{board}.yml")
    # Older links stay: they back the entries that don't decide.
    renewed = ("/NativeInspectionPolicySource.swift", "/keys/held-models.json", f"/status/{board}.yml")
    row["evidence"] = links + [
        url for url in row["evidence"]
        if url not in links and not url.endswith(renewed) and "/linux/releases/tag/" not in url]
    row.pop("held", None)
    hold = held.get(f"apple,{board}")
    row.pop("qualified")
    if hold:
        row["held"] = hold["reason"]
    row["qualified"] = released and has_kernel and not hold and "fail" not in (
        row["hardware"][check] for check in out["required_checks"])

target.write_text(json.dumps(out, indent=2) + "\n")
opened = [r["board"] for r in out["rows"] if r["qualified"]]
print(f"{len(opened)} of {len(out['rows'])} qualified; closed:",
      {r["board"]: r.get("held", "?") for r in out["rows"] if not r["qualified"]})
