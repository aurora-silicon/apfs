#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build and sign the virtual machine runner. Virtualization.framework refuses
# to start without the entitlement, and the entitlement requires a signature.
set -euo pipefail
cd "$(dirname "$0")"
swiftc -O -o apfusevm main.swift -framework Virtualization
codesign --force --sign - --entitlements apfusevm.entitlements apfusevm
echo "built $(pwd)/apfusevm"
