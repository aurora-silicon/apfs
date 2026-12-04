# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The Linux side of the harness: enough to mount the driver and run the
# developer workloads it is meant to be fast at.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 git ca-certificates coreutils findutils e2fsprogs attr acl \
 && rm -rf /var/lib/apt/lists/*
