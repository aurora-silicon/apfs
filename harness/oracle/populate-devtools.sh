#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# A volume shaped like a developer's working set: a source tree with git
# history, and an installed dependency tree. These are the workloads the
# driver is meant to be fast at — thousands of small files, deep directories,
# and metadata-heavy traversal.
set -euo pipefail
SRC_TREE=${APFUSE_SRC_TREE:-}
DEP_TREE=${APFUSE_DEP_TREE:-}

if [[ -n "$SRC_TREE" && -d "$SRC_TREE" ]]; then
    mkdir -p src
    (cd "$SRC_TREE" && tar cf - --exclude .git .) | (cd src && tar xf -)
fi
if [[ -n "$DEP_TREE" && -d "$DEP_TREE" ]]; then
    mkdir -p deps
    (cd "$DEP_TREE" && tar cf - .) | (cd deps && tar xf -)
fi

# A git repository of the source tree, so history-walking workloads have
# something to walk.
if [[ -d src ]] && command -v git >/dev/null; then
    git -c init.defaultBranch=main init -q repo
    (cd repo && tar cf - -C ../src . | tar xf - && git add -A && \
     git -c user.email=b@e -c user.name=bench commit -q -m "import")
fi
sync
