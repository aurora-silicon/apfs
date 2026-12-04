#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Files whose data stream reaches past the end of the file.
#
# `F_PREALLOCATE` puts blocks under a file without lengthening it, and a shrink
# leaves the blocks it had. Both leave extents past EOF, which a driver that
# assumes the stream stops at the size will write holes on top of.
set -euo pipefail

cat > prealloc.c <<'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Ask for `want` bytes of blocks beyond the end, contiguous if it can be. */
static int reserve(int fd, off_t want)
{
    fstore_t st = {
        .fst_flags = F_ALLOCATECONTIG | F_ALLOCATEALL,
        .fst_posmode = F_PEOFPOSMODE,
        .fst_offset = 0,
        .fst_length = want,
        .fst_bytesalloc = 0,
    };
    if (fcntl(fd, F_PREALLOCATE, &st) == 0)
        return 0;
    st.fst_flags = F_ALLOCATEALL;
    return fcntl(fd, F_PREALLOCATE, &st);
}

static int make(const char *path, off_t want, off_t write_bytes, off_t keep)
{
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0) {
        perror(path);
        return -1;
    }
    if (reserve(fd, want) < 0) {
        perror("F_PREALLOCATE");
        close(fd);
        return -1;
    }
    if (write_bytes > 0) {
        char *buf = malloc((size_t)write_bytes);
        for (off_t i = 0; i < write_bytes; i++)
            buf[i] = (char)('a' + (i % 26));
        if (write(fd, buf, (size_t)write_bytes) != write_bytes) {
            perror("write");
            free(buf);
            close(fd);
            return -1;
        }
        free(buf);
    }
    if (keep >= 0 && ftruncate(fd, keep) < 0) {
        perror("ftruncate");
        close(fd);
        return -1;
    }
    fsync(fd);
    close(fd);
    return 0;
}

int main(void)
{
    /* Reserved and barely written: one short extent's worth of file over a
       megabyte of blocks. */
    if (make("reserved.bin", 1 << 20, 100, -1) < 0)
        return 1;
    /* Written full, then cut back to one block: the rest stays underneath. */
    if (make("shrunk.bin", 1 << 20, 1 << 20, 4096) < 0)
        return 1;
    /* Nothing written at all, so the whole stream is past the end. */
    if (make("empty.bin", 512 << 10, 0, -1) < 0)
        return 1;
    return 0;
}
EOF

cc -O1 -o prealloc prealloc.c
./prealloc
rm -f prealloc prealloc.c
sync
