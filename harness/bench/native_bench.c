// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Time the same workloads as `apfuse bench`, through macOS's own APFS.
 *
 * Native so that the comparison measures the two filesystem implementations
 * rather than the cost of whatever language drives the syscalls.
 *
 * cc -O2 -o native_bench native_bench.c
 */
#define _DARWIN_C_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_PATH 4096

static double now(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec * 1e-6;
}

/* Survey results, gathered with the same rules the driver uses. */
static char deep_path[MAX_PATH];
static size_t deep_components;
static char widest_dir[MAX_PATH];
static size_t widest_count;
static char biggest_file[MAX_PATH];
static off_t biggest_size;
static uint64_t n_files, n_dirs;

static void survey(const char *dir, size_t depth) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    size_t count = 0;
    char child[MAX_PATH];
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        count++;
        snprintf(child, sizeof child, "%s/%s", dir, e->d_name);
        struct stat st;
        if (lstat(child, &st)) continue;
        if (S_ISDIR(st.st_mode)) {
            n_dirs++;
            if (depth + 1 > deep_components) {
                deep_components = depth + 1;
                strncpy(deep_path, child, sizeof deep_path - 1);
            }
            survey(child, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            n_files++;
            if (st.st_size > biggest_size) {
                biggest_size = st.st_size;
                strncpy(biggest_file, child, sizeof biggest_file - 1);
            }
            if (depth + 1 > deep_components) {
                deep_components = depth + 1;
                strncpy(deep_path, child, sizeof deep_path - 1);
            }
        }
    }
    closedir(d);
    if (count > widest_count) {
        widest_count = count;
        strncpy(widest_dir, dir, sizeof widest_dir - 1);
    }
}

static uint64_t walk(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    struct dirent *e;
    uint64_t n = 0;
    char child[MAX_PATH];
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(child, sizeof child, "%s/%s", dir, e->d_name);
        struct stat st;
        if (lstat(child, &st)) continue;
        n++;
        if (S_ISDIR(st.st_mode)) n += walk(child);
    }
    closedir(d);
    return n;
}

static uint64_t read_all(const char *dir, char *buf, size_t bufsz) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    struct dirent *e;
    uint64_t total = 0;
    char child[MAX_PATH];
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(child, sizeof child, "%s/%s", dir, e->d_name);
        struct stat st;
        if (lstat(child, &st)) continue;
        if (S_ISDIR(st.st_mode)) {
            total += read_all(child, buf, bufsz);
        } else if (S_ISREG(st.st_mode)) {
            int fd = open(child, O_RDONLY);
            if (fd < 0) continue;
            ssize_t n;
            while ((n = read(fd, buf, bufsz)) > 0) total += (uint64_t)n;
            close(fd);
        }
    }
    closedir(d);
    return total;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <mountpoint> <workload> [iterations]\n", argv[0]);
        return 2;
    }
    const char *root = argv[1];
    const char *workload = argv[2];
    long iters = argc > 3 ? atol(argv[3]) : 1;

    strncpy(widest_dir, root, sizeof widest_dir - 1);
    survey(root, 0);

    size_t bufsz = 1 << 20;
    char *buf = malloc(bufsz);
    uint64_t units = 0;
    const char *unit = "ops";

    double t0 = now();
    if (!strcmp(workload, "walk")) {
        for (long i = 0; i < iters; i++) units += walk(root);
    } else if (!strcmp(workload, "lookup")) {
        /* Resolve one component at a time, as a path walk does. */
        for (long i = 0; i < iters; i++) {
            char cur[MAX_PATH];
            size_t n = strlen(root);
            memcpy(cur, root, n + 1);
            const char *rest = deep_path + strlen(root);
            while (*rest) {
                const char *slash = strchr(rest + 1, '/');
                size_t len = slash ? (size_t)(slash - rest) : strlen(rest);
                memcpy(cur + n, rest, len);
                n += len;
                cur[n] = 0;
                struct stat st;
                if (lstat(cur, &st)) break;
                units++;
                rest += len;
            }
        }
    } else if (!strcmp(workload, "readdir")) {
        for (long i = 0; i < iters; i++) {
            DIR *d = opendir(widest_dir);
            if (!d) continue;
            struct dirent *e;
            while ((e = readdir(d))) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                units++;
            }
            closedir(d);
        }
    } else if (!strcmp(workload, "readall")) {
        for (long i = 0; i < iters; i++) units += read_all(root, buf, bufsz);
        unit = "bytes";
    } else if (!strcmp(workload, "readseq")) {
        for (long i = 0; i < iters; i++) {
            int fd = open(biggest_file, O_RDONLY);
            if (fd < 0) continue;
            ssize_t n;
            while ((n = read(fd, buf, bufsz)) > 0) units += (uint64_t)n;
            close(fd);
        }
        unit = "bytes";
    } else if (!strcmp(workload, "readrandom")) {
        int fd = open(biggest_file, O_RDONLY);
        uint64_t x = 0x2545F4914F6CDD1DULL;
        uint64_t span = biggest_size > 4096 ? (uint64_t)biggest_size - 4096 : 1;
        for (long i = 0; i < iters && fd >= 0; i++) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            off_t off = (off_t)((x % span) & ~4095ULL);
            ssize_t n = pread(fd, buf, 4096, off);
            if (n > 0) units += (uint64_t)n;
        }
        if (fd >= 0) close(fd);
        unit = "bytes";
    } else {
        fprintf(stderr, "unknown workload %s\n", workload);
        return 2;
    }
    double dt = now() - t0;

    printf("macos\t%s\t%.6f\t%llu\t%s\t%.0f\t%s/s\n", workload, dt,
           (unsigned long long)units, unit, units / dt, unit);
    if (!strcmp(workload, "walk")) {
        fprintf(stderr,
                "  volume: %llu files, %llu dirs, widest dir %zu entries, "
                "largest file %lld bytes\n",
                (unsigned long long)n_files, (unsigned long long)n_dirs,
                widest_count, (long long)biggest_size);
    }
    free(buf);
    return 0;
}
