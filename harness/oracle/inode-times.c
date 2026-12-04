// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* POSIX and statx timestamp round trip on a disposable APFS mount.
 * Build with cc -O2 -Wall -Wextra inode-times.c -o inode-times. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/attr.h>
#endif

#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

static const struct {
    struct timespec input, expected;
} cases[] = {
    {{-100000000000LL, 23}, {-9223372037LL, 145224192}},
    {{-9223372037LL, 145224191}, {-9223372037LL, 145224192}},
    {{-9223372037LL, 145224192}, {-9223372037LL, 145224192}},
    {{-9223372037LL, 145224193}, {-9223372037LL, 145224193}},
    {{-9223372036LL, 1}, {-9223372036LL, 1}},
    {{-2208988800LL, 123456789}, {-2208988800LL, 123456789}},
    {{-2, 3}, {-2, 3}},
    {{-1, 999999999}, {-1, 999999999}},
    {{0, 0}, {0, 0}},
    {{0, 1}, {0, 1}},
    {{2147483648LL, 987654321}, {2147483648LL, 987654321}},
    {{9223372036LL, 854775806}, {9223372036LL, 854775806}},
    {{9223372036LL, 854775807}, {9223372036LL, 854775807}},
    {{9223372036LL, 854775808}, {9223372036LL, 854775807}},
    {{100000000000LL, 23}, {9223372036LL, 854775807}},
};
#define CASES (sizeof(cases) / sizeof(cases[0]))

static void same(const char *path, const char *field, struct timespec got, struct timespec want)
{
    if (got.tv_sec != want.tv_sec || got.tv_nsec != want.tv_nsec) {
        fprintf(stderr, "%s %s got (%jd, %ld), expected (%jd, %ld)\n", path, field,
                (intmax_t)got.tv_sec, got.tv_nsec, (intmax_t)want.tv_sec, want.tv_nsec);
        exit(1);
    }
}

static void times(const char *path, struct timespec out[4])
{
    struct stat st;
    CHECK(lstat(path, &st) == 0);
#ifdef __APPLE__
    out[0] = st.st_atimespec; out[1] = st.st_mtimespec;
    out[2] = st.st_ctimespec; out[3] = st.st_birthtimespec;
#else
    struct statx sx;
    CHECK(statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS | STATX_BTIME, &sx) == 0);
    CHECK((sx.stx_mask & (STATX_ATIME | STATX_MTIME | STATX_CTIME | STATX_BTIME)) ==
                         (STATX_ATIME | STATX_MTIME | STATX_CTIME | STATX_BTIME));
    struct statx_timestamp raw[] = {sx.stx_atime, sx.stx_mtime, sx.stx_ctime, sx.stx_btime};
    for (int i = 0; i < 4; i++)
        out[i] = (struct timespec){raw[i].tv_sec, raw[i].tv_nsec};
    same(path, "stat/statx atime", st.st_atim, out[0]);
    same(path, "stat/statx mtime", st.st_mtim, out[1]);
    same(path, "stat/statx ctime", st.st_ctim, out[2]);
#endif
}

static void create_file(const char *path)
{
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0);
    CHECK(close(fd) == 0);
}

static void ledger(FILE *f, const char *path, int writing)
{
    struct timespec got[4];
    times(path, got);
    for (int i = 0; i < 4; i++) {
        if (writing) {
            CHECK(fprintf(f, "%jd %ld\n", (intmax_t)got[i].tv_sec, got[i].tv_nsec) > 0);
        } else {
            intmax_t sec;
            long nsec;
            CHECK(fscanf(f, "%jd %ld", &sec, &nsec) == 2);
            const char *fields[] = {"atime", "mtime", "ctime", "birth"};
            same(path, fields[i], got[i], (struct timespec){sec, nsec});
        }
    }
}

int main(int argc, char **argv)
{
    if (argc != 4 || (strcmp(argv[1], "write") && strcmp(argv[1], "verify")))
        return 2;
    int writing = !strcmp(argv[1], "write");
    CHECK(chdir(argv[2]) == 0);
    if (writing)
        CHECK(mkdir(argv[3], 0700) == 0);
    CHECK(chdir(argv[3]) == 0);
    FILE *f = fopen("observed", writing ? "wx" : "r");
    CHECK(f);
    if (writing) {
        create_file("fresh");
#ifndef __APPLE__
        struct timespec created[4];
        times("fresh", created);
        for (int i = 0; i < 3; i++)
            same("fresh", "initial timestamp", created[i], created[3]);
#endif
        create_file("omitted");
        struct timespec mixed[] = {{-2, 3}, {-1, 999999999}};
        CHECK(utimensat(AT_FDCWD, "omitted", mixed, 0) == 0);
        mixed[0].tv_nsec = UTIME_NOW;
        mixed[1].tv_nsec = UTIME_OMIT;
        CHECK(utimensat(AT_FDCWD, "omitted", mixed, 0) == 0);
        struct timespec updated[4];
        times("omitted", updated);
        same("omitted", "untouched mtime", updated[1], (struct timespec){-1, 999999999});
        CHECK(llabs((long long)updated[0].tv_sec - time(NULL)) < 3);
        create_file("survivor");
        CHECK(link("survivor", "old-link") == 0);
        int survivor = open("survivor", O_RDONLY);
        CHECK(survivor >= 0 && fsync(survivor) == 0);
        struct timespec prior[4], unlinked[4];
        times("survivor", prior);
        CHECK(nanosleep(&(struct timespec){0, 25000000}, NULL) == 0);
        CHECK(unlink("old-link") == 0);
        times("survivor", unlinked);
        CHECK(prior[2].tv_sec != unlinked[2].tv_sec || prior[2].tv_nsec != unlinked[2].tv_nsec);
        CHECK(fsync(survivor) == 0 && close(survivor) == 0);
        CHECK(mkdir("before", 0700) == 0);
        CHECK(mkdir("after", 0700) == 0);
        create_file("before/child");
        CHECK(rename("before/child", "after/child") == 0);
        CHECK(link("after/child", "before/alias") == 0);
        CHECK(unlink("before/alias") == 0);
    }
    ledger(f, "fresh", writing);
    ledger(f, "survivor", writing);
    ledger(f, "omitted", writing);
    ledger(f, "before", writing);
    ledger(f, "after", writing);
    ledger(f, "after/child", writing);
    for (size_t i = 0; i < CASES; i++) {
        char path[32];
        snprintf(path, sizeof(path), "case-%02zu", i);
        if (writing) {
            if (i % 3 == 0)
                CHECK(mkdir(path, 0700) == 0);
            else if (i % 3 == 1)
                CHECK(symlink("fresh", path) == 0);
            else
                create_file(path);
            struct timespec update[] = {cases[i].input, {0, UTIME_OMIT}};
            CHECK(utimensat(AT_FDCWD, path, update, AT_SYMLINK_NOFOLLOW) == 0);
            update[0].tv_nsec = UTIME_OMIT;
            update[1] = cases[CASES - 1 - i].input;
            CHECK(utimensat(AT_FDCWD, path, update, AT_SYMLINK_NOFOLLOW) == 0);
        }
        struct timespec got[4];
        times(path, got);
        same(path, "atime", got[0], cases[i].expected);
        same(path, "mtime", got[1], cases[CASES - 1 - i].expected);
        ledger(f, path, writing);
    }
#ifdef __APPLE__
    if (writing && !strcmp(argv[3], "native-times")) {
        create_file("historical-birth");
        struct attrlist al = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_CRTIME};
        struct timespec birth = {-2208988800LL, 123456789};
        CHECK(setattrlist("historical-birth", &al, &birth, sizeof(birth), 0) == 0);
    }
#endif
    if (!strcmp(argv[3], "native-times")) {
        struct timespec got[4];
        times("historical-birth", got);
        same("historical-birth", "birth", got[3], (struct timespec){-2208988800LL, 123456789});
        ledger(f, "historical-birth", writing);
    }
    if (strcmp(argv[3], "native-times")) {
        struct timespec stamp[] = {{-2, 3}, {0, 0}}, got[4];
        if (writing) {
            CHECK(mkdir("moving", 0700) == 0);
            create_file("primary");
            create_file("victim");
            CHECK(link("primary", "moving/alias") == 0);
            CHECK(link("victim", "moving/replaced") == 0);
            int alias = open("moving/alias", O_RDONLY);
            int victim = open("victim", O_RDONLY);
            CHECK(alias >= 0 && victim >= 0);
            CHECK(fsync(alias) == 0 && fsync(victim) == 0);
            struct timespec source_old[4], victim_old[4];
            times("primary", source_old);
            times("victim", victim_old);
            CHECK(nanosleep(&(struct timespec){0, 25000000}, NULL) == 0);
            CHECK(rename("moving/alias", "moving/replaced") == 0);
            times("primary", got);
            CHECK(got[2].tv_sec != source_old[2].tv_sec || got[2].tv_nsec != source_old[2].tv_nsec);
            times("victim", got);
            CHECK(got[2].tv_sec != victim_old[2].tv_sec || got[2].tv_nsec != victim_old[2].tv_nsec);
            CHECK(fsync(alias) == 0 && fsync(victim) == 0);
            CHECK(close(alias) == 0 && close(victim) == 0);
            CHECK(mkdir("restored", 0700) == 0);
            create_file("restored/child");
            CHECK(utimensat(AT_FDCWD, "restored", stamp, 0) == 0);
            CHECK(chmod("restored", 0750) == 0);
            int dir = open("restored", O_RDONLY | O_DIRECTORY);
            CHECK(dir >= 0 && fsync(dir) == 0 && close(dir) == 0);
        }
        times("restored", got);
        same("restored", "atime", got[0], stamp[0]);
        same("restored", "mtime", got[1], stamp[1]);
        ledger(f, "restored", writing);
        ledger(f, "primary", writing);
        ledger(f, "victim", writing);
        struct stat primary, replaced, victim;
        CHECK(stat("primary", &primary) == 0 && stat("moving/replaced", &replaced) == 0);
        CHECK(stat("victim", &victim) == 0 && victim.st_nlink == 1);
        CHECK(primary.st_ino == replaced.st_ino && primary.st_nlink == 2);
    }
    CHECK(fclose(f) == 0);
    printf("%s %s passed\n", argv[1], argv[3]);
    return 0;
}
