// SPDX-License-Identifier: MIT OR GPL-2.0-only
/* Compile with cc -O2. Pass the victim file from extent-release.py seed. */
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

enum { attributes = 137, rounds = 512 };

static int lookup(int fd, char names[][24], int iterations, int read_value)
{
    unsigned char data[5200];
    void *buffer = read_value ? data : NULL;
    size_t capacity = read_value ? sizeof(data) : 0;
    for (int round = 0; round < iterations; round++) {
        for (int index = 0; index < attributes; index++) {
            int key = (index * 47 + round) % attributes;
#ifdef __APPLE__
            ssize_t size = fgetxattr(fd, names[key], buffer, capacity, 0, 0);
#else
            ssize_t size = fgetxattr(fd, names[key], buffer, capacity);
#endif
            if (size != (key % 23 ? 96 + key % 11 : 5200) ||
                (read_value && (data[0] != key || data[size - 1] != key))) {
                fprintf(stderr, "%s returned %zd bytes\n", names[key], size);
                return -1;
            }
        }
    }
    return 0;
}

static uint64_t nanoseconds(const struct timespec *time)
{
    return (uint64_t)time->tv_sec * 1000000000 + time->tv_nsec;
}

int main(int argc, char **argv)
{
    char names[attributes][24];
    struct timespec start, end;
    if (argc != 3 || (strcmp(argv[2], "size") && strcmp(argv[2], "value"))) {
        fprintf(stderr, "usage: %s SEEDED_FILE size|value\n", argv[0]);
        return 2;
    }
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }
    for (int i = 0; i < attributes; i++)
        snprintf(names[i], sizeof(names[i]), "user.release%03d", i);
    int read_value = !strcmp(argv[2], "value");
    if (lookup(fd, names, 64, read_value) || clock_gettime(CLOCK_MONOTONIC, &start) ||
        lookup(fd, names, rounds, read_value) || clock_gettime(CLOCK_MONOTONIC, &end))
        return 1;
    printf("%u lookups %" PRIu64 " ns\n", attributes * rounds,
           nanoseconds(&end) - nanoseconds(&start));
    return close(fd) != 0;
}
