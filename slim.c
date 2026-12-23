// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Read headers from the same file descriptor even if a bundle is updated.
int32_t sweep_slim_open(uint64_t dir, const uint8_t *name, size_t len) {
    if (!len || len > NAME_MAX || memchr(name, '/', len) || memchr(name, 0, len)) return -1;
    char component[NAME_MAX + 1];
    memcpy(component, name, len);
    component[len] = 0;
    int fd = openat(dirfd((DIR *)(uintptr_t)dir), component,
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    return fd;
}

int64_t sweep_slim_read(int32_t fd, uint64_t offset, uint8_t *buf, size_t cap) {
    if (offset > INT64_MAX || cap > INT64_MAX - offset) return -1;
    size_t used = 0;
    while (used < cap) {
        ssize_t n = pread(fd, buf + used, cap - used, (off_t)(offset + used));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (!n) break;
        used += n;
    }
    return (int64_t)used;
}

void sweep_slim_close(int32_t fd) {
    close(fd);
}

int64_t sweep_slim_size(int32_t fd) {
    struct stat st;
    return fstat(fd, &st) ? -1 : st.st_size;
}
