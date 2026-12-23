// SPDX-License-Identifier: GPL-3.0-only
// POSIX adapter. Keep DIR, dirent and stat layouts in the system headers.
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

// Open each component relative to a pinned directory, even for the initial
// user-supplied path. O_NOFOLLOW alone does not protect intermediate links.
uint64_t sweep_open(uint64_t parent, const uint8_t *path, size_t len) {
    if (!len || (parent && path[0] == '/')) return 0;
    const int flags = O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW;
    int fd = parent ? dirfd((DIR *)(uintptr_t)parent) : AT_FDCWD;
    int owned = 0;
    if (path[0] == '/') {
        fd = open("/", flags);
        if (fd < 0) return 0;
        owned = 1;
    }
    for (size_t i = 0; i < len;) {
        if (path[i] == '/') {
            i++;
            continue;
        }
        size_t start = i;
        while (i < len && path[i] != '/') i++;
        size_t n = i - start;
        if (n > NAME_MAX) {
            if (owned) close(fd);
            return 0;
        }
        char component[NAME_MAX + 1];
        memcpy(component, path + start, n);
        component[n] = 0;
        int next = openat(fd, component, flags);
        if (owned) close(fd);
        if (next < 0) return 0;
        fd = next;
        owned = 1;
    }
    if (!owned) return 0;
    DIR *dir = fdopendir(fd);
    if (!dir) close(fd);
    return (uintptr_t)dir;
}

void sweep_close(uint64_t dir) {
    closedir((DIR *)(uintptr_t)dir);
}

// Return name length, zero on end, -1 to skip a failed entry or -2 to stop.
// Metadata slots hold entry type (1 file, 2 directory, 0 other) and logical bytes.
int64_t sweep_next(uint64_t dir, uint8_t *name, size_t cap, uint64_t *meta, size_t count) {
    DIR *stream = (DIR *)(uintptr_t)dir;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (!entry) return errno ? -2 : 0;
        const char *s = entry->d_name;
        if (!strcmp(s, ".") || !strcmp(s, "..")) continue;
        size_t n = strlen(s);
        if (n > cap || count < 2) return -1;
        struct stat st;
        if (fstatat(dirfd(stream), s, &st, AT_SYMLINK_NOFOLLOW)) return -1;
        memcpy(name, s, n);
        meta[0] = S_ISREG(st.st_mode) ? 1 : S_ISDIR(st.st_mode) ? 2 : 0;
        meta[1] = S_ISREG(st.st_mode) && st.st_size > 0 ? (uint64_t)st.st_size : 0;
        return (int64_t)n;
    }
}

int32_t sweep_file(uint64_t dir, const uint8_t *s, size_t n) {
    char name[NAME_MAX + 1];
    if (!n || n > NAME_MAX || memchr(s, '/', n)) return 0;
    memcpy(name, s, n);
    name[n] = 0;
    struct stat st;
    int fd = dirfd((DIR *)(uintptr_t)dir);
    if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? 0 : -errno;
    if (!S_ISREG(st.st_mode)) return 0;
    if (faccessat(fd, name, R_OK, AT_SYMLINK_NOFOLLOW)) return -errno;
    return 1;
}

#include <sys/statvfs.h>

int32_t sweep_space(uint64_t dir, uint64_t *sizes, size_t count) {
    struct statvfs v;
    if (count < 2 || fstatvfs(dirfd((DIR *)(uintptr_t)dir), &v)) return -1;
    sizes[0] = (uint64_t)v.f_blocks * v.f_frsize;
    sizes[1] = (uint64_t)v.f_bavail * v.f_frsize;
    return 0;
}
