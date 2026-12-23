// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <sys/mount.h>
#else
#define _XOPEN_SOURCE 700
#endif
#include <dirent.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

uint64_t sweep_external_device(uint64_t dir) {
    struct stat s;
    if (fstat(dirfd((DIR *)(uintptr_t)dir), &s)) return 0;
    return (uint64_t)s.st_dev;
}

int32_t sweep_external_mounted(uint64_t dir) {
#ifdef __APPLE__
    struct statfs fs;
    if (fstatfs(dirfd((DIR *)(uintptr_t)dir), &fs)) return 0;
    return (fs.f_flags & MNT_LOCAL) && !(fs.f_flags & MNT_ROOTFS) &&
        !strncmp(fs.f_mntonname, "/Volumes/", 9) && !strchr(fs.f_mntonname + 9, '/');
#else
    (void)dir;
    return 0;
#endif
}

// Only the test harness may resolve an alias for its synthetic /Volumes.
// The returned path is reopened component by component with O_NOFOLLOW.
int64_t sweep_external_fixture_root(const uint8_t *home, size_t hlen,
                                    const uint8_t *root, size_t rlen,
                                    uint8_t *out, size_t cap) {
    char h[PATH_MAX], r[PATH_MAX], base[PATH_MAX], path[PATH_MAX];
    if (!hlen || !rlen || hlen >= sizeof h || rlen >= sizeof r ||
        memchr(home, 0, hlen) || memchr(root, 0, rlen)) return -1;
    memcpy(h, home, hlen);
    memcpy(r, root, rlen);
    h[hlen] = r[rlen] = 0;
    if (!realpath(h, base) || !realpath(r, path)) return -1;
    size_t n = strlen(base), len = strlen(path);
    if (len <= n || len > cap || strncmp(path, base, n) || path[n] != '/') return -1;
    memcpy(out, path, len);
    return (int64_t)len;
}

int32_t sweep_external_local(uint64_t dir) {
#ifdef __APPLE__
    struct statfs fs;
    return !fstatfs(dirfd((DIR *)(uintptr_t)dir), &fs) && (fs.f_flags & MNT_LOCAL);
#else
    (void)dir;
    return 1;
#endif
}
