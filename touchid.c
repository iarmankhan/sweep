// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

int32_t sweep_pam_admin(void) {
#ifdef __APPLE__
    return getuid() == 0 && geteuid() == 0;
#else
    return 0;
#endif
}

// Refuse a changed policy, unsafe ownership or a file with nonstandard mode.
static int unchanged(int dir, const char *name, const uint8_t *expected, size_t len, int optional) {
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return optional && !len && errno == ENOENT;
    struct stat st;
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        st.st_nlink == 1 && ((st.st_mode & 07777) == 0444 || (st.st_mode & 07777) == 0644) &&
        st.st_size == (off_t)len;
    uint8_t buf[4096];
    while (ok && len) {
        ssize_t n = read(fd, buf, len > sizeof buf ? sizeof buf : len);
        if (n <= 0 || memcmp(buf, expected, n)) { ok = 0; break; }
        len -= n;
        expected += n;
    }
    close(fd);
    return ok;
}

static int install_local(int dir, const uint8_t *policy, size_t plen,
                         const uint8_t *old, size_t olen, const uint8_t *data, size_t size) {
    struct stat st;
    if (!size || size > 65536 || !plen || fstat(dir, &st) || st.st_uid != geteuid() ||
        (st.st_mode & 0022) || flock(dir, LOCK_EX | LOCK_NB)) return 0;
    char tmp[64];
    snprintf(tmp, sizeof tmp, ".sweep-local-%ld", (long)getpid());
    int fd = openat(dir, tmp, O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return 0;
    int ready = write(fd, data, size) == (ssize_t)size && !fchmod(fd, 0444) && !fsync(fd);
    if (!close(fd) && ready && unchanged(dir, "sudo", policy, plen, 0) &&
        unchanged(dir, "sudo_local", old, olen, 1) && !renameat(dir, tmp, dir, "sudo_local")) return 1;
    unlinkat(dir, tmp, 0);
    return 0;
}

// No environment variable or CLI argument can select a privileged destination.
int32_t sweep_pam_save(const uint8_t *policy, size_t plen, const uint8_t *old, size_t olen,
                       const uint8_t *data, size_t size) {
    if (!sweep_pam_admin()) return 0;
    int dir = open("/private/etc/pam.d", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return 0;
    int ok = install_local(dir, policy, plen, old, olen, data, size);
    close(dir);
    return ok;
}
