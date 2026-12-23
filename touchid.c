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
#ifdef __linux__
#include <sys/xattr.h>
#endif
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

// A replacement must not discard an ACL or inherit one from the directory.
// Production policies belong to root:wheel. The unprivileged fixture uses
// the test owner's primary group.
static int plain_metadata(int fd, struct stat *st) {
#ifdef __APPLE__
    filesec_t security = filesec_init();
    if (!security) return 0;
    int acl = 1;
    int ok = !fstatx_np(fd, st, security) &&
             !filesec_query_property(security, FILESEC_ACL, &acl) && !acl;
    filesec_free(security);
    if (!ok) return 0;
#elif defined(__linux__)
    if (fstat(fd, st) || fgetxattr(fd, "system.posix_acl_access", NULL, 0) >= 0 ||
        errno != ENODATA) return 0;
#else
    (void)fd;
    return 0;
#endif
    return st->st_uid == geteuid() && st->st_gid == (geteuid() ? getegid() : 0);
}

// Return the verified mode, defaulting to read-only for a new overlay.
static mode_t unchanged(int dir, const char *name, const uint8_t *expected, size_t len, int optional) {
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return optional && !len && errno == ENOENT ? 0444 : 0;
    struct stat st;
    int ok = plain_metadata(fd, &st) && S_ISREG(st.st_mode) &&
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
    return ok ? st.st_mode & 07777 : 0;
}

static int install_policy(int dir, const char *target, const uint8_t *policy, size_t plen,
                         const uint8_t *old, size_t olen, const uint8_t *data, size_t size) {
    struct stat st;
    if (!size || size > 65536 || !plen || !plain_metadata(dir, &st) || !S_ISDIR(st.st_mode) ||
        (st.st_mode & 0022) || flock(dir, LOCK_EX | LOCK_NB)) return 0;
    mode_t primary = unchanged(dir, "sudo", policy, plen, 0);
    mode_t local = unchanged(dir, "sudo_local", old, olen, 1);
    if (!primary || !local) return 0;
    mode_t mode = !strcmp(target, "sudo") ? primary : local;
    char tmp[64];
    snprintf(tmp, sizeof tmp, ".sweep-local-%ld", (long)getpid());
    int fd = openat(dir, tmp, O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return 0;
    int ready = plain_metadata(fd, &st) && write(fd, data, size) == (ssize_t)size &&
                !fchmod(fd, mode) && !fsync(fd);
    if (!close(fd) && ready && unchanged(dir, "sudo", policy, plen, 0) == primary &&
        unchanged(dir, "sudo_local", old, olen, 1) == local && !renameat(dir, tmp, dir, target)) return 1;
    unlinkat(dir, tmp, 0);
    return 0;
}

// Publish the local policy first. The original primary rule stays in
// effect until both files have been verified again under the same lock.
static int migrate_local(int dir, const uint8_t *policy, size_t plen, const uint8_t *old,
                         size_t olen, const uint8_t *local, size_t n, const uint8_t *main_text, size_t m) {
    if (!m || m >= plen || plen > 65536 || n > 65536) return 0;
    int changed = n != olen || (n && memcmp(local, old, n));
    if (changed && !install_policy(dir, "sudo_local", policy, plen, old, olen, local, n)) return 0;
    if (!install_policy(dir, "sudo", policy, plen, local, n, main_text, m)) return changed ? -1 : 0;
    return unchanged(dir, "sudo", main_text, m, 0) && unchanged(dir, "sudo_local", local, n, 1) ? 1 : -1;
}

int32_t sweep_pam_migrate(const uint8_t *policy, size_t plen, const uint8_t *old, size_t olen,
                          const uint8_t *local, size_t n, const uint8_t *main_text, size_t m) {
    if (!sweep_pam_admin()) return 0;
    int dir = open("/private/etc/pam.d", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return 0;
    int result = migrate_local(dir, policy, plen, old, olen, local, n, main_text, m);
    close(dir);
    return result;
}

// No environment variable or CLI argument can select a privileged destination.
int32_t sweep_pam_save(const uint8_t *policy, size_t plen, const uint8_t *old, size_t olen,
                       const uint8_t *data, size_t size) {
    if (!sweep_pam_admin()) return 0;
    int dir = open("/private/etc/pam.d", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return 0;
    int ok = install_policy(dir, "sudo_local", policy, plen, old, olen, data, size);
    close(dir);
    return ok;
}
