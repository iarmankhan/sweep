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
#include <time.h>

#ifdef __APPLE__
#include <sys/attr.h>
#include <pwd.h>

// Extended attributes are returned in forkattr order, with 4-byte alignment.
// Check the file ID as well so a concurrent replacement cannot supply a clone
// identity for the stat result of a different file.
static uint64_t shared_clone(int parent, const char *name, const struct stat *st) {
    struct attrlist attrs = {
        .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_FILEID,
        .forkattr = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS,
    };
    struct __attribute__((packed, aligned(4))) {
        uint32_t length;
        uint64_t file_id, clone_id, flags;
    } result = {0};
    if (getattrlistat(parent, name, &attrs, &result, sizeof result,
                      FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED) ||
        result.length != sizeof result || result.file_id != st->st_ino ||
        !(result.flags & EF_SHARES_ALL_BLOCKS)) return 0;
    return result.clone_id;
}
#endif

// Do not expand a synthetic HOME scan to the host's system directories.
int32_t sweep_login_home(const uint8_t *home, size_t len) {
#ifdef __APPLE__
    uid_t uid = getuid();
    if (!uid || uid != geteuid() || len <= 1 || home[0] != '/') return 0;
    struct passwd *account = getpwuid(uid);
    return account && account->pw_dir && strlen(account->pw_dir) == len &&
           !memcmp(home, account->pw_dir, len);
#else
    (void)home;
    (void)len;
    return 0;
#endif
}

static int inactive(time_t modified) {
    time_t now = time(NULL);
    return modified > 0 && now > 604800 && modified <= now - 604800;
}

int32_t sweep_inactive(uint64_t dir) {
    struct stat st;
    return fstat(dirfd((DIR *)(uintptr_t)dir), &st) == 0 && inactive(st.st_mtime);
}

// Open each component relative to a pinned directory, even for the initial
// user-supplied path. O_NOFOLLOW alone does not protect intermediate links.
uint64_t sweep_open(uint64_t parent, const uint8_t *path, size_t len) {
    if (!len || (parent && path[0] == '/')) return 0;
    const int flags = O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW;
    int fd = parent ? dirfd((DIR *)(uintptr_t)parent) : AT_FDCWD;
    int owned = 0;
    if (path[0] == '/') {
        const char *root = "/";
#ifdef __APPLE__
        // Resolve only the fixed macOS system aliases. Pin every component below.
        if (len >= 4 && (len == 4 || path[4] == '/') &&
            (!memcmp(path, "/var", 4) || !memcmp(path, "/tmp", 4) || !memcmp(path, "/etc", 4)))
            root = "/private";
#endif
        fd = open(root, flags);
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
#ifdef __APPLE__
        // Opening an evicted folder can cause File Provider to download it.
        struct stat st;
        int rc = fstatat(fd, component, &st, AT_SYMLINK_NOFOLLOW);
        if (rc || (st.st_flags & SF_DATALESS)) {
            int error = rc ? errno : EAGAIN;
            if (owned) close(fd);
            errno = error;
            return 0;
        }
#endif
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
// Only detailed analysis requests eleven slots. All other callers continue to
// see links as type 0, including the code that selects cleanup candidates.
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
        if (count >= 3) meta[2] = inactive(st.st_mtime);
        if (count >= 4) meta[3] = st.st_mtime > 0 && time(NULL) - st.st_mtime >= 2592000;
        if (count >= 5) meta[4] = st.st_atime > 0 ? (uint64_t)st.st_atime : 0;
        if (count >= 6) meta[5] = st.st_blocks > 0 ? (uint64_t)st.st_blocks * 512 : 0;
        if (count >= 7) meta[6] = st.st_nlink;
        if (count >= 8) meta[7] = st.st_ino;
        if (count >= 9) meta[8] = st.st_dev;
        meta[0] = S_ISREG(st.st_mode) ? 1 : S_ISDIR(st.st_mode) ? 2 : 0;
        meta[1] = S_ISREG(st.st_mode) && st.st_size > 0 ? (uint64_t)st.st_size : 0;
        if (count == 10) meta[9] = st.st_uid == geteuid() && !(st.st_mode & 07022) &&
            (S_ISDIR(st.st_mode) || (S_ISREG(st.st_mode) && st.st_nlink == 1));
        // Preserve subsecond precision when comparing installed packages
        // with their manager's install record. Unknown times fail closed.
        if (count == 12) {
#ifdef __APPLE__
            struct timespec t = st.st_mtimespec;
#else
            struct timespec t = st.st_mtim;
#endif
            meta[11] = t.tv_sec < 0 || (uint64_t)t.tv_sec > (UINT64_MAX - t.tv_nsec) / 1000000000
                ? UINT64_MAX : (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
        }
        if (count == 11) {
            meta[10] = 0;
            if (S_ISLNK(st.st_mode)) {
                meta[0] = 3;
                meta[1] = st.st_size > 0 ? (uint64_t)st.st_size : 0;
            }
#ifdef __APPLE__
            if (meta[0] == 1 && meta[1] && meta[5])
                meta[10] = shared_clone(dirfd(stream), s, &st);
#endif
        }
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

int32_t sweep_terminal(void) {
    return isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
}

// Missing optional roots are normal. Never treat an unsafe or unreadable
// configured directory as an instruction to scan a wider parent.
int32_t sweep_probe(const uint8_t *path, size_t len) {
    errno = 0;
    uint64_t dir = sweep_open(0, path, len);
    if (!dir) return errno == ENOENT ? 0 : -1;
    sweep_close(dir);
    return 1;
}

uint64_t sweep_modified(uint64_t dir) {
    struct stat st;
    if (fstat(dirfd((DIR *)(uintptr_t)dir), &st)) return 0;
#ifdef __APPLE__
    struct timespec t = st.st_mtimespec;
#else
    struct timespec t = st.st_mtim;
#endif
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

uint64_t sweep_clock_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int32_t sweep_cwd_valid(void) {
    char cwd[PATH_MAX];
    return getcwd(cwd, sizeof cwd) != NULL || errno == ERANGE;
}

#ifdef __APPLE__
#include <ifaddrs.h>
#include <net/if.h>
#endif

// Avoid a global cache flush when a tunnel may manage DNS. Never elevate.
int32_t sweep_flush_allowed(void) {
#ifdef __APPLE__
    struct ifaddrs *interfaces;
    if (getifaddrs(&interfaces)) return 0;
    int allowed = 1;
    for (struct ifaddrs *it = interfaces; it; it = it->ifa_next) {
        if ((it->ifa_flags & IFF_UP) && (it->ifa_flags & IFF_POINTOPOINT)) {
            allowed = 0;
            break;
        }
    }
    freeifaddrs(interfaces);
    return allowed;
#else
    return 0;
#endif
}
