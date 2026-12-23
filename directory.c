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
#include <CoreFoundation/CoreFoundation.h>
#include <pwd.h>

// Extended attributes are returned in forkattr order, with 4-byte alignment.
// Check the file ID as well so a concurrent replacement cannot supply a clone
// identity for the stat result of a different file.
static uint64_t shared_clone(int parent, const char *name, const struct stat *st, uint64_t *total) {
    struct attrlist attrs = {
        .bitmapcount = ATTR_BIT_MAP_COUNT,
        .commonattr = ATTR_CMN_FILEID,
        .forkattr = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS,
    };
    if (total) {
        // Only the 11-field analyzer asks for the logical size of all forks.
        // Optional fields pack consecutively in the order reported by the mask.
        struct {
            uint32_t length;
            attribute_set_t returned;
            uint64_t file_id, values[3];
        } sizes = {0};
        struct attrlist query = attrs;
        query.commonattr |= ATTR_CMN_RETURNED_ATTRS;
        query.fileattr = ATTR_FILE_TOTALSIZE;
        if (!getattrlistat(parent, name, &query, &sizes, sizeof sizes,
                           FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED)) {
            attribute_set_t got = sizes.returned;
            size_t fixed = sizeof sizes - sizeof sizes.values;
            if (sizes.length < fixed || sizes.length > sizeof sizes ||
                (got.commonattr & ~ATTR_CMN_RETURNED_ATTRS) != ATTR_CMN_FILEID ||
                got.dirattr || got.volattr || (got.fileattr & ~ATTR_FILE_TOTALSIZE) ||
                sizes.file_id != st->st_ino) return 0;
            size_t first = got.fileattr ? 1 : 0;
            if (first && sizes.length >= fixed + 8 && sizes.values[0] >= *total &&
                sizes.values[0] <= INT64_MAX) *total = sizes.values[0];
            if (got.forkattr == attrs.forkattr && sizes.length == fixed + (first + 2) * 8 &&
                (sizes.values[first + 1] & EF_SHARES_ALL_BLOCKS)) return sizes.values[first];
            return 0;
        }
        // A filesystem rejecting the extra request may still support the
        // original clone-only query. Keep the stat size in that case.
        if (!*total || st->st_blocks <= 0) return 0;
    }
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
static uint64_t open_directory(uint64_t parent, const uint8_t *path, size_t len, int *placeholder, int readable) {
#ifndef __APPLE__
    (void)placeholder;
#endif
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
            if (!rc && placeholder) *placeholder = 1;
            int error = rc ? errno : EAGAIN;
            if (owned) close(fd);
            errno = error;
            return 0;
        }
#endif
        // Preflight each optional container component before opening it.
        // Never follow a symlink during either the access check or open.
        if (readable && faccessat(fd, component, R_OK | X_OK, AT_SYMLINK_NOFOLLOW)) {
            int error = errno;
            if (owned) close(fd);
            errno = error;
            return 0;
        }
        int next = openat(fd, component, flags);
        int error = errno;
        if (owned) close(fd);
        if (next < 0) { errno = error; return 0; }
        fd = next;
        owned = 1;
    }
    if (!owned) return 0;
    DIR *dir = fdopendir(fd);
    if (!dir) {
        int error = errno;
        close(fd);
        errno = error;
    }
    return (uintptr_t)dir;
}

uint64_t sweep_open(uint64_t parent, const uint8_t *path, size_t len) {
    return open_directory(parent, path, len, NULL, 0);
}

uint64_t sweep_open_readable(uint64_t parent, const uint8_t *path, size_t len) {
    return open_directory(parent, path, len, NULL, 1);
}

static int denied(void) { return errno == EACCES || errno == EPERM; }

// Missing optional roots, inaccessible folders and evicted placeholders
// cannot supply candidates. Preserve other errors, including lost children.
int32_t sweep_installer_open(uint64_t parent, const uint8_t *path, size_t len,
                             uint64_t *out, size_t count) {
    if (count != 1) return -1;
    int placeholder = 0;
    errno = 0;
    out[0] = open_directory(parent, path, len, &placeholder, 0);
    if (out[0]) return 1;
    if (placeholder || denied() || (!parent && errno == ENOENT)) return 0;
    return -1;
}

void sweep_close(uint64_t dir) {
    closedir((DIR *)(uintptr_t)dir);
}

static void entry_metadata(int fd, const char *s, const struct stat *st, uint64_t *meta, size_t count) {
#ifndef __APPLE__
    (void)fd;
    (void)s;
#endif
    if (count >= 3) meta[2] = inactive(st->st_mtime);
    if (count >= 4) meta[3] = st->st_mtime > 0 && time(NULL) - st->st_mtime >= 2592000;
    if (count >= 5) meta[4] = st->st_atime > 0 ? (uint64_t)st->st_atime : 0;
    if (count >= 6) meta[5] = st->st_blocks > 0 ? (uint64_t)st->st_blocks * 512 : 0;
    if (count >= 7) meta[6] = st->st_nlink;
    if (count >= 8) meta[7] = st->st_ino;
    if (count >= 9) meta[8] = st->st_dev;
    meta[0] = S_ISREG(st->st_mode) ? 1 : S_ISDIR(st->st_mode) ? 2 : 0;
    meta[1] = S_ISREG(st->st_mode) && st->st_size > 0 ? (uint64_t)st->st_size : 0;
    if (count == 11 || count == 16) {
        meta[10] = 0;
        if (S_ISLNK(st->st_mode)) {
            meta[0] = 3;
            meta[1] = st->st_size > 0 ? (uint64_t)st->st_size : 0;
        }
        if (count == 11) meta[9] = meta[1];
#ifdef __APPLE__
        if (meta[0] == 1 && (count == 11 || (meta[1] && meta[5])))
            meta[10] = shared_clone(fd, s, st, count == 11 ? &meta[9] : NULL);
#endif
    }
}

#ifdef __APPLE__
// A bulk record may omit individual attributes. Resolve just this name
// without advancing (or switching) the directory stream.
int sweep_analysis_stat(int fd, const char *name, uint64_t *meta) {
    struct stat st;
    if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW)) return 0;
    entry_metadata(fd, name, &st, meta, 11);
    return 1;
}
#endif

// Return name length, zero on end, -1 to skip a failed entry or -2 to stop.
// Only detailed analysis requests eleven slots. All other callers continue to
// see links as type 0, including the code that selects cleanup candidates.
int64_t sweep_next(uint64_t dir, uint8_t *name, size_t cap, uint64_t *meta, size_t count) {
    DIR *stream = (DIR *)(uintptr_t)dir;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (!entry) {
            if (count == 14 && denied()) return -3;
            return errno ? -2 : 0;
        }
        const char *s = entry->d_name;
        if (!strcmp(s, ".") || !strcmp(s, "..")) continue;
        size_t n = strlen(s);
        if (n > cap || count < 2) return -1;
        struct stat st;
        int fd = dirfd(stream);
        if (fstatat(fd, s, &st, AT_SYMLINK_NOFOLLOW))
            return count == 14 && denied() ? -4 : -1;
        memcpy(name, s, n);
        entry_metadata(fd, s, &st, meta, count);
        // System cache inventory needs per-family retention in seconds.
        // Unknown and future timestamps cannot establish inactivity.
        if (count == 13) {
            time_t now = time(NULL);
            meta[9] = st.st_mtime > 0 && st.st_mtime < now ? (uint64_t)(now - st.st_mtime) : 0;
        }
        // Bind installer selections to the scanned file, including edits that
        // leave its length unchanged. Never open a cloud placeholder.
        if (count == 14 || count == 15) {
            // External staging moves every descendant. Never silently omit
            // a cloud placeholder from its manifest or open it to recurse.
            int local = 1;
#ifdef __APPLE__
            local = !(st.st_flags & SF_DATALESS);
            if (!local && count == 14) continue;
            struct timespec m = st.st_mtimespec, c = st.st_ctimespec;
#else
            struct timespec m = st.st_mtim, c = st.st_ctim;
#endif
            meta[9] = m.tv_sec; meta[10] = m.tv_nsec;
            meta[11] = c.tv_sec; meta[12] = c.tv_nsec;
            int owned = st.st_uid == geteuid() && !(st.st_mode & 07022);
            meta[13] = owned && st.st_nlink == 1;
            if (count == 15) {
                meta[13] = owned && (S_ISDIR(st.st_mode) || (S_ISREG(st.st_mode) && st.st_nlink == 1));
                meta[14] = local;
            }
        }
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
        if (count == 16) {
            // Bind a browser action to the original direct child, without
            // replacing the allocated-byte or clone fields used for display.
#ifdef __APPLE__
            struct timespec m = st.st_mtimespec, c = st.st_ctimespec;
            int local = !(st.st_flags & (SF_DATALESS | UF_IMMUTABLE | SF_IMMUTABLE | UF_APPEND | SF_APPEND));
#else
            struct timespec m = st.st_mtim, c = st.st_ctim;
            int local = 1;
#endif
            meta[11] = m.tv_sec; meta[12] = m.tv_nsec;
            meta[13] = c.tv_sec; meta[14] = c.tv_nsec;
            meta[15] = local && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
                !(st.st_mode & 07133) && st.st_nlink == 1;
        }
        return (int64_t)n;
    }
}

// Read-only stale job hints. Inaccessible paths and links are inconclusive.
int32_t sweep_login_target(const uint8_t *parent, size_t len, const uint8_t *s, size_t n) {
    if (!n || n > NAME_MAX || memchr(s, '/', n) || memchr(s, 0, n)) return 0;
    errno = 0;
    uint64_t dir = sweep_open(0, parent, len);
    if (!dir) return errno == ENOENT;
    char name[NAME_MAX + 1];
    memcpy(name, s, n);
    name[n] = 0;
    struct stat st;
    int result = 0;
    if (fstatat(dirfd((DIR *)(uintptr_t)dir), name, &st, AT_SYMLINK_NOFOLLOW))
        result = errno == ENOENT;
    else if (!S_ISLNK(st.st_mode) && (!S_ISREG(st.st_mode) || !(st.st_mode & 0111)))
        result = 2;
    sweep_close(dir);
    return result;
}

// Missing (-2) and unverified (-1) are distinct schedule inputs.
int64_t sweep_audit_log_age(uint64_t dir, const uint8_t *s, size_t n) {
    if (!n || n > NAME_MAX || memchr(s, '/', n) || memchr(s, 0, n)) return -1;
    char name[NAME_MAX + 1];
    memcpy(name, s, n);
    name[n] = 0;
    struct stat st;
    if (fstatat(dirfd((DIR *)(uintptr_t)dir), name, &st, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? -2 : -1;
    time_t now = time(NULL);
    if (!S_ISREG(st.st_mode) || st.st_mtime <= 0 || now < st.st_mtime) return -1;
    return now - st.st_mtime;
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

// Diagnose explicit refusals on the opened folder without writing a probe.
// Other failures (in particular ENOSPC) are not evidence of a denied write.
int32_t sweep_audit_write_refusal(uint64_t dir) {
    if (!faccessat(dirfd((DIR *)(uintptr_t)dir), ".", W_OK | X_OK, 0)) return 0;
    switch (errno) {
        case EACCES: return 1;
        case EPERM: return 2;
        case EROFS: return 3;
        default: return 0;
    }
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

int32_t sweep_directory_identity(uint64_t dir, uint64_t *out, size_t count) {
    struct stat st;
    if (count != 2 || fstat(dirfd((DIR *)(uintptr_t)dir), &st)) return 0;
    out[0] = st.st_dev;
    out[1] = st.st_ino;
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

// Match time.Now().AddDate(0, 0, -90) in Mole's Old Downloads insight.
// Re-resolve DST for the earlier local date, retaining subsecond precision.
uint64_t sweep_download_cutoff(void) {
    struct timespec now;
    struct tm local;
    if (clock_gettime(CLOCK_REALTIME, &now) || !localtime_r(&now.tv_sec, &local)) return 0;
    local.tm_mday -= 90;
    local.tm_isdst = -1;
    time_t cutoff = mktime(&local);
    if (cutoff <= 0 || (uint64_t)cutoff > (UINT64_MAX - now.tv_nsec) / 1000000000) return 0;
    return (uint64_t)cutoff * 1000000000 + now.tv_nsec;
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

// A downloaded iCloud file no longer has SF_DATALESS. A Trash move
// can still propagate to other devices, including from Desktop/Documents.
int32_t sweep_installer_local(const uint8_t *path, size_t length) {
    if (!length || length >= PATH_MAX || path[0] != '/' || memchr(path, 0, length)) return 0;
#ifdef __APPLE__
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, path, (CFIndex)length, false);
    if (!url) return 0;
    CFBooleanRef synced = NULL;
    // The local filesystem can return success with no value. A failed
    // lookup or a positive iCloud flag still excludes the file.
    int local = CFURLCopyResourcePropertyForKey(url, kCFURLIsUbiquitousItemKey, &synced, NULL)
                && (!synced || synced == kCFBooleanFalse);
    if (synced) CFRelease(synced);
    CFRelease(url);
    return local;
#else
    return 1;
#endif
}
