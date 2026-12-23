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

static int app_leaf(char out[NAME_MAX + 1], const uint8_t *name, size_t n) {
    if (!n || n > NAME_MAX || memchr(name, '/', n) || memchr(name, 0, n)) return 0;
    memcpy(out, name, n);
    out[n] = 0;
    return strcmp(out, ".") && strcmp(out, "..");
}

// The caller pins Contents with Directory.open. Reject pipes, symlinks,
// oversized plists and short reads without interpreting partial data.
int64_t sweep_app_info(uint64_t dir, uint8_t *out, size_t cap) {
    int fd = openat(dirfd((DIR *)(uintptr_t)dir), "Info.plist",
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    struct stat st;
    size_t used = 0;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && (uint64_t)st.st_size <= cap) {
        while (used < (size_t)st.st_size) {
            ssize_t n = read(fd, out + used, st.st_size - used);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { used = 0; break; }
            used += n;
        }
    }
    close(fd);
    return (int64_t)used;
}

int32_t sweep_app_entry(uint64_t dir, const uint8_t *name, size_t n, uint64_t *meta, size_t count) {
    char leaf[NAME_MAX + 1];
    struct stat st;
    if (count < 3 || !app_leaf(leaf, name, n)) return 0;
    if (fstatat(dirfd((DIR *)(uintptr_t)dir), leaf, &st, AT_SYMLINK_NOFOLLOW)) return 0;
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return 0;
    meta[0] = st.st_dev;
    meta[1] = st.st_ino;
    meta[2] = st.st_size > 0 ? st.st_size : 0;
    return S_ISDIR(st.st_mode) ? 2 : 1;
}

// A cask receipt is evidence only when its link points to the exact app path.
// Never open a target obtained from the symlink.
int64_t sweep_app_link(uint64_t dir, const uint8_t *name, size_t n, uint8_t *buf, size_t cap) {
    char leaf[NAME_MAX + 1];
    if (!app_leaf(leaf, name, n)) return 0;
    ssize_t len = readlinkat(dirfd((DIR *)(uintptr_t)dir), leaf, (char *)buf, cap);
    return len > 0 && (size_t)len < cap ? len : 0;
}

#ifdef __APPLE__
#include <CoreServices/CoreServices.h>
#endif

// Check registered applications too, including bundles outside /Applications.
// A missing registration is expected for a newly copied or synthetic app.
int32_t sweep_app_unique(const uint8_t *path, size_t n, const uint8_t *id, size_t len) {
#ifdef __APPLE__
    char selected[PATH_MAX];
    if (!n || n >= sizeof selected || !len || len > 255 || memchr(path, 0, n)) return 0;
    memcpy(selected, path, n);
    selected[n] = 0;
    struct stat expected;
    if (lstat(selected, &expected) || !S_ISDIR(expected.st_mode)) return 0;
    CFStringRef key = CFStringCreateWithBytes(NULL, id, len, kCFStringEncodingUTF8, false);
    if (!key) return 0;
    CFErrorRef error = NULL;
    CFArrayRef apps = LSCopyApplicationURLsForBundleIdentifier(key, &error);
    CFRelease(key);
    int ok = apps != NULL || (error && CFErrorGetCode(error) == kLSApplicationNotFoundErr);
    if (error) CFRelease(error);
    if (apps) {
        for (CFIndex i = 0; i < CFArrayGetCount(apps); i++) {
            CFURLRef url = CFArrayGetValueAtIndex(apps, i);
            uint8_t resolved[PATH_MAX];
            struct stat other;
            if (!CFURLGetFileSystemRepresentation(url, true, resolved, sizeof resolved) ||
                stat((const char *)resolved, &other) ||
                other.st_dev != expected.st_dev || other.st_ino != expected.st_ino) {
                ok = 0;
                break;
            }
        }
        CFRelease(apps);
    }
    return ok;
#else
    (void)path; (void)n; (void)id; (void)len;
    return 0;
#endif
}
