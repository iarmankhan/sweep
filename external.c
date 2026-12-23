// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <sys/mount.h>
#include <DiskArbitration/DiskArbitration.h>
#else
#define _XOPEN_SOURCE 700
#endif
#include <dirent.h>
#include <errno.h>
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

#ifdef __APPLE__
// A disk image can be local, non-internal and mounted from /dev/disk*.
// Require a known hardware transport, never a network or virtual protocol.
static int physical_bus(CFStringRef bus) {
    if (!bus || CFGetTypeID(bus) != CFStringGetTypeID()) return 0;
    const CFStringRef allowed[] = {
        CFSTR("USB"), CFSTR("Thunderbolt"), CFSTR("FireWire"), CFSTR("Secure Digital"),
        CFSTR("SD"), CFSTR("PCI-Express"), CFSTR("SATA"), CFSTR("SAS"), CFSTR("ATA")
    };
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++)
        if (CFStringCompare(bus, allowed[i], kCFCompareCaseInsensitive) == kCFCompareEqualTo) return 1;
    return 0;
}
#endif

static int inspect_external(uint64_t dir, uint8_t *uuid) {
#ifdef __APPLE__
    int fd = dirfd((DIR *)(uintptr_t)dir);
    struct statfs fs;
    struct stat root, opened;
    if (fstatfs(fd, &fs) || !(fs.f_flags & MNT_LOCAL) || (fs.f_flags & MNT_ROOTFS) ||
        strncmp(fs.f_mntonname, "/Volumes/", 9) || strchr(fs.f_mntonname + 9, '/') ||
        strncmp(fs.f_mntfromname, "/dev/disk", 9) || fstat(fd, &opened) ||
        lstat(fs.f_mntonname, &root) || root.st_dev != opened.st_dev ||
        root.st_ino != opened.st_ino || !S_ISDIR(root.st_mode)) return 0;

    // A UUID authorizes a reversible move only on a writable volume
    // with ownership enabled. Discovery may still inspect read-only disks.
    if (uuid && (!geteuid() || geteuid() != getuid() ||
                 (fs.f_flags & (MNT_RDONLY | MNT_IGNORE_OWNERSHIP)))) return 0;

    // A secondary internal disk can also mount directly under /Volumes.
    // Ask Disk Arbitration for typed hardware properties of this device.
    DASessionRef session = DASessionCreate(NULL);
    if (!session) return 0;
    DADiskRef disk = DADiskCreateFromBSDName(NULL, session, fs.f_mntfromname + 5);
    CFDictionaryRef props = disk ? DADiskCopyDescription(disk) : NULL;
    int external = 0;
    if (props) {
        CFTypeRef internal = CFDictionaryGetValue(props, kDADiskDescriptionDeviceInternalKey);
        CFStringRef bus = CFDictionaryGetValue(props, kDADiskDescriptionDeviceProtocolKey);
        const char *bsd = DADiskGetBSDName(disk);
        external = bsd && !strcmp(bsd, fs.f_mntfromname + 5) &&
            internal == kCFBooleanFalse && physical_bus(bus);
        if (external && uuid) {
            CFUUIDRef id = CFDictionaryGetValue(props, kDADiskDescriptionVolumeUUIDKey);
            external = 0;
            if (id && CFGetTypeID(id) == CFUUIDGetTypeID()) {
                CFUUIDBytes raw = CFUUIDGetUUIDBytes(id);
                const uint8_t *bytes = (const uint8_t *)&raw;
                static const char digits[] = "0123456789abcdef";
                for (int i = 0; i < 16; ++i) {
                    uuid[2*i] = digits[bytes[i] >> 4];
                    uuid[2*i+1] = digits[bytes[i] & 15];
                    if (bytes[i]) external = 1;
                }
            }
        }
        CFRelease(props);
    }
    if (disk) CFRelease(disk);
    CFRelease(session);
    return external;
#else
    (void)dir;
    (void)uuid;
    return 0;
#endif
}

int32_t sweep_external_mounted(uint64_t dir) {
    return inspect_external(dir, NULL);
}

int32_t sweep_external_uuid(uint64_t dir, uint8_t *out, size_t cap) {
    return cap == 32 && inspect_external(dir, out);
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

// Resolve only for exclusion. A missing tool directory still has its lexical
// protection. Resolve its nearest existing ancestor to cover symlinked parents.
int64_t sweep_external_canonical(const uint8_t *input, size_t n, uint8_t *out, size_t cap) {
    char path[PATH_MAX], resolved[PATH_MAX];
    if (!n || n >= sizeof path || input[0] != '/' || memchr(input, 0, n)) return -1;
    memcpy(path, input, n);
    path[n] = 0;
    size_t end = n;
    while (!realpath(path, resolved)) {
        if (errno != ENOENT || end <= 1) return -1;
        // A dangling alias has no reliable physical prefix to protect.
        struct stat st;
        if (!lstat(path, &st) || errno != ENOENT) return -1;
        while (end > 1 && path[--end] != '/') {}
        path[end] = 0;
    }
    size_t len = strlen(resolved);
    if (len == 1 && end < n && input[end] == '/') len = 0;
    if (len + n - end > cap) return -1;
    memcpy(out, resolved, len);
    memcpy(out + len, input + end, n - end);
    return (int64_t)(len + n - end);
}
