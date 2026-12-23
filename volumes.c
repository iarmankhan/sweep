// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <DiskArbitration/DiskArbitration.h>
#include <sys/mount.h>
#include <stdlib.h>
#include <string.h>
#endif
#include <stdint.h>
#include <stddef.h>

#ifdef __APPLE__
extern void sweep_smart_status(const char *, char *, size_t, uint64_t);

// Decimal disk number, with a suffix of zero or more numeric slices.
// Compare the whole disk identifier, so disk1 never matches disk10.
static size_t base_length(const char *device) {
    if (strncmp(device, "/dev/disk", 9)) return 0;
    size_t base = 9 + strspn(device + 9, "0123456789");
    if (base == 9) return 0;
    const char *p = device + base;
    while (*p) {
        if (*p++ != 's') return 0;
        size_t digits = strspn(p, "0123456789");
        if (!digits) return 0;
        p += digits;
    }
    return base;
}

static int external(DASessionRef *session, const struct statfs *fs) {
    // Match Mole's mount-prefix fallback when no device description exists.
    int result = !strncmp(fs->f_mntonname, "/Volumes/", 9);
    if (!*session) *session = DASessionCreate(NULL);
    DADiskRef disk = *session ? DADiskCreateFromBSDName(NULL, *session, fs->f_mntfromname + 5) : NULL;
    if (!disk) return result;
    CFDictionaryRef props = DADiskCopyDescription(disk);
    if (props) {
        CFTypeRef internal = CFDictionaryGetValue(props, kDADiskDescriptionDeviceInternalKey);
        if (internal == kCFBooleanTrue || internal == kCFBooleanFalse) result = internal == kCFBooleanFalse;
        CFRelease(props);
    }
    CFRelease(disk);
    return result;
}

// Reporting needs only the containing filesystem. The separate cleanup
// authorization still requires an exact external mount root and UUID.
int sweep_status_external(const struct statfs *fs) {
    if (!(fs->f_flags & MNT_LOCAL) || !base_length(fs->f_mntfromname)) return 0;
    DASessionRef session = NULL;
    int result = external(&session, fs);
    if (session) CFRelease(session);
    return result;
}
#endif

// MNT_NOWAIT returns cached kernel counters. Do not stat, open, or enumerate
// the contents of any mount, including unavailable network shares.
int32_t sweep_volume_list(const uint8_t *primary, size_t length, uint64_t *rows, size_t count, uint8_t *text, size_t size) {
#ifdef __APPLE__
    enum { LIMIT = 512, SLOTS = 32, STRIDE = 1152 };
    if (count < SLOTS * 3 || size < SLOTS * STRIDE) return -1;
    int mounts = getfsstat(NULL, 0, MNT_NOWAIT);
    if (mounts <= 0) return -1;
    int capacity = mounts < LIMIT - 8 ? mounts + 8 : LIMIT;
    struct statfs *list = calloc(capacity, sizeof *list);
    if (!list) return -1;
    int n = getfsstat(list, capacity * sizeof *list, MNT_NOWAIT);
    if (n <= 0) { free(list); return -1; }
    DASessionRef session = NULL;
    size_t bases[SLOTS];
    int used = 0;
    for (int i = 0; i < n && i < capacity && used < SLOTS; ++i) {
        const struct statfs *fs = list+i;
        if (!(fs->f_flags & MNT_LOCAL) || ((fs->f_flags & MNT_DONTBROWSE) && (fs->f_flags & MNT_RDONLY)) ||
            !strncmp(fs->f_mntonname, "/System/Volumes/", 16) ||
            !strncmp(fs->f_mntonname, "/private/", 9) || !strcmp(fs->f_mntonname, "/dev") ||
            !fs->f_bsize || fs->f_blocks > UINT64_MAX / fs->f_bsize ||
            fs->f_bavail > fs->f_blocks || fs->f_blocks * (uint64_t)fs->f_bsize < (1ULL << 30)) continue;
        size_t base = base_length(fs->f_mntfromname);
        if (!base || (base == length && !memcmp(primary, fs->f_mntfromname, base))) continue;
        int seen = 0;
        for (int j = 0; j < used; ++j) {
            if (bases[j] == base && !memcmp(text + j*STRIDE + 1024, fs->f_mntfromname, base)) {
                seen = 1;
                break;
            }
        }
        if (seen) continue;
        char *slot = (char *)text + used * STRIDE;
        if (strlcpy(slot, fs->f_mntonname, 1024) >= 1024 ||
            strlcpy(slot+1024, fs->f_mntfromname, 64) >= 64 ||
            strlcpy(slot+1088, fs->f_fstypename, 64) >= 64) continue;
        rows[3*used] = fs->f_blocks * (uint64_t)fs->f_bsize;
        rows[3*used+1] = fs->f_bavail * (uint64_t)fs->f_bsize;
        bases[used] = base;
        rows[3*used+2] = external(&session, fs);
        used++;
    }
    if (session) CFRelease(session);
    free(list);
    return used;
#else
    (void)primary; (void)length; (void)rows; (void)count; (void)text; (void)size;
    return 0;
#endif
}

// The existing probe accepts only a complete /dev/diskNsM device identifier.
void sweep_volume_smart(const uint8_t *name, size_t len, uint64_t deadline, uint8_t *out, size_t cap) {
#ifdef __APPLE__
    char source[64];
    if (!len || len >= sizeof source || cap < 64 || memchr(name, 0, len)) return;
    memcpy(source, name, len);
    source[len] = 0;
    sweep_smart_status(source, (char *)out, cap, deadline);
#else
    (void)name; (void)len; (void)deadline; (void)out; (void)cap;
#endif
}
