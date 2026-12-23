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
#ifdef __APPLE__
#include <dirent.h>
extern uint64_t sweep_open(uint64_t, const uint8_t *, size_t);

// Analyzer rows are per mount, unlike status which groups by physical disk.
// Do not probe a mount, wake a drive or contact a network share to list it.
static uint64_t overview_id(const struct statfs *fs) {
    const char *path = fs->f_mntonname;
    if (!(fs->f_flags & MNT_LOCAL) || (fs->f_flags & (MNT_RDONLY | MNT_DONTBROWSE)) ||
        !base_length(fs->f_mntfromname) || strncmp(path, "/Volumes/", 9) ||
        !path[9] || strchr(path + 9, '/') || !strcmp(path + 9, ".") || !strcmp(path + 9, "..")) return 0;
    uint64_t id;
    _Static_assert(sizeof fs->f_fsid == sizeof id, "unexpected fsid size");
    memcpy(&id, &fs->f_fsid, sizeof id);
    return id;
}

static struct statfs *overview_table(int *count) {
    int n = getfsstat(NULL, 0, MNT_NOWAIT);
    if (n <= 0 || n > 4096) return NULL;
    int capacity = n + 8;
    struct statfs *table = calloc(capacity, sizeof *table);
    if (!table) return NULL;
    n = getfsstat(table, capacity * sizeof *table, MNT_NOWAIT);
    if (n <= 0 || n >= capacity) { free(table); return NULL; }
    *count = n;
    return table;
}
#endif

int32_t sweep_volume_overview(uint64_t *ids, size_t count, uint8_t *names, size_t size) {
#ifdef __APPLE__
    int n = 0, used = 0;
    struct statfs *table = overview_table(&n);
    for (int i = 0; i < n && (size_t)used < count && (size_t)used < size / 1024; i++) {
        uint64_t id = overview_id(&table[i]);
        if (!id || strlcpy((char *)names + used * 1024, table[i].f_mntonname, 1024) >= 1024) continue;
        ids[used++] = id;
    }
    free(table);
    return used;
#else
    (void)ids; (void)count; (void)names; (void)size;
    return 0;
#endif
}

// Check the most specific cached mount before opening any component. Recheck
// the descriptor after the no-follow open in case the volume was replaced.
uint64_t sweep_volume_open(const uint8_t *path, size_t len, uint64_t id) {
#ifdef __APPLE__
    if (!id || len <= 9 || memcmp(path, "/Volumes/", 9) || memchr(path, 0, len)) return 0;
    int n = 0;
    struct statfs *table = overview_table(&n);
    size_t root = 0;
    uint64_t found = 0;
    for (int i = 0; i < n; i++) {
        const char *name = table[i].f_mntonname;
        size_t length = strlen(name);
        if (length <= root || length > len || (length < len && path[length] != '/') ||
            memcmp(path, name, length)) continue;
        root = length;
        found = overview_id(&table[i]);
    }
    free(table);
    if (found != id) return 0;
    DIR *dir = (DIR *)(uintptr_t)sweep_open(0, path, len);
    if (!dir) return 0;
    struct statfs fs;
    if (fstatfs(dirfd(dir), &fs) || overview_id(&fs) != id ||
        strlen(fs.f_mntonname) != root || memcmp(path, fs.f_mntonname, root)) {
        closedir(dir);
        return 0;
    }
    return (uintptr_t)dir;
#else
    (void)path; (void)len; (void)id;
    return 0;
#endif
}
