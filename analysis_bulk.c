// SPDX-License-Identifier: GPL-3.0-only
// Darwin's bulk scan follows Mole cmd/analyze/read_dir_darwin.go at e1180cc.
// Only read-only analysis uses this stream. No metadata here authorizes moves.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#endif
#include <stddef.h>
#include <stdint.h>

int64_t sweep_next(uint64_t, uint8_t *, size_t, uint64_t *, size_t);

#ifdef __APPLE__
#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int sweep_analysis_stat(int fd, const char *name, uint64_t *meta);

struct cursor {
    uint8_t direct;  // Byte zero proves at least one regular file skipped stat.
    uint8_t standard, started, reserved;
    uint32_t offset, remaining, padding;
};

#define COMMON (ATTR_CMN_NAME | ATTR_CMN_DEVID | ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | \
                ATTR_CMN_ACCTIME | ATTR_CMN_FILEID)
#define FILE_FIELDS (ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH)
#define EXTENDED (ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS)

// Darwin packs fields to four-byte boundaries, even 64-bit quantities.
// ATTR_FILE_DATALENGTH corresponds to stat's logical size (data fork).
struct __attribute__((packed)) file_fields {
    int32_t device;
    uint32_t type;
    int64_t modified, modified_ns, accessed, accessed_ns;
    uint64_t inode;
    uint32_t links;
    int64_t total, allocated, length;
};

// Return zero only for dot entries. Missing data can use the regular stat
// path by name without changing the bulk cursor. Never follow a symlink.
static int64_t decode(int fd, const uint8_t *record, size_t size, uint8_t *name,
                      size_t cap, uint64_t *meta, struct cursor *cursor) {
    attribute_set_t attrs;
    size_t off = sizeof(uint32_t);
    if (size < off + sizeof attrs) return -1;
    memcpy(&attrs, record + off, sizeof attrs);
    off += sizeof attrs;
    if (attrs.commonattr & ATTR_CMN_ERROR) {
        uint32_t error;
        if (size - off < sizeof error) return -1;
        memcpy(&error, record + off, sizeof error);
        if (error) return -1;
        off += sizeof error;
    }
    attrreference_t ref;
    if (!(attrs.commonattr & ATTR_CMN_NAME) || size - off < sizeof ref) return -1;
    memcpy(&ref, record + off, sizeof ref);
    if (ref.attr_dataoffset < (int32_t)sizeof ref || (size_t)ref.attr_dataoffset > size - off) return -1;
    size_t start = off + (size_t)ref.attr_dataoffset;
    size_t n = ref.attr_length;
    if (n < 2 || n > size - start || record[start + n - 1]) return -1;
    if (--n > cap) return -1;
    const char *s = (const char *)record + start;
    if (memchr(s, 0, n) || memchr(s, '/', n)) return -1;
    if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) return 0;
    memcpy(name, s, n);
    off += sizeof ref;

    // Accept only the exact known layout. In particular a missing clone ID
    // must not make a shared file appear to have independent storage.
    if ((attrs.commonattr & ~(ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_ERROR)) != COMMON ||
        attrs.volattr || attrs.dirattr || attrs.fileattr != FILE_FIELDS ||
        (attrs.forkattr & ~EXTENDED)) goto slow;
    struct file_fields file;
    if (start - off < sizeof file) return -1;
    memcpy(&file, record + off, sizeof file);
    off += sizeof file;
    if (file.type != 1 || !file.links || file.allocated < 0 || file.length < 0 ||
        file.total < file.length || file.allocated % 512) goto slow;
    uint64_t clone = 0, flags = 0;
    if (file.total && file.allocated) {
        if (!(attrs.forkattr & ATTR_CMNEXT_EXT_FLAGS)) goto slow;
        if (attrs.forkattr & ATTR_CMNEXT_CLONEID) {
            if (start - off < sizeof clone) return -1;
            memcpy(&clone, record + off, sizeof clone);
            off += sizeof clone;
        }
        if (start - off < sizeof flags) return -1;
        memcpy(&flags, record + off, sizeof flags);
        if ((flags & EF_SHARES_ALL_BLOCKS) && !clone) goto slow;
    }
    time_t now = time(NULL);
    meta[0] = 1;
    meta[1] = (uint64_t)file.length;
    meta[2] = now > 604800 && file.modified > 0 && file.modified <= now - 604800;
    meta[3] = file.modified > 0 && now - file.modified >= 2592000;
    meta[4] = file.accessed > 0 ? (uint64_t)file.accessed : 0;
    meta[5] = (uint64_t)file.allocated;
    meta[6] = file.links;
    meta[7] = file.inode;
    meta[8] = (uint64_t)file.device;
    meta[9] = (uint64_t)file.total;
    meta[10] = flags & EF_SHARES_ALL_BLOCKS ? clone : 0;
    cursor->direct = 1;
    return (int64_t)n;
slow:
    return sweep_analysis_stat(fd, s, meta) ? (int64_t)n : -1;
}
#endif

// Supply one zeroed workspace per freshly opened directory. Never switch
// enumerators after consuming a batch: late failures make the scan partial.
int64_t sweep_analysis_next(uint64_t dir, uint8_t *name, size_t cap, uint64_t *meta, size_t count,
                            uint8_t *workspace, size_t bytes) {
#ifdef __APPLE__
    if (count == 11 && workspace && bytes >= 32768) {
        struct cursor cursor;
        memcpy(&cursor, workspace, sizeof cursor);
        uint8_t *buffer = workspace + sizeof cursor;
        const size_t capacity = 32768 - sizeof cursor;
        int fd = dirfd((DIR *)(uintptr_t)dir);
        while (!cursor.standard) {
            if (!cursor.remaining) {
                struct attrlist request = {
                    .bitmapcount = ATTR_BIT_MAP_COUNT,
                    .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_ERROR | COMMON,
                    .fileattr = FILE_FIELDS, .forkattr = EXTENDED,
                };
                int n = getattrlistbulk(fd, &request, buffer, capacity, FSOPT_ATTR_CMN_EXTENDED);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (cursor.started || (errno != EINVAL && errno != ENOTSUP &&
                        errno != EOPNOTSUPP && errno != ENOSYS)) return -2;
                    rewinddir((DIR *)(uintptr_t)dir);
                    cursor.standard = 1;
                    memcpy(workspace, &cursor, sizeof cursor);
                    break;
                }
                if (!n) return 0;
                cursor.started = 1;
                cursor.remaining = (uint32_t)n;
                cursor.offset = 0;
            }
            uint32_t length;
            if (cursor.offset > capacity - sizeof length) return -2;
            const uint8_t *record = buffer + cursor.offset;
            memcpy(&length, record, sizeof length);
            if (length < sizeof length + sizeof(attribute_set_t) || length > capacity - cursor.offset) return -2;
            cursor.offset += length;
            cursor.remaining--;
            int64_t result = decode(fd, record, length, name, cap, meta, &cursor);
            memcpy(workspace, &cursor, sizeof cursor);
            if (result) return result;
        }
    }
#else
    (void)workspace;
    (void)bytes;
#endif
    return sweep_next(dir, name, cap, meta, count);
}
