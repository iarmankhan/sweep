// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#endif
#include <stdint.h>
#include <stddef.h>

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

// 1 means a complete, stable read failed property-list parsing. Unknown
// formats, permission errors, links, short reads and transient files stay put.
int32_t sweep_lint_plist(uint64_t dir, const uint8_t *name, size_t n) {
#ifdef __APPLE__
    char leaf[NAME_MAX + 1];
    if (!n || n > NAME_MAX || memchr(name, '/', n) || memchr(name, 0, n)) return -1;
    memcpy(leaf, name, n);
    leaf[n] = 0;
    int fd = openat(dirfd((DIR *)(uintptr_t)dir), leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    int result = -1;
    struct stat st, after;
    uint8_t *bytes = NULL;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_nlink != 1 || (st.st_mode & 0022) || st.st_size <= 0 ||
        st.st_size > 4 * 1024 * 1024 || (st.st_flags & SF_DATALESS)) goto done;
    size_t size = (size_t)st.st_size;
    bytes = malloc(size);
    if (!bytes) goto done;
    for (size_t used = 0; used < size;) {
        ssize_t got = read(fd, bytes + used, size - used);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto done;
        used += (size_t)got;
    }
    if (fstat(fd, &after) || after.st_size != st.st_size ||
        after.st_ctimespec.tv_sec != st.st_ctimespec.tv_sec ||
        after.st_ctimespec.tv_nsec != st.st_ctimespec.tv_nsec) goto done;
    CFDataRef data = CFDataCreateWithBytesNoCopy(NULL, bytes, size, kCFAllocatorNull);
    if (!data) goto done;
    CFErrorRef error = NULL;
    CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, &error);
    if (plist) {
        result = 0;
        CFRelease(plist);
    } else if (error && CFEqual(CFErrorGetDomain(error), kCFErrorDomainCocoa) &&
               CFErrorGetCode(error) == kCFPropertyListReadCorruptError) {
        result = 1;
    }
    if (error) CFRelease(error);
    CFRelease(data);
done:
    free(bytes);
    close(fd);
    return result;
#else
    (void)dir; (void)name; (void)n;
    return -1;
#endif
}
