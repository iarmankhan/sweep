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
#include <sys/mount.h>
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
        st.st_nlink != 1 || (st.st_mode & 0022) || st.st_size < 0 ||
        st.st_size > 4 * 1024 * 1024 || (st.st_flags & SF_DATALESS)) goto done;
    size_t size = (size_t)st.st_size;
    // An empty Finder list fails plutil lint. Other empty preference
    // files can be deliberate placeholders and must remain unclassified.
    if (!size) {
        if (n >= 5 && !memcmp(leaf + n - 5, ".sfl", 4) &&
            (leaf[n-1] == '2' || leaf[n-1] == '3' || leaf[n-1] == '4') &&
            !fstat(fd, &after) && !after.st_size &&
            after.st_ctimespec.tv_sec == st.st_ctimespec.tv_sec &&
            after.st_ctimespec.tv_nsec == st.st_ctimespec.tv_nsec) result = 1;
        goto done;
    }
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

// Normalize only binary launchd dictionaries. The Blood policy applies the
// same key, executable and argument restrictions as it does to XML plists.
int64_t sweep_agent_xml(const uint8_t *input, size_t n, uint8_t *output, size_t cap) {
#ifdef __APPLE__
    if (n < 40 || n > 65536 || memcmp(input, "bplist00", 8)) return -1;
    CFDataRef data = CFDataCreate(NULL, input, (CFIndex)n);
    if (!data) return -1;
    CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
    CFRelease(data);
    if (!plist) return -1;
    CFDataRef xml = NULL;
    if (CFGetTypeID(plist) == CFDictionaryGetTypeID() && CFDictionaryGetCount(plist) <= 6) {
        const void *values[6], *keys[6];
        CFDictionaryGetKeysAndValues(plist, keys, values);
        int valid = 1;
        for (CFIndex i = 0; i < CFDictionaryGetCount(plist); ++i) {
            CFTypeRef value = values[i];
            if (CFGetTypeID(keys[i]) != CFStringGetTypeID() || CFStringGetLength(keys[i]) > 64) { valid = 0; break; }
            if (CFGetTypeID(value) == CFBooleanGetTypeID()) continue;
            if (CFGetTypeID(value) == CFArrayGetTypeID() && CFArrayGetCount(value) == 1)
                value = CFArrayGetValueAtIndex(value, 0);
            if (CFGetTypeID(value) != CFStringGetTypeID() || CFStringGetLength(value) > 1024) { valid = 0; break; }
        }
        if (valid) xml = CFPropertyListCreateData(NULL, plist, kCFPropertyListXMLFormat_v1_0, 0, NULL);
    }
    CFRelease(plist);
    if (!xml) return -1;
    CFIndex len = CFDataGetLength(xml);
    if (len > 0 && (size_t)len <= cap) memcpy(output, CFDataGetBytePtr(xml), (size_t)len);
    else len = -1;
    CFRelease(xml);
    return len;
#else
    (void)input; (void)n; (void)output; (void)cap;
    return -1;
#endif
}

#ifdef __APPLE__
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <time.h>
#endif

// Keep the probes bounded and never forward search results to the caller.
#ifdef __APPLE__
static int32_t run_probe(char **args, int *out, uint64_t timeout_ms) {
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return -1;
    pid_t pid;
    int err = posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO) ||
              posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
              posix_spawn(&pid, args[0], &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    if (err) return -1;
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    for (;;) {
        int status;
        pid_t rc = waitpid(pid, &status, WNOHANG);
        uint64_t elapsed = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - start) / 1000000;
        if (rc == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? (int32_t)elapsed : -1;
        if (rc < 0 && errno != EINTR) return -1;
        if (elapsed >= timeout_ms) {
            kill(pid, SIGKILL);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
            return -2;
        }
        usleep(20000);
    }
}

// Accept only diskutil's top-level SMART field. Never pass
// volume labels, paths, or arbitrary CLI arguments to the child process.
extern uint64_t sweep_clock_ms(void);
static int disk_smart(char *device, char *result, size_t cap, int plist_mode, uint64_t deadline) {
    uint64_t now = sweep_clock_ms();
    if (!now || now >= deadline) return -1;
    char *args[] = {"/usr/sbin/diskutil", "info", "-plist", device, NULL};
    if (!plist_mode) { args[2] = device; args[3] = NULL; }
    int out[2];
    if (pipe(out)) return 0;
    int32_t elapsed = run_probe(args, out, deadline - now);
    close(out[1]);
    uint8_t bytes[16384];
    ssize_t n = elapsed >= 0 && !fcntl(out[0], F_SETFL, O_NONBLOCK)
        ? read(out[0], bytes, sizeof bytes) : -1;
    close(out[0]);
    if (elapsed == -2) return -1;  // A timeout must not trigger a second command.
    if (n <= 0 || (size_t)n == sizeof bytes) return 0;
    // Some enclosures omit SMARTStatus in the plist. Like Mole, retry
    // the whole disk in text mode, matching only a complete field.
    if (!plist_mode) {
        bytes[n] = 0;
        char *rest = (char *)bytes, *line, *field = NULL;
        while ((line = strsep(&rest, "\n"))) {
            line += strspn(line, " \t");
            if (strncmp(line, "SMART Status:", 13)) continue;
            line += 13;
            line += strspn(line, " \t");
            if (field || !*line || strlen(line) >= cap) return 0;
            field = line;
        }
        if (!field) return 0;
        memcpy(result, field, strlen(field) + 1);
        return 1;
    }
    CFDataRef data = CFDataCreate(NULL, bytes, n);
    if (!data) return 0;
    CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
    CFRelease(data);
    if (!plist) return 0;
    CFTypeRef value = CFGetTypeID(plist) == CFDictionaryGetTypeID()
        ? CFDictionaryGetValue(plist, CFSTR("SMARTStatus")) : NULL;
    int ok = value && CFGetTypeID(value) == CFStringGetTypeID() &&
        CFStringGetLength(value) > 0 && CFStringGetCString(value, result, cap, kCFStringEncodingASCII);
    CFRelease(plist);
    if (!ok) result[0] = 0;
    return ok;
}

void sweep_smart_status(const char *source, char *result, size_t cap, uint64_t deadline) {
    if (strncmp(source, "/dev/disk", 9)) return;
    char device[64];
    if (strlcpy(device, source + 5, sizeof device) >= sizeof device) return;
    char *p = device + 4, *partition = NULL;
    for (;;) {
        size_t digits = strspn(p, "0123456789");
        if (!digits) return;
        p += digits;
        if (!*p) break;
        if (*p != 's') return;
        if (!partition) partition = p;
        p++;
    }
    if (disk_smart(device, result, cap, 1, deadline) == 0) {
        if (partition) *partition = 0;
        disk_smart(device, result, cap, 0, deadline);
    }
}
#endif

#ifdef __APPLE__
// Accept only a successful complete reply. A truncated response must never
// be treated as evidence that a DNS refresh or backup probe is safe.
static int64_t query_text(char **args, uint8_t *buf, size_t cap) {
    int out[2];
    if (!cap || pipe(out)) return -1;
    int32_t result = run_probe(args, out, 2000);
    close(out[1]);
    size_t used = 0;
    int complete = 0;
    if (result >= 0 && !fcntl(out[0], F_SETFL, O_NONBLOCK)) {
        while (used < cap) {
            ssize_t n = read(out[0], buf + used, cap - used);
            if (n <= 0) { complete = n == 0; break; }
            used += (size_t)n;
        }
    }
    close(out[0]);
    return complete && used && !memchr(buf, 0, used) ? (int64_t)used : -1;
}

// tmutil opens mounted volumes even for status. Consult the cached mount
// table before every query to avoid touching a network share.
static int local_mounts_only(void) {
    struct statfs *mounts = NULL;
    int count = getmntinfo(&mounts, MNT_NOWAIT);
    if (!mounts || count < 1) return 0;
    for (int i = 0; i < count; ++i)
        if (!(mounts[i].f_flags & MNT_LOCAL) && strcmp(mounts[i].f_fstypename, "autofs")) return 0;
    return 1;
}
#endif

int64_t sweep_audit_snapshot_probe(int32_t mode, uint8_t *buf, size_t cap) {
#ifdef __APPLE__
    char *config[] = {"/usr/bin/defaults", "read", "/Library/Preferences/com.apple.TimeMachine", "AutoBackup", NULL};
    char *status[] = {"/usr/bin/tmutil", "status", NULL};
    char *list[] = {"/usr/bin/tmutil", "listlocalsnapshots", "/", NULL};
    if (!local_mounts_only()) return -1;
    switch (mode) {
        case 0: return query_text(config, buf, cap);
        case 1: return query_text(status, buf, cap);
        case 2: return query_text(list, buf, cap);
        default: return -1;
    }
#else
    (void)mode; (void)buf; (void)cap;
    return -1;
#endif
}

int64_t sweep_audit_dns_probe(int32_t mode, uint8_t *buf, size_t cap) {
#ifdef __APPLE__
    char *services[] = {"/usr/sbin/scutil", "--nc", "list", NULL};
    char *route[] = {"/sbin/route", "-n", "get", "default", NULL};
    if (mode != 0 && mode != 1) return -1;
    return query_text(mode ? route : services, buf, cap);
#else
    (void)mode; (void)buf; (void)cap;
    return -1;
#endif
}

int32_t sweep_spotlight_probe(int32_t mode) {
#ifdef __APPLE__
    int out[2];
    if (pipe(out)) return -1;
    char *query[] = {"/usr/bin/mdfind", "-count", "kMDItemFSName == 'Applications'", NULL};
    char *indexing[] = {"/usr/bin/mdutil", "-s", "/", NULL};
    char *power[] = {"/usr/bin/pmset", "-g", "batt", NULL};
    char **args = mode == 1 ? indexing : mode == 2 ? power : query;
    int32_t result = run_probe(args, out, 5000);
    if (!mode && result == -2) result = 5000;
    close(out[1]);
    if (result >= 0 && mode) {
        char buf[4096];
        ssize_t n = fcntl(out[0], F_SETFL, O_NONBLOCK) == 0 ? read(out[0], buf, sizeof(buf)-1) : -1;
        if (n <= 0 || n >= (ssize_t)sizeof(buf)-1) result = -1;
        else {
            buf[n] = 0;
            result = mode == 1 ? strstr(buf, "Indexing enabled") && !strstr(buf, "disabled")
                               : strstr(buf, "AC Power") != NULL;
        }
    }
    close(out[0]);
    return result;
#else
    (void)mode;
    return -1;
#endif
}

// Only diagnose through a pinned directory. No write probe or chmod.
int32_t sweep_permission_issue(uint64_t dir, uint64_t reviewed) {
#ifdef __APPLE__
    int fd = dirfd((DIR *)(uintptr_t)dir);
    struct stat st;
    if (fstat(fd, &st)) return -1;
    if (reviewed) {
        struct stat original;
        if (fstat(dirfd((DIR *)(uintptr_t)reviewed), &original) ||
            st.st_dev != original.st_dev || st.st_ino != original.st_ino) return -1;
    }
    if (st.st_uid != geteuid()) return 1;
    if (!faccessat(fd, ".", W_OK, 0)) return 0;
    return errno == EACCES ? 1 : -1;
#else
    (void)dir; (void)reviewed;
    return -1;
#endif
}
