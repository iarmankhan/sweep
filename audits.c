// SPDX-License-Identifier: GPL-3.0-only
#include <stddef.h>
#include <stdint.h>
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <CoreServices/CoreServices.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#endif

// The session list excludes modern background helpers. Only report counts,
// never launch System Events, mount a volume, or request automation access.
int32_t sweep_audit_login(uint64_t *counts, size_t cap) {
#ifdef __APPLE__
    if (cap < 2) return -1;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    LSSharedFileListRef list = LSSharedFileListCreate(NULL, kLSSharedFileListSessionLoginItems, NULL);
    if (!list) return -1;
    CFArrayRef entries = LSSharedFileListCopySnapshot(list, NULL);
    CFRelease(list);
    if (!entries) return -1;
    CFIndex total = CFArrayGetCount(entries);
    int unresolved = 0;
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    for (CFIndex i = 0; i < total; ++i) {
        if (total > 256 || clock_gettime_nsec_np(CLOCK_MONOTONIC) - start >= 2000000000) {
            CFRelease(entries);
            return -1;
        }
        LSSharedFileListItemRef item = (LSSharedFileListItemRef)CFArrayGetValueAtIndex(entries, i);
        CFURLRef url = LSSharedFileListItemCopyResolvedURL(item,
            kLSSharedFileListNoUserInteraction | kLSSharedFileListDoNotMountVolumes, NULL);
        if (url) CFRelease(url);
        else ++unresolved;
    }
#pragma clang diagnostic pop
    CFRelease(entries);
    counts[0] = total;
    counts[1] = unresolved;
    return 0;
#else
    (void)counts; (void)cap;
    return -1;
#endif
}

#ifdef __APPLE__
// Plan and apply must agree on the writable user domain. Effective defaults
// can come from managed or host-specific settings that Sweep cannot change.
static int copy_user_rules(CFArrayRef *value) {
    CFStringRef app = CFSTR("com.apple.Spotlight"), key = CFSTR("EnabledPreferenceRules");
    if (geteuid() == 0 || geteuid() != getuid() ||
        !CFPreferencesSynchronize(app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost) ||
        CFPreferencesAppValueIsForced(key, app)) return 0;
    *value = CFPreferencesCopyValue(key, app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    return 1;
}
#endif

// Return one complete preferences snapshot. Reject ambiguous records and
// malformed arrays before handing any bundle identifiers to Launch Services.
int64_t sweep_audit_rules(uint8_t *out, size_t cap) {
#ifdef __APPLE__
    CFArrayRef value = NULL;
    if (!copy_user_rules(&value)) return -1;
    if (!value) return 0;
    int64_t result = -1;
    size_t used = 0;
    if (CFGetTypeID(value) != CFArrayGetTypeID() || CFArrayGetCount(value) > 1024) goto done;
    for (CFIndex i = 0; i < CFArrayGetCount(value); ++i) {
        CFStringRef item = CFArrayGetValueAtIndex(value, i);
        if (CFGetTypeID(item) != CFStringGetTypeID()) goto done;
        CFIndex len = CFStringGetLength(item), bytes = 0;
        if (used >= cap || CFStringGetBytes(item, CFRangeMake(0, len), kCFStringEncodingUTF8,
                0, false, out + used, cap - used - 1, &bytes) != len ||
            memchr(out + used, '\n', bytes) || memchr(out + used, 0, bytes)) goto done;
        used += bytes;
        out[used++] = '\n';
    }
    result = (int64_t)used;
done:
    CFRelease(value);
    return result;
#else
    (void)out; (void)cap;
    return -1;
#endif
}

// Use the lookup exit status, as Mole does. No addresses or probe output
// are consumed. A timeout, launch error or signal can never request a reset.
int32_t sweep_audit_lookup(void) {
#ifdef __APPLE__
    char *args[] = {"/usr/bin/dscacheutil", "-q", "host", "-a", "name", "example.com", NULL};
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return -1;
    pid_t pid;
    int err = posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) ||
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) ||
        posix_spawn(&pid, args[0], &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    if (err) return -1;
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    for (;;) {
        int status;
        pid_t rc = waitpid(pid, &status, WNOHANG);
        if (rc == pid) {
            if (!WIFEXITED(status) || WEXITSTATUS(status) > 1) return -1;
            return WEXITSTATUS(status) == 0;
        }
        if (rc < 0 && errno != EINTR) return -1;
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC) - start >= 3000000000ULL) {
            kill(pid, SIGKILL);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
            return -1;
        }
        usleep(20000);
    }
#else
    return -1;
#endif
}

#ifdef __APPLE__
// Compare all entries, including unrelated switches and empty strings, in
// order. Build the new array from the original CFStrings to avoid changing
// any retained rule's representation.
static CFMutableArrayRef filtered_rules(CFArrayRef current, const uint8_t *expected, size_t length,
                                        const uint8_t *remove, size_t count) {
    if (!current || CFGetTypeID(current) != CFArrayGetTypeID() || !count || !length ||
        CFArrayGetCount(current) > 1024 || length > 65536 || count > length) return NULL;
    CFMutableArrayRef kept = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    if (!kept) return NULL;
    size_t pos = 0, next = 0;
    for (CFIndex i = 0; i < CFArrayGetCount(current); ++i) {
        CFStringRef item = CFArrayGetValueAtIndex(current, i);
        const uint8_t *end = memchr(expected + pos, '\n', length - pos);
        if (!end || CFGetTypeID(item) != CFStringGetTypeID()) goto fail;
        size_t n = end - (expected + pos);
        CFStringRef original = CFStringCreateWithBytes(NULL, expected + pos, n, kCFStringEncodingUTF8, false);
        if (!original) goto fail;
        int equal = CFEqual(item, original);
        CFRelease(original);
        if (!equal) goto fail;
        if (n && next < count && n <= count - next && !memcmp(expected + pos, remove + next, n) &&
            (next + n == count || remove[next + n] == '\n')) {
            next += n;
            if (next < count) ++next;
        } else CFArrayAppendValue(kept, item);
        pos += n + 1;
    }
    if (pos == length && next == count && CFArrayGetCount(kept) < CFArrayGetCount(current)) return kept;
fail:
    CFRelease(kept);
    return NULL;
}
#endif

int32_t sweep_audit_prune_rules(const uint8_t *expected, size_t length, const uint8_t *remove, size_t count) {
#ifdef __APPLE__
    CFStringRef app = CFSTR("com.apple.Spotlight"), key = CFSTR("EnabledPreferenceRules");
    CFArrayRef value = NULL;
    if (!isatty(0) || !isatty(1) || !copy_user_rules(&value) || !value) return 0;
    CFMutableArrayRef kept = filtered_rules(value, expected, length, remove, count);
    CFRelease(value);
    if (!kept) return 0;
    CFPreferencesSetValue(key, CFArrayGetCount(kept) ? kept : NULL, app,
                          kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    int ok = CFPreferencesSynchronize(app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFArrayRef actual = CFPreferencesCopyValue(key, app, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    ok = ok && (actual ? CFEqual(actual, kept) : !CFArrayGetCount(kept));
    if (actual) CFRelease(actual);
    CFRelease(kept);
    return ok;
#else
    (void)expected; (void)length; (void)remove; (void)count;
    return 0;
#endif
}
