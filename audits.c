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

// Return one complete preferences snapshot. Reject ambiguous records and
// malformed arrays before handing any bundle identifiers to Launch Services.
int64_t sweep_audit_rules(uint8_t *out, size_t cap) {
#ifdef __APPLE__
    CFTypeRef value = CFPreferencesCopyAppValue(CFSTR("EnabledPreferenceRules"), CFSTR("com.apple.Spotlight"));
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

// Both probes have short, fixed output. A failed or truncated probe cannot
// establish network health. Ignore the actual address and interface values.
int32_t sweep_audit_network(int32_t dns) {
#ifdef __APPLE__
    char *route[] = {"/sbin/route", "-n", "get", "default", NULL};
    char *lookup[] = {"/usr/bin/dscacheutil", "-q", "host", "-a", "name", "example.com", NULL};
    char **args = dns ? lookup : route;
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
    int out[2];
    if (pipe(out)) return -1;
    int result = -1;
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) goto done;
    pid_t pid;
    int err = posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO) ||
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) ||
        posix_spawn(&pid, args[0], &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    if (err) goto done;
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    for (;;) {
        int status;
        pid_t rc = waitpid(pid, &status, WNOHANG);
        if (rc == pid) {
            if (!WIFEXITED(status) || WEXITSTATUS(status) > 1) break;
            if (WEXITSTATUS(status) == 1) { result = 0; break; }
            char text[8192];
            if (fcntl(out[0], F_SETFL, O_NONBLOCK)) break;
            ssize_t n = read(out[0], text, sizeof text - 1);
            if (n < 0 && errno == EAGAIN) n = 0;
            if (n < 0 || n == (ssize_t)sizeof text - 1) break;
            text[n] = 0;
            result = dns ? (strstr(text, "ip_address:") || strstr(text, "ipv6_address:")) :
                strstr(text, "interface:") != NULL;
            break;
        }
        if (rc < 0 && errno != EINTR) break;
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC) - start >= 3000000000ULL) {
            kill(pid, SIGKILL);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
            break;
        }
        usleep(20000);
    }
done:
    close(out[0]);
    close(out[1]);
    return result;
#else
    (void)dns;
    return -1;
#endif
}
