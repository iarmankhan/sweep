// SPDX-License-Identifier: GPL-3.0-only
#include <stddef.h>
#include <stdint.h>

#ifdef __APPLE__
#include <errno.h>
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static int python_interpreter(const char *name) {
    if (!strncasecmp(name, "python", 6)) name += 6;
    else if (!strncasecmp(name, "pypy", 4)) name += 4;
    else return 0;
    if (!*name) return 1;
    if (*name < '0' || *name > '9') return 0;
    name += strspn(name, "0123456789.");
    return !*name || !strcmp(name, "t") || !strcmp(name, "d") || !strcmp(name, "m");
}
#endif

// An editor can recreate cache files even when lsof finds no open handles.
// Match its main executable and helpers inside the bundle without reading argv.
int32_t sweep_editor_idle(const uint8_t *owner, size_t len) {
#ifdef __APPLE__
    // A group of executable names shares one process list. Keep the
    // original exact basename and case-insensitive bundle comparisons.
    enum { max_names = 8, max_length = 64 };
    if (!owner || !len || len > max_names * (max_length + 1) || !geteuid() ||
        geteuid() != getuid() || memchr(owner, 0, len)) return 0;
    char bundle[max_names][max_length + sizeof "/.app/"];
    size_t lengths[max_names], count = 0;
    // A module invocation can look like any Python process. Block even
    // versioned interpreters instead of reading their command lines.
    int pyinstaller = len == 11 && !memcmp(owner, "PyInstaller", 11);
    int xctest = 0;
    for (size_t start = 0, i = 0; i <= len; ++i) {
        if (i < len && owner[i] != '\n') continue;
        size_t n = i - start;
        if (!n || n > max_length || count == max_names || memchr(owner + start, '/', n)) return 0;
        snprintf(bundle[count], sizeof bundle[count], "/%.*s.app/", (int)n, (const char *)owner + start);
        if (n == 6 && !memcmp(owner + start, "xctest", 6)) xctest = 1;
        lengths[count++] = n;
        start = i + 1;
    }
    int bytes = proc_listpids(PROC_UID_ONLY, geteuid(), NULL, 0);
    if (bytes <= 0 || bytes > 1024 * 1024) return 0;
    int capacity = bytes + 128 * sizeof(pid_t);
    pid_t *pids = malloc(capacity);
    if (!pids) return 0;
    int seen_self = 0;
    bytes = proc_listpids(PROC_UID_ONLY, geteuid(), pids, capacity);
    if (bytes <= 0 || bytes >= capacity || bytes % sizeof(pid_t)) goto blocked;
    for (size_t i = 0; i < bytes / sizeof(pid_t); i++) {
        if (pids[i] == getpid()) { seen_self = 1; continue; }
        char exe[PROC_PIDPATHINFO_MAXSIZE];
        errno = 0;
        if (proc_pidpath(pids[i], exe, sizeof exe) <= 0) {
            if (errno == ESRCH) continue;
            goto blocked;
        }
        // XCTest hosts may have arbitrary executable names. Match the
        // existing path only, without collecting other processes' arguments.
        if (xctest && strstr(exe, "XCTest")) goto blocked;
        const char *name = strrchr(exe, '/');
        if (!name) goto blocked;
        size_t n = strlen(++name);
        if (pyinstaller && python_interpreter(name)) goto blocked;
        // Mole #1319. These launchd services can outlive every simulator.
        // Exempt only the Xcode bundle match, never a named owner or test.
        int persistent = xctest && strstr(exe, "/CoreSimulator.framework/") &&
            (!strcmp(name, "CoreSimulatorService") || !strcmp(name, "simdiskimaged") ||
             !strcmp(name, "com.apple.CoreSimulator.CoreSimulatorService"));
        for (size_t j = 0; j < count; ++j) {
            if (n == lengths[j] && !strncasecmp(name, bundle[j] + 1, n)) goto blocked;
            if (persistent && !strcmp(bundle[j], "/Xcode.app/")) continue;
            if (strcasestr(exe, bundle[j])) goto blocked;
        }
    }
    free(pids);
    return seen_self;
blocked:
    free(pids);
    return 0;
#else
    (void)owner;
    (void)len;
    return 0;
#endif
}
