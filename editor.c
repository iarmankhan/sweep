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
#endif

// An editor can recreate cache files even when lsof finds no open handles.
// Match its main executable and helpers inside the bundle without reading argv.
int32_t sweep_editor_idle(const uint8_t *owner, size_t len) {
#ifdef __APPLE__
    if (!owner || !len || len > 64 || !geteuid() || geteuid() != getuid()) return 0;
    char bundle[80];
    snprintf(bundle, sizeof bundle, "/%.*s.app/", (int)len, (const char *)owner);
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
        const char *name = strrchr(exe, '/');
        if (!name || strcasestr(exe, bundle) ||
            (strlen(name + 1) == len && !strncasecmp(name + 1, (const char *)owner, len))) goto blocked;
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
