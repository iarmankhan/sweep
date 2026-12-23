// SPDX-License-Identifier: GPL-3.0-only
// Test cache-owner matching without enumerating the machine's processes.
#include <assert.h>
#include <errno.h>
#include <libproc.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int scans, truncated, failure;
static const char *path;

static int fixture_list(uint32_t type, uint32_t uid, void *buffer, int size) {
    const pid_t pids[] = {41, 42};
    assert(type == PROC_UID_ONLY && uid == 501);
    if (!buffer) return sizeof pids;
    scans++;
    if (truncated) return size;
    assert(size >= (int)sizeof pids);
    memcpy(buffer, pids, sizeof pids);
    return sizeof pids;
}

static int fixture_path(int pid, void *buffer, uint32_t size) {
    assert(pid == 42);
    if (failure) { errno = failure; return -1; }
    return snprintf(buffer, size, "%s", path);
}

#define getuid() 501
#define geteuid() 501
#define getpid() 41
#define proc_listpids fixture_list
#define proc_pidpath fixture_path
#include "../editor.c"

int main(void) {
    const uint8_t group[] = "Arduino IDE\narduino-cli\nArduino";
    path = "/bin/arduino-cli-other";
    assert(sweep_editor_idle(group, sizeof group - 1) && scans == 1);
    path = "/bin/ARDUINO-CLI";
    assert(!sweep_editor_idle(group, sizeof group - 1));
    path = "/Apps/Arduino IDE.app/Contents/MacOS/Worker";
    assert(!sweep_editor_idle(group, sizeof group - 1));
    path = "/bin/Arduino";
    assert(!sweep_editor_idle(group, sizeof group - 1));
    failure = ESRCH;
    assert(sweep_editor_idle(group, sizeof group - 1));
    failure = EACCES;
    assert(!sweep_editor_idle(group, sizeof group - 1));
    failure = 0;
    path = "/bin/other";
    truncated = 1;
    assert(!sweep_editor_idle(group, sizeof group - 1));
}
