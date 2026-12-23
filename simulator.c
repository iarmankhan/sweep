// SPDX-License-Identifier: GPL-3.0-only
// Xcode owner operations. Keep the selected tools pinned across the prompt
// and never change xcode-select or trigger first-launch installation.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE 1
#endif
#include <dirent.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int sweep_capture_root(char *const [], char *, size_t, size_t *, int);
extern int32_t sweep_login_home(const uint8_t *, size_t);

static int developer_path(char *path, const char *selected) {
    char actual[PATH_MAX];
    if (*selected != '/' || !realpath(selected, actual)) return 0;
    size_t n = strlen(actual);
    const char *suffix = n > 4 && !strcmp(actual + n - 4, ".app") ? "/Contents/Developer" : "";
    if (snprintf(path, PATH_MAX, "%s%s", actual, suffix) >= PATH_MAX) return 0;
    n = strlen(path);
    const char tail[] = ".app/Contents/Developer";
    return n >= sizeof tail && !strcmp(path + n - (sizeof tail - 1), tail);
}

static int selected_xcode(char *path, const char *home) {
    const char *selected = getenv("DEVELOPER_DIR");
    if (selected && *selected) return developer_path(path, selected);
    char out[PATH_MAX];
    size_t n;
    char *args[] = {"/usr/bin/xcode-select", "-p", NULL};
    if (sweep_capture_root(args, out, sizeof out, &n, 3000) || !n ||
        out[n-1] != '\n' || memchr(out, 0, n) || memchr(out, '\n', n-1)) return 0;
    out[n-1] = 0;
    if (strcmp(out, "/Library/Developer/CommandLineTools") && strcmp(out, "/Library/Developer/CommandLineTools/")) return developer_path(path, out);
    // Standalone Command Line Tools selected. Only infer an unambiguous app.
    char user[PATH_MAX];
    if (snprintf(user, sizeof user, "%s/Applications", home) >= PATH_MAX) return 0;
    const char *roots[] = {"/Applications", user};
    int found = 0;
    for (size_t i = 0; i < 2; i++) {
        char root[PATH_MAX];
        if (!realpath(roots[i], root) || strcmp(root, roots[i])) continue;
        DIR *dir = opendir(root);
        if (!dir) continue;
        struct dirent *entry;
        while ((entry = readdir(dir))) {
            const char *name = entry->d_name;
            n = strlen(name);
            if (n < 9 || strncmp(name, "Xcode", 5) || strcmp(name + n - 4, ".app")) continue;
            char candidate[PATH_MAX];
            if (snprintf(out, sizeof out, "%s/%s", root, name) >= PATH_MAX ||
                !developer_path(candidate, out)) continue;
            if (snprintf(out, sizeof out, "%s/usr/bin/simctl", candidate) >= PATH_MAX || access(out, X_OK)) continue;
            strcpy(path, candidate);
            if (++found > 1) { closedir(dir); return -2; }
        }
        closedir(dir);
    }
    return found ? 2 : 0;
}

static int signed_tool(const char *developer, const char *name, char *path, uint64_t *stamp) {
    char actual[PATH_MAX], output[4096];
    struct stat st;
    size_t used;
    if (snprintf(path, PATH_MAX, "%s/usr/bin/%s", developer, name) >= PATH_MAX ||
        !realpath(path, actual) || strcmp(path, actual) || lstat(path, &st) || !S_ISREG(st.st_mode) ||
        (st.st_mode & 0022) || (st.st_uid != 0 && st.st_uid != getuid()) || access(path, X_OK)) return 0;
    // After confirmation, use the same signed executable with unchanged
    // metadata. No extra subprocess between the last device check and delete.
#ifdef __APPLE__
    struct timespec changed = st.st_ctimespec;
#else
    struct timespec changed = st.st_ctim;
#endif
    uint64_t current[] = {st.st_dev, st.st_ino, changed.tv_sec, changed.tv_nsec};
    if (stamp[1]) return !memcmp(stamp, current, sizeof current);
    char *check[] = {"/usr/bin/codesign", "--verify", "-R", "anchor apple", path, NULL};
    if (sweep_capture_root(check, output, sizeof output, &used, 3000)) return 0;
    memcpy(stamp, current, sizeof current);
    return 1;
}

// Empty selection lists every device so postflight can distinguish a
// deleted device from one that has become available. Mutations accept
// only reviewed UUIDs, never simctl's broad "unavailable" selector.
int64_t sweep_audit_simulator(const uint8_t *base, size_t len, int32_t mode, const uint8_t *ids, size_t bytes,
        uint8_t *developer, size_t width,
        uint64_t *stamp, size_t fields, uint8_t *buf, size_t cap) {
    if (len >= PATH_MAX || fields != 9 || width < PATH_MAX || cap < 4096 || !sweep_login_home(base, len) ||
        getenv("MOLE_TEST_MODE") || getenv("MOLE_TEST_NO_AUTH") || getenv("SIMULATOR_DEVICE_SET_PATH") ||
        mode < 0 || mode > 3 || ((mode == 3) != (bytes != 0)) ||
        (mode && (!stamp[1] || !stamp[5])) ||
        (bytes && (!isatty(0) || !isatty(1) || bytes % 36 || bytes > 128*36))) return -1;
    char home[PATH_MAX+6], dev[PATH_MAX+16], build[PATH_MAX], tool[PATH_MAX];
    snprintf(home, sizeof home, "HOME=%.*s", (int)len, base);
    char *path = (char *)developer;
    if (!stamp[1]) {
        int status = selected_xcode(path, home+5);
        if (status <= 0) return status;
        stamp[8] = status == 2;
    }
    if (!memchr(path, 0, PATH_MAX) || *path != '/' ||
        !signed_tool(path, "simctl", tool, stamp) || !signed_tool(path, "xcodebuild", build, stamp+4)) return -1;
    snprintf(dev, sizeof dev, "DEVELOPER_DIR=%s", path);
    size_t used;
    if (mode == 0) {
        char *check[] = {"/usr/bin/env", home, dev, build, "-checkFirstLaunchStatus", NULL};
        if (sweep_capture_root(check, (char *)buf, cap, &used, 10000)) return -3;
    }
    char *args[134] = {"/usr/bin/env", home, dev, tool, "list", "devices", "-j", NULL};
    char names[128][37];
    char previews[PATH_MAX];
    if (mode == 1) {
        args[4] = "runtime";
        args[5] = "list";
    } else if (mode == 2) {
        char actual[PATH_MAX];
        if (snprintf(previews, sizeof previews, "%s/Library/Developer/Xcode/UserData/Previews/Simulator Devices",
                home+5) >= PATH_MAX || !realpath(previews, actual) || strcmp(actual, previews)) return -1;
        args[4] = "--set";
        args[5] = previews;
        args[6] = "list";
        args[7] = "devices";
        args[8] = "-j";
    } else if (mode == 3) {
        args[4] = "delete";
        for (size_t i = 0; i < bytes/36; i++) {
            memcpy(names[i], ids+i*36, 36);
            names[i][36] = 0;
            for (size_t j = 0; j < 36; j++) {
                char c = names[i][j];
                if ((j == 8 || j == 13 || j == 18 || j == 23) ? c != '-' :
                    (!c || !strchr("0123456789abcdefABCDEF", c))) return -1;
            }
            args[5+i] = names[i];
        }
        args[5+bytes/36] = NULL;
    }
    int result = sweep_capture_root(args, (char *)buf, cap, &used, bytes ? 120000 : 10000);
    if (!mode && result < 0) result = sweep_capture_root(args, (char *)buf, cap, &used, 20000);
    if (result || memchr(buf, 0, used)) return -1;
    return bytes ? 1 : (int64_t)used;
}
