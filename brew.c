// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE 1
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int sweep_capture_block(sigset_t *);
extern int sweep_capture_child(char *const [], char *, size_t, size_t *, int, int, const sigset_t *);
extern int sweep_capture_root(char *const [], char *, size_t, size_t *, int);
extern int32_t sweep_login_home(const uint8_t *, size_t);

// Homebrew's standard prefix can be group writable by macOS administrators.
// Check every component of the canonical repository paths, not just bin/brew.
static int trusted(const char *path, int directory) {
    char part[PATH_MAX];
    if (strlen(path) >= sizeof part || path[0] != '/') return 0;
    strcpy(part, path);
    for (char *p = part + 1; ; ++p) {
        if (*p && *p != '/') continue;
        char c = *p;
        *p = 0;
        struct stat st;
        if (lstat(part, &st) || (st.st_uid != 0 && st.st_uid != geteuid()) ||
            (st.st_mode & 0002) || ((st.st_mode & 0020) && st.st_gid != 80) ||
            ((c || directory) ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode))) return 0;
        if (!c) return 1;
        *p = c;
    }
}

static const char *launcher(void) {
    static const struct { const char *bin, *launcher, *target, *support; } paths[] = {
        {"/opt/homebrew/bin", "/opt/homebrew/bin/brew", "/opt/homebrew/bin/brew",
            "/opt/homebrew/Library/Homebrew/brew.sh"},
        {"/usr/local/bin", "/usr/local/bin/brew", "/usr/local/Homebrew/bin/brew",
            "/usr/local/Homebrew/Library/Homebrew/brew.sh"},
    };
    if (!geteuid() || getuid() != geteuid()) return NULL;
    for (size_t i = 0; i < sizeof paths / sizeof *paths; ++i) {
        char actual[PATH_MAX];
        if (trusted(paths[i].bin, 1) && realpath(paths[i].launcher, actual) &&
            !strcmp(actual, paths[i].target) && trusted(actual, 0) &&
            trusted(paths[i].support, 0) && !access(actual, X_OK)) return paths[i].launcher;
    }
    return NULL;
}

int64_t sweep_audit_brew_path(uint8_t *buf, size_t cap) {
    const char *path = launcher();
    if (!path || strlen(path) > cap) return -1;
    memcpy(buf, path, strlen(path));
    return (int64_t)strlen(path);
}

// Homebrew may unlink an active tool while pruning an unrelated version.
// Only recreate a missing link to the same surviving Cellar executable.
// Keep the original directory open and never overwrite a replacement.
struct active {
    struct active *next;
    char *name, *target;
    struct stat identity;
};

static int same_file(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static int cellar_file(const char *prefix, const char *target, struct stat *st) {
    char path[PATH_MAX], actual[PATH_MAX];
    size_t n = strlen(prefix);
    if (!strncmp(target, "../Cellar/", 10)) {
        if (snprintf(path, sizeof path, "%s%s", prefix, target + 2) >= (int)sizeof path) return 0;
        target = path;
    }
    return !strncmp(target, prefix, n) && !strncmp(target + n, "/Cellar/", 8) &&
        realpath(target, actual) && !strcmp(actual, target) && !stat(actual, st) &&
        S_ISREG(st->st_mode) && (st->st_mode & 0111);
}

static DIR *remember_links(const char *prefix, const char *folder, struct active **list, int *complete) {
    struct stat folder_stat;
    if (lstat(folder, &folder_stat) && errno == ENOENT) return NULL;
    DIR *dir = trusted(folder, 1) ? opendir(folder) : NULL;
    if (!dir) { *complete = 0; return NULL; }
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno) *complete = 0;
            break;
        }
        char target[PATH_MAX];
        ssize_t n = readlinkat(dirfd(dir), entry->d_name, target, sizeof target);
        if (n < 0 && errno == EINVAL) continue;
        if (n <= 0 || (size_t)n >= sizeof target) { *complete = 0; break; }
        target[n] = 0;
        struct stat st;
        if (!cellar_file(prefix, target, &st)) continue;
        struct active *item = calloc(1, sizeof *item);
        if (!item) { *complete = 0; break; }
        item->name = strdup(entry->d_name);
        item->target = strdup(target);
        if (!item->name || !item->target) {
            free(item->name); free(item->target); free(item);
            *complete = 0;
            break;
        }
        item->identity = st;
        item->next = *list;
        *list = item;
    }
    return dir;
}

static void restore_links(const char *prefix, const char *folder, DIR *dir, struct active *list) {
    if (!dir) return;
    struct stat original, current;
    int fd = dirfd(dir);
    int valid = prefix && trusted(folder, 1) && !fstat(fd, &original) && !stat(folder, &current) &&
                same_file(&original, &current);
    while (list) {
        struct active *item = list;
        list = item->next;
        struct stat st;
        if (valid && fstatat(fd, item->name, &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT &&
            cellar_file(prefix, item->target, &st) && same_file(&st, &item->identity) &&
            symlinkat(item->target, fd, item->name) && errno != EEXIST)
            fprintf(stderr, "sweep: unable to restore an active Homebrew link. Check brew link.\n");
        free(item->name); free(item->target); free(item);
    }
    closedir(dir);
}

int64_t sweep_audit_brew_run(const uint8_t *home, size_t len, const uint8_t *expected,
        size_t n, int32_t mode, uint8_t *buf, size_t cap) {
    if (mode < 0 || mode > 2 || !sweep_login_home(home, len) || len >= PATH_MAX) return -1;
    const char *path = launcher();
    if (!path || strlen(path) != n || memcmp(path, expected, n)) return -1;
    char setting[PATH_MAX + 5];
    snprintf(setting, sizeof setting, "HOME=%.*s", (int)len, (const char *)home);
    char *args[] = {"/usr/bin/env", setting, "HOMEBREW_NO_ENV_HINTS=1", "HOMEBREW_NO_AUTO_UPDATE=1",
        "HOMEBREW_NO_COLOR=1", "NONINTERACTIVE=1", NULL, NULL, NULL, NULL, NULL, NULL};
    size_t i = 6;
    if (mode != 1) args[i++] = "HOMEBREW_NO_AUTOREMOVE=1";
    args[i++] = (char *)path;
    args[i++] = mode == 1 ? "autoremove" : "cleanup";
    if (mode != 1) args[i++] = "--prune=30";
    if (mode != 2) args[i] = "--dry-run";

    char prefix[PATH_MAX], bin[PATH_MAX], sbin[PATH_MAX];
    sigset_t previous;
    if (sweep_capture_block(&previous)) return -1;
    int complete = 1;
    struct active *tools = NULL, *admin = NULL;
    DIR *a = NULL, *b = NULL;
    if (mode == 2) {
        snprintf(prefix, sizeof prefix, "%.*s", (int)(n - strlen("/bin/brew")), path);
        snprintf(bin, sizeof bin, "%.*s/bin", (int)(n - strlen("/bin/brew")), path);
        snprintf(sbin, sizeof sbin, "%.*s/sbin", (int)(n - strlen("/bin/brew")), path);
        a = remember_links(prefix, bin, &tools, &complete);
        b = remember_links(prefix, sbin, &admin, &complete);
    }
    size_t used = 0;
    int status = complete ? sweep_capture_child(args, (char *)buf, cap, &used,
        mode == 1 ? 10000 : 120000, 1, &previous) : -1;
    if (mode == 2) {
        restore_links(complete ? prefix : NULL, bin, a, tools);
        restore_links(complete ? prefix : NULL, sbin, b, admin);
    }
    if (sigprocmask(SIG_SETMASK, &previous, NULL) || status || memchr(buf, 0, used)) return -1;
    return (int64_t)used;
}

int64_t sweep_audit_cask(const uint8_t *home, size_t len, const uint8_t *expected,
        size_t n, const uint8_t *token, size_t size, int32_t timeout, uint8_t *buf, size_t cap) {
    if (!sweep_login_home(home, len) || len >= PATH_MAX || !size || size > NAME_MAX ||
        (timeout != 0 && timeout != 300 && timeout != 600 && timeout != 900)) return -1;
    const char *path = launcher();
    if (!path || strlen(path) != n || memcmp(path, expected, n)) return -1;
    char setting[PATH_MAX + 5], name[NAME_MAX + 1];
    snprintf(setting, sizeof setting, "HOME=%.*s", (int)len, (const char *)home);
    memcpy(name, token, size);
    name[size] = 0;
    if (name[0] == '-' || strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789@._+-") != size) return -1;
    char *args[] = {"/usr/bin/env", setting, "HOMEBREW_NO_ENV_HINTS=1", "HOMEBREW_NO_AUTO_UPDATE=1",
        "HOMEBREW_NO_AUTOREMOVE=1", "HOMEBREW_NO_COLOR=1", "NONINTERACTIVE=1", (char *)path,
        timeout ? "uninstall" : "list", "--cask", timeout ? name : "-1", NULL};
    size_t used = 0;
    if (sweep_capture_root(args, (char *)buf, cap, &used, timeout ? timeout * 1000 : 30000) ||
        memchr(buf, 0, used)) return -1;
    return (int64_t)used;
}
