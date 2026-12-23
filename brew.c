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
static int trusted_mode(const struct stat *st) {
    if (st->st_uid != 0 && st->st_uid != geteuid()) return 0;
    if (st->st_mode & 0002) return 0;
    if (!(st->st_mode & 0020)) return 1;
#ifdef __APPLE__
    return st->st_gid == 80;
#else
    return 0;
#endif
}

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
        if (lstat(part, &st) || !trusted_mode(&st) ||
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

// Relink just bin/sweep after a successful upgrade. Even a failed concurrent
// install owns whatever it put at that name. Never use brew link --overwrite.
static int owned_keg_node(const struct stat *st, dev_t device) {
    return st->st_dev == device && trusted_mode(st);
}

static int keg_link(int dir, const char *entry, const char *prefix, const char *relative) {
    char link[PATH_MAX];
    ssize_t n = readlinkat(dir, entry, link, sizeof link);
    if (n <= 0 || (size_t)n >= sizeof link) return 0;
    link[n] = 0;
    size_t size = strlen(prefix);
    return !strcmp(link, relative) ||
        (!strncmp(link, prefix, size) && !strcmp(link + size, relative + 2));
}

static int move_new(int fd, const char *from, const char *to) {
#ifdef __APPLE__
    return renameatx_np(fd, from, fd, to, RENAME_EXCL);
#else
    return renameat2(fd, from, fd, to, RENAME_NOREPLACE);
#endif
}

int32_t sweep_audit_brew_relink(uint64_t root, const uint8_t *raw, size_t length,
        const uint8_t *old, size_t n, const uint8_t *current, size_t m,
        const uint8_t *receipt, size_t size) {
    if (!geteuid() || getuid() != geteuid() || !length || length >= PATH_MAX || raw[0] != '/' ||
        !n || !m || n > NAME_MAX || m > NAME_MAX || memchr(old, '/', n) || memchr(current, '/', m) ||
        memchr(old, 0, n) || memchr(current, 0, m) || !size || size > 262144) return 0;
    char prefix[PATH_MAX], prior[NAME_MAX + 1], version[NAME_MAX + 1];
    memcpy(prefix, raw, length); prefix[length] = 0;
    memcpy(prior, old, n); prior[n] = 0;
    memcpy(version, current, m); version[m] = 0;
    if (*prior == '.' || *version == '.') return 0;
    char stale[NAME_MAX+40], opt[NAME_MAX+40], target[NAME_MAX+40];
    snprintf(stale, sizeof stale, "../Cellar/sweep/%s/bin/sweep", prior);
    snprintf(opt, sizeof opt, "../Cellar/sweep/%s", version);
    snprintf(target, sizeof target, "../Cellar/sweep/%s/bin/sweep", version);

    enum { ROOT, BIN, OPT, CELLAR, RACK, KEG, TOOLS, NODES };
    int dirs[NODES] = {dirfd((DIR *)(uintptr_t)root)};
    const int parents[] = {ROOT, ROOT, ROOT, ROOT, CELLAR, RACK, KEG};
    const char *names[] = {"", "bin", "opt", "Cellar", "sweep", version, "bin"};
    int opened = 1, record = -1, ok = 0, blocked = 0;
    sigset_t previous;
    struct stat base, st, link, prev, image, received;
    uint8_t *bytes = NULL;
    if (fstat(dirs[ROOT], &base) || !owned_keg_node(&base, base.st_dev)) return 0;
    for (int i = 1; i < NODES; i++) {
        dirs[i] = openat(dirs[parents[i]], names[i], O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
        if (dirs[i] < 0) goto done;
        opened++;
        if (fstat(dirs[i], &st) || !owned_keg_node(&st, base.st_dev)) goto done;
    }
    int bin = dirs[BIN];
    record = openat(dirs[KEG], "INSTALL_RECEIPT.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (record < 0 || fstat(record, &received) || !S_ISREG(received.st_mode) || !owned_keg_node(&received, base.st_dev) ||
        received.st_size != (off_t)size || !(bytes = malloc(size)) || read(record, bytes, size) != (ssize_t)size ||
        memcmp(bytes, receipt, size) || fstatat(dirs[TOOLS], "sweep", &image, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(image.st_mode) || !owned_keg_node(&image, base.st_dev) ||
        faccessat(dirs[TOOLS], "sweep", X_OK, AT_SYMLINK_NOFOLLOW) ||
        !keg_link(dirs[OPT], "sweep", prefix, opt) ||
        !fstatat(dirs[RACK], prior, &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT ||
        fstatat(bin, "sweep", &link, AT_SYMLINK_NOFOLLOW) || !S_ISLNK(link.st_mode) ||
        link.st_nlink != 1 || link.st_uid != geteuid() || !keg_link(bin, "sweep", prefix, stale)) goto done;

    // Move the old link aside without clobbering any destination. Verify
    // its identity again before publishing, and restore on failure.
    char backup[64];
    uint64_t nonce;
#ifdef __APPLE__
    arc4random_buf(&nonce, sizeof nonce);
#else
    if (getentropy(&nonce, sizeof nonce)) goto done;
#endif
    snprintf(backup, sizeof backup, ".sweep-stale-%016llx", (unsigned long long)nonce);
    // Finish publishing or restoring before delivering terminal interrupts.
    if (sweep_capture_block(&previous)) goto done;
    blocked = 1;
    if (move_new(bin, "sweep", backup)) goto done;
    int valid = !fstatat(bin, backup, &prev, AT_SYMLINK_NOFOLLOW) && same_file(&prev, &link) &&
        keg_link(bin, backup, prefix, stale) && keg_link(dirs[OPT], "sweep", prefix, opt) &&
        fstatat(dirs[RACK], prior, &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT;
    valid = valid && !fstat(dirs[ROOT], &st) && trusted_mode(&st);
    for (int i = 1; valid && i < NODES; i++) {
        valid = !fstatat(dirs[parents[i]], names[i], &st, AT_SYMLINK_NOFOLLOW) &&
            !fstat(dirs[i], &prev) && same_file(&st, &prev) && trusted_mode(&st);
    }
    if (!valid || fstatat(dirs[TOOLS], "sweep", &st, AT_SYMLINK_NOFOLLOW) || !same_file(&st, &image) ||
        !trusted_mode(&st) || faccessat(dirs[TOOLS], "sweep", X_OK, AT_SYMLINK_NOFOLLOW) ||
        fstatat(dirs[KEG], "INSTALL_RECEIPT.json", &st, AT_SYMLINK_NOFOLLOW) || !same_file(&st, &received) ||
        !trusted_mode(&st) ||
        st.st_size != (off_t)size || pread(record, bytes, size, 0) != (ssize_t)size || memcmp(bytes, receipt, size) ||
        symlinkat(target, bin, "sweep")) {
        if (move_new(bin, backup, "sweep"))
            fprintf(stderr, "sweep: launcher changed. Inspect bin/%s\n", backup);
        goto done;
    }
    ok = 1;
    if (fstatat(bin, backup, &prev, AT_SYMLINK_NOFOLLOW) || !same_file(&prev, &link) || unlinkat(bin, backup, 0))
        fprintf(stderr, "sweep: inspect stale link bin/%s\n", backup);
done:
    if (record >= 0) close(record);
    free(bytes);
    while (opened > 1) close(dirs[--opened]);
    if (blocked && sigprocmask(SIG_SETMASK, &previous, NULL)) return 0;
    return ok;
}
