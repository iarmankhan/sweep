// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int archive_matches(const struct stat *st, const uint64_t *stamp) {
    if (!S_ISREG(st->st_mode)) return 0;
#ifdef __APPLE__
    if (st->st_flags & SF_DATALESS) return 0;
    struct timespec m = st->st_mtimespec, c = st->st_ctimespec;
#else
    struct timespec m = st->st_mtim, c = st->st_ctim;
#endif
    return (uint64_t)st->st_dev == stamp[0] && (uint64_t)st->st_ino == stamp[1] &&
        (uint64_t)m.tv_sec == stamp[2] && (uint64_t)m.tv_nsec == stamp[3] &&
        (uint64_t)c.tv_sec == stamp[4] && (uint64_t)c.tv_nsec == stamp[5];
}

int32_t sweep_installer_current(uint64_t dir, const uint8_t *name, size_t len,
                                uint64_t size, const uint64_t *stamp, size_t count) {
    if (count < 6 || !len || len > NAME_MAX || memchr(name, '/', len) || memchr(name, 0, len)) return 0;
    char leaf[NAME_MAX + 1];
    memcpy(leaf, name, len);
    leaf[len] = 0;
    struct stat st;
    return !fstatat(dirfd((DIR *)(uintptr_t)dir), leaf, &st, AT_SYMLINK_NOFOLLOW) &&
           archive_matches(&st, stamp) && (uint64_t)st.st_size == size;
}

// An installer may be replaced or evicted while the picker is open. Check
// before openat to avoid hydration and again on the fd before reading.
static int open_header(uint64_t dir, const uint8_t *name, size_t len, const uint64_t *expected) {
    if (!len || len > NAME_MAX || memchr(name, '/', len) || memchr(name, 0, len)) return -1;
    char component[NAME_MAX + 1];
    memcpy(component, name, len);
    component[len] = 0;
    struct stat st;
    if (expected && (fstatat(dirfd((DIR *)(uintptr_t)dir), component, &st, AT_SYMLINK_NOFOLLOW) ||
                     !archive_matches(&st, expected))) return -1;
    int fd = openat(dirfd((DIR *)(uintptr_t)dir), component,
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (expected && !archive_matches(&st, expected))) {
        close(fd);
        return -1;
    }
#ifdef __APPLE__
    // Reading file data would materialize an evicted cloud placeholder.
    if (st.st_flags & SF_DATALESS) {
        close(fd);
        return -1;
    }
#endif
    return fd;
}

int32_t sweep_slim_open(uint64_t dir, const uint8_t *name, size_t len) {
    return open_header(dir, name, len, NULL);
}

int32_t sweep_installer_archive(uint64_t dir, const uint8_t *name, size_t len,
                                const uint64_t *stamp, size_t count) {
    return count >= 6 ? open_header(dir, name, len, stamp) : -1;
}

int64_t sweep_slim_read(int32_t fd, uint64_t offset, uint8_t *buf, size_t cap) {
    if (offset > INT64_MAX || cap > INT64_MAX - offset) return -1;
    size_t used = 0;
    while (used < cap) {
        ssize_t n = pread(fd, buf + used, cap - used, (off_t)(offset + used));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (!n) break;
        used += n;
    }
    return (int64_t)used;
}

void sweep_slim_close(int32_t fd) {
    close(fd);
}

int64_t sweep_slim_size(int32_t fd) {
    struct stat st;
    return fstat(fd, &st) ? -1 : st.st_size;
}

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>

// Decode only a bounded regular plist from a pinned, physical signature folder.
static CFDictionaryRef read_resources(int parent) {
    struct stat st;
    if (fstatat(parent, "CodeResources", &st, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(st.st_mode) || (st.st_flags & SF_DATALESS)) return NULL;
    int fd = openat(parent, "CodeResources", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (st.st_flags & SF_DATALESS) ||
        st.st_size <= 0 || st.st_size > 16 * 1024 * 1024) {
        close(fd);
        return NULL;
    }
    CFMutableDataRef data = CFDataCreateMutable(NULL, st.st_size);
    if (!data) { close(fd); return NULL; }
    CFDataSetLength(data, st.st_size);
    int64_t n = sweep_slim_read(fd, 0, CFDataGetMutableBytePtr(data), st.st_size);
    close(fd);
    CFPropertyListRef plist = n == st.st_size
        ? CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL) : NULL;
    CFRelease(data);
    if (!plist) return NULL;
    CFDictionaryRef files = CFGetTypeID(plist) == CFDictionaryGetTypeID()
        ? CFDictionaryGetValue(plist, CFSTR("files2")) : NULL;
    if (files && CFGetTypeID(files) == CFDictionaryGetTypeID()) CFRetain(files);
    else files = NULL;
    CFRelease(plist);
    return files;
}
#endif

// 0 means no local seal. 1 means a seal that cannot be interpreted safely.
// Only macOS can interpret signed bundles or stage a replacement.
uint64_t sweep_slim_seal(uint64_t dir) {
    int parent = dirfd((DIR *)(uintptr_t)dir);
    struct stat st;
    if (fstatat(parent, "_CodeSignature", &st, AT_SYMLINK_NOFOLLOW)) return errno == ENOENT ? 0 : 1;
#ifdef __APPLE__
    if (!S_ISDIR(st.st_mode) || (st.st_flags & SF_DATALESS)) return 1;
    int fd = openat(parent, "_CodeSignature", O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 1;
    CFDictionaryRef files = read_resources(fd);
    close(fd);
    if (files) return (uintptr_t)files;
#endif
    return 1;
}

void sweep_slim_release(uint64_t seal) {
#ifdef __APPLE__
    if (seal > 1) CFRelease((CFDictionaryRef)(uintptr_t)seal);
#else
    (void)seal;
#endif
}

// An absent key (0) differs from a nested code signature (1). Anything
// else, including a plain hash, must prevent changes at every nesting level.
int32_t sweep_slim_rule(uint64_t seal, const uint8_t *path, size_t n) {
#ifdef __APPLE__
    if (seal <= 1 || !n || n >= PATH_MAX) return -1;
    CFStringRef key = CFStringCreateWithBytes(NULL, path, n, kCFStringEncodingUTF8, false);
    if (!key) return -1;
    CFTypeRef value = CFDictionaryGetValue((CFDictionaryRef)(uintptr_t)seal, key);
    CFRelease(key);
    if (!value) return 0;
    if (CFGetTypeID(value) != CFDictionaryGetTypeID() ||
        CFDictionaryContainsKey(value, CFSTR("hash")) || CFDictionaryContainsKey(value, CFSTR("hash2"))) return -1;
    CFTypeRef hash = CFDictionaryGetValue(value, CFSTR("cdhash"));
    if (hash && CFGetTypeID(hash) == CFDataGetTypeID() && CFDataGetLength(hash) == 20) return 1;
#else
    (void)seal; (void)path; (void)n;
#endif
    return -1;
}

// Each synchronous transaction covers one app in the selected batch.
// Keep both parents pinned until the single atomic exchange. The stage lives
// in private Trash, so a failed copy can never become the installed app.
#if defined(__APPLE__) && defined(__arm64__)
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/clonefile.h>
#include <copyfile.h>
#include <sys/wait.h>

extern uint64_t sweep_open(uint64_t parent, const uint8_t *path, size_t len);
extern int32_t sweep_q_idle(const uint8_t *path, size_t len);

struct file_stamp {
    ino_t ino;
    struct timespec changed;
};

struct slim_swap {
    char app[PATH_MAX], copy[PATH_MAX], home[PATH_MAX], id[256], team[11];
    DIR *parent, *stage;
    struct stat original, clone;
    struct file_stamp *snapshot;
    size_t count, capacity, cursor, original_count;
    int verified;
};
static struct slim_swap tx;

static int string_arg(char *dest, size_t cap, const uint8_t *s, size_t len) {
    if (!len || len >= cap || memchr(s, 0, len)) return 0;
    memcpy(dest, s, len);
    dest[len] = 0;
    return 1;
}

// Do not run tools from PATH or propagate loader overrides to system probes.
static int check(char **args, char *output, size_t cap) {
    FILE *log = output ? tmpfile() : fopen("/dev/null", "w");
    if (!log) return 0;
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) { fclose(log); return 0; }
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
    pid_t pid;
    int failed = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) ||
        posix_spawn_file_actions_adddup2(&actions, fileno(log), 1) ||
        posix_spawn_file_actions_adddup2(&actions, fileno(log), 2) ||
        posix_spawn(&pid, args[0], &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    int ok = 0;
    if (!failed) {
        int status = 0;
        for (int i = 0; i <= 3000; ++i) {
            pid_t done = waitpid(pid, &status, WNOHANG);
            if (done == pid) { ok = WIFEXITED(status) && WEXITSTATUS(status) == 0; break; }
            if (done < 0 && errno != EINTR) break;
            if (i == 3000) {
                kill(pid, SIGKILL);
                while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
                break;
            }
            usleep(10000);
        }
    }
    if (ok && output) {
        rewind(log);
        size_t used = fread(output, 1, cap, log);
        ok = used < cap && !ferror(log) && !memchr(output, 0, used);
        if (ok) output[used] = 0;
    }
    fclose(log);
    return ok;
}

static int rosetta_clear(void) {
    char path[PATH_MAX], xml[65536], key[280];
    struct stat st;
    if (snprintf(path, sizeof path, "%s/Library/Preferences/com.apple.LaunchServices/com.apple.LaunchServices.plist",
                 tx.home) >= (int)sizeof path) return 0;
    if (lstat(path, &st)) return errno == ENOENT;
    if (!S_ISREG(st.st_mode) || st.st_size > 65536) return 0;
    snprintf(key, sizeof key, "<key>%s</key>", tx.id);
    return check((char *[]){"/usr/bin/plutil", "-convert", "xml1", "-o", "-", path, NULL},
                 xml, sizeof xml) && !strcasestr(xml, key);
}

static int trusted(char *path) {
    char info[8192], requirement[512];
    snprintf(requirement, sizeof requirement,
             "=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and identifier \"%s\"", tx.id);
    if (!check((char *[]){"/usr/bin/codesign", "--verify", "-R", requirement, path, NULL}, NULL, 0) ||
        !check((char *[]){"/usr/bin/codesign", "-dv", "--verbose=2", path, NULL}, info, sizeof info) ||
        !check((char *[]){"/usr/sbin/spctl", "--assess", "--type", "execute", path, NULL}, NULL, 0) ||
        !check((char *[]){"/usr/bin/codesign", "--verify", "--deep", "--strict", path, NULL}, NULL, 0)) return 0;
    char *team = strstr(info, "\nTeamIdentifier=");
    if (!team) return 0;
    team += strlen("\nTeamIdentifier=");
    if (strspn(team, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != 10 || team[10] != '\n') return 0;
    if (!tx.team[0]) memcpy(tx.team, team, 10);
    return !memcmp(tx.team, team, 10);
}

// App updaters can replace nested files without touching the root directory.
// Record the complete traversal, including links, and refuse any differences
// (even a changed enumeration order) before exchanging the two bundles.
static int stable_entry(struct stat *st, int compare) {
    if (compare) {
        if (tx.cursor == tx.count) return 0;
        struct file_stamp before = tx.snapshot[tx.cursor++];
        return before.ino == st->st_ino && before.changed.tv_sec == st->st_ctimespec.tv_sec &&
            before.changed.tv_nsec == st->st_ctimespec.tv_nsec;
    }
    if (tx.count == tx.capacity) {
        if (tx.capacity >= 1048576) return 0;
        size_t cap = tx.capacity ? tx.capacity * 2 : 512;
        struct file_stamp *next = realloc(tx.snapshot, cap * sizeof *next);
        if (!next) return 0;
        tx.snapshot = next;
        tx.capacity = cap;
    }
    tx.snapshot[tx.count++] = (struct file_stamp){st->st_ino, st->st_ctimespec};
    return 1;
}

static int owned_tree(int fd, dev_t device, unsigned depth, int compare) {
    if (depth > 128) return 0;
    int reader = openat(fd, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (reader < 0) return 0;
    DIR *stream = fdopendir(reader);
    if (!stream) { close(reader); return 0; }
    int ok = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (!entry) { ok = !errno; break; }
        char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        struct stat st;
        if (!strcasecmp(name, "_MASReceipt") || !strcasecmp(name, ".git") ||
            fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) || st.st_dev != device ||
            st.st_uid != geteuid() || !stable_entry(&st, compare)) break;
        if (S_ISLNK(st.st_mode)) continue;
        if (st.st_mode & (S_ISUID | S_ISGID | 0022)) break;
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(fd, name, O_NOFOLLOW | O_DIRECTORY | O_RDONLY | O_CLOEXEC);
            if (sub < 0) break;
            int safe = owned_tree(sub, device, depth + 1, compare);
            close(sub);
            if (!safe) break;
        } else if (!S_ISREG(st.st_mode) || st.st_nlink != 1) break;
    }
    closedir(stream);
    return ok;
}

// Keep the two trees in one bounded snapshot. The boundary prevents a
// missing original entry from being matched against the staged copy.
static int bundle_tree(DIR *parent, const char *name, const struct stat *expected, int compare) {
    int fd = openat(dirfd(parent), name, O_NOFOLLOW | O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    int stable = !fstat(fd, &st) && st.st_dev == expected->st_dev && st.st_ino == expected->st_ino &&
        owned_tree(fd, expected->st_dev, 0, compare);
    close(fd);
    return stable;
}

static int unchanged(int parent, const char *path, const struct stat *expected) {
    struct stat st, seen;
    const char *name = strrchr(path, '/') + 1;
    return !fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) && !lstat(path, &seen) &&
        st.st_dev == seen.st_dev && st.st_ino == seen.st_ino &&
        st.st_dev == expected->st_dev && st.st_ino == expected->st_ino &&
        st.st_ctimespec.tv_sec == expected->st_ctimespec.tv_sec &&
        st.st_ctimespec.tv_nsec == expected->st_ctimespec.tv_nsec;
}
#endif

// A batch must never carry a signing team, bundle identity or traversal
// cursor into the next app. Staged bundles always remain in Trash.
void sweep_slim_reset(void) {
#if defined(__APPLE__) && defined(__arm64__)
    if (tx.stage) closedir(tx.stage);
    if (tx.parent) closedir(tx.parent);
    free(tx.snapshot);
    tx = (struct slim_swap){0};
#endif
}

int64_t sweep_slim_stage(const uint8_t *app, size_t n, const uint8_t *home, size_t nh,
                         const uint8_t *id, size_t ni, uint8_t *out, size_t cap) {
#if defined(__APPLE__) && defined(__arm64__)
    if (tx.parent || !geteuid() || !string_arg(tx.app, sizeof tx.app, app, n) ||
        !string_arg(tx.home, sizeof tx.home, home, nh) || !string_arg(tx.id, sizeof tx.id, id, ni) ||
        tx.app[0] != '/' || tx.home[0] != '/' || strspn(tx.id, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != ni)
        return -1;
    char *name = strrchr(tx.app, '/') + 1;
    tx.parent = (DIR *)(uintptr_t)sweep_open(0, app, name - tx.app - 1);
    if (!tx.parent || fstatat(dirfd(tx.parent), name, &tx.original, AT_SYMLINK_NOFOLLOW) ||
        !S_ISDIR(tx.original.st_mode) || tx.original.st_uid != geteuid() || (tx.original.st_mode & 0022)) return -1;
    if (!bundle_tree(tx.parent, name, &tx.original, 0) || !rosetta_clear() || !trusted(tx.app)) return -1;
    tx.original_count = tx.count;
    char root[PATH_MAX];
    if (snprintf(root, sizeof root, "%s/.Trash/Sweep-XXXXXX", tx.home) >= (int)sizeof root ||
        !mkdtemp(root)) return -1;
    tx.stage = (DIR *)(uintptr_t)sweep_open(0, (uint8_t *)root, strlen(root));
    int len = snprintf(tx.copy, sizeof tx.copy, "%s/%s", root, name);
    if (!tx.stage || len <= 0 || (size_t)len >= sizeof tx.copy || (size_t)len > cap ||
        !unchanged(dirfd(tx.parent), tx.app, &tx.original) ||
        clonefileat(dirfd(tx.parent), name, dirfd(tx.stage), name, CLONE_NOFOLLOW) ||
        fstatat(dirfd(tx.stage), name, &tx.clone, AT_SYMLINK_NOFOLLOW) ||
        !S_ISDIR(tx.clone.st_mode) || !trusted(tx.copy)) return -1;
    memcpy(out, tx.copy, len);
    return len;
#else
    (void)app; (void)n; (void)home; (void)nh; (void)id; (void)ni; (void)out; (void)cap;
    return -1;
#endif
}

int32_t sweep_slim_thin(uint64_t dir, const uint8_t *name, size_t n, int32_t fd,
                        uint64_t start, uint64_t size) {
#if defined(__APPLE__) && defined(__arm64__)
    char path[PATH_MAX], leaf[NAME_MAX + 1], tmp[48];
    struct stat src;
    int parent = dirfd((DIR *)(uintptr_t)dir);
    size_t prefix = strlen(tx.copy);
    if (!tx.stage || tx.verified || !string_arg(leaf, sizeof leaf, name, n) || strchr(leaf, '/') ||
        fcntl(parent, F_GETPATH, path) < 0 || strncmp(path, tx.copy, prefix) || path[prefix] != '/' ||
        fstat(fd, &src) || src.st_nlink != 1 || src.st_uid != geteuid() || !S_ISREG(src.st_mode) ||
        !start || !size || start > (uint64_t)src.st_size || size > (uint64_t)src.st_size - start) return 0;
    snprintf(tmp, sizeof tmp, ".sweep-%08x%08x", arc4random(), arc4random());
    int out = openat(parent, tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (out < 0) return 0;
    uint8_t buf[65536];
    uint64_t used = 0;
    while (used < size) {
        size_t chunk = size - used < sizeof buf ? (size_t)(size - used) : sizeof buf;
        if (sweep_slim_read(fd, start + used, buf, chunk) != (int64_t)chunk ||
            write(out, buf, chunk) != (ssize_t)chunk) break;
        used += chunk;
    }
    int ok = used == size && !fcopyfile(fd, out, NULL, COPYFILE_METADATA) && !fsync(out);
    struct stat current;
    if (close(out) || !ok || fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW) ||
        current.st_dev != src.st_dev || current.st_ino != src.st_ino ||
        renameat(parent, tmp, parent, leaf)) {
        unlinkat(parent, tmp, 0);
        return 0;
    }
    return 1;
#else
    (void)dir; (void)name; (void)n; (void)fd; (void)start; (void)size;
    return 0;
#endif
}

int32_t sweep_slim_finish(const uint8_t *app, size_t n, const uint8_t *copy, size_t nc,
                          const uint8_t *id, size_t ni, int32_t commit) {
#if defined(__APPLE__) && defined(__arm64__)
    if (!tx.stage || n != strlen(tx.app) || memcmp(app, tx.app, n) ||
        nc != strlen(tx.copy) || memcmp(copy, tx.copy, nc) ||
        ni != strlen(tx.id) || memcmp(id, tx.id, ni)) return 0;
    const char *name = strrchr(tx.app, '/') + 1;
    if (!commit) {
        // Signature and policy checks can take minutes. Capture both trees
        // first and finish those checks before the final live-state probes.
        tx.verified = tx.count == tx.original_count && bundle_tree(tx.stage, name, &tx.clone, 0) &&
            sweep_q_idle(app, n) && rosetta_clear() && trusted(tx.app) && trusted(tx.copy);
        return tx.verified;
    }
    if (!tx.verified) return 0;
    tx.verified = 0;
    if (!rosetta_clear() || !sweep_q_idle(app, n) ||
        !bundle_tree(tx.parent, name, &tx.original, 1) || tx.cursor != tx.original_count ||
        !bundle_tree(tx.stage, name, &tx.clone, 1) || tx.cursor != tx.count ||
        !unchanged(dirfd(tx.parent), tx.app, &tx.original) ||
        !unchanged(dirfd(tx.stage), tx.copy, &tx.clone)) return 0;
    return !renameatx_np(dirfd(tx.parent), name, dirfd(tx.stage), name, RENAME_SWAP);
#else
    (void)app; (void)n; (void)copy; (void)nc; (void)id; (void)ni; (void)commit;
    return 0;
#endif
}
