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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int app_leaf(char out[NAME_MAX + 1], const uint8_t *name, size_t n) {
    if (!n || n > NAME_MAX || memchr(name, '/', n) || memchr(name, 0, n)) return 0;
    memcpy(out, name, n);
    out[n] = 0;
    return strcmp(out, ".") && strcmp(out, "..");
}

static int readable_info(const struct stat *st, size_t cap) {
#ifdef __APPLE__
    if (st->st_flags & SF_DATALESS) return 0;
#endif
    return S_ISREG(st->st_mode) && st->st_size > 0 && (uint64_t)st->st_size <= cap;
}

// Avoid opening a cloud placeholder. Recheck the opened file in case the
// directory entry was replaced or evicted after preflight.
static int64_t app_metadata(const char *file, uint64_t dir, uint8_t *out, size_t cap) {
    int parent = dirfd((DIR *)(uintptr_t)dir);
    struct stat before, st;
    if (fstatat(parent, file, &before, AT_SYMLINK_NOFOLLOW) || !readable_info(&before, cap)) return 0;
    int fd = openat(parent, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    size_t used = 0;
    if (!fstat(fd, &st) && readable_info(&st, cap) && st.st_dev == before.st_dev &&
        st.st_ino == before.st_ino && st.st_size == before.st_size) {
        while (used < (size_t)st.st_size) {
            ssize_t n = read(fd, out + used, st.st_size - used);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { used = 0; break; }
            used += n;
        }
    }
    close(fd);
    return (int64_t)used;
}

int64_t sweep_app_simulator_plist(uint64_t dir, uint8_t *out, size_t cap) {
    return app_metadata("device.plist", dir, out, cap < 65536 ? cap : 65536);
}

int64_t sweep_app_info(uint64_t dir, uint8_t *out, size_t cap) {
    return app_metadata("Info.plist", dir, out, cap);
}

int64_t sweep_app_receipt(uint64_t dir, uint8_t *out, size_t cap) {
    return app_metadata("INSTALL_RECEIPT.json", dir, out, cap);
}

int32_t sweep_app_executable(uint64_t dir, const uint8_t *name, size_t n) {
    char leaf[NAME_MAX + 1];
    struct stat st;
    int fd = dirfd((DIR *)(uintptr_t)dir);
    return app_leaf(leaf, name, n) && !fstatat(fd, leaf, &st, AT_SYMLINK_NOFOLLOW) &&
           S_ISREG(st.st_mode) && !(st.st_mode & 06022) &&
           !faccessat(fd, leaf, R_OK | X_OK, AT_SYMLINK_NOFOLLOW);
}

int32_t sweep_app_entry(uint64_t dir, const uint8_t *name, size_t n, uint64_t *meta, size_t count) {
    char leaf[NAME_MAX + 1];
    struct stat st;
    if (count < 3 || !app_leaf(leaf, name, n)) return 0;
    if (fstatat(dirfd((DIR *)(uintptr_t)dir), leaf, &st, AT_SYMLINK_NOFOLLOW)) return 0;
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return 0;
    meta[0] = st.st_dev;
    meta[1] = st.st_ino;
    meta[2] = st.st_size > 0 ? st.st_size : 0;
    return S_ISDIR(st.st_mode) ? 2 : 1;
}

// A cask receipt is evidence only when its link points to the exact app path.
// Never open a target obtained from the symlink.
int64_t sweep_app_link(uint64_t dir, const uint8_t *name, size_t n, uint8_t *buf, size_t cap) {
    char leaf[NAME_MAX + 1];
    if (!app_leaf(leaf, name, n)) return 0;
    ssize_t len = readlinkat(dirfd((DIR *)(uintptr_t)dir), leaf, (char *)buf, cap);
    return len > 0 && (size_t)len < cap ? len : 0;
}

#ifdef __APPLE__
#include <CoreServices/CoreServices.h>
#include <dispatch/dispatch.h>

struct app_date {
    CFURLRef url;
    uint64_t epoch;
};

static void read_app_date(void *context) {
    struct app_date *job = context;
    MDItemRef item = MDItemCreateWithURL(NULL, job->url);
    CFRelease(job->url);
    if (!item) return;
    CFTypeRef value = MDItemCopyAttribute(item, kMDItemLastUsedDate);
    CFRelease(item);
    if (!value) return;
    if (CFGetTypeID(value) == CFDateGetTypeID()) {
        double seconds = CFDateGetAbsoluteTime(value) + kCFAbsoluteTimeIntervalSince1970;
        if (seconds >= 978307200.0 && seconds < 253402300800.0) job->epoch = (uint64_t)seconds;
    }
    CFRelease(value);
}
#endif

uint64_t sweep_app_now(void) {
    time_t now = time(NULL);
    return now > 0 ? (uint64_t)now : 0;
}

// Spotlight can stall. The caller shares one deadline across all apps.
// Only the worker touches the URL, even if the picker stops waiting early.
uint64_t sweep_app_last_used(const uint8_t *path, size_t n, uint64_t wait_ms) {
#ifdef __APPLE__
    if (!n || n >= PATH_MAX || path[0] != '/' || memchr(path, 0, n) || !wait_ms || wait_ms > 250) return 0;
    struct app_date *job = calloc(1, sizeof *job);
    if (!job) return 0;
    job->url = CFURLCreateFromFileSystemRepresentation(NULL, path, n, true);
    if (!job->url) { free(job); return 0; }
    dispatch_queue_t queue = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
    dispatch_group_t group = dispatch_group_create();
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, wait_ms * NSEC_PER_MSEC);
    dispatch_group_async_f(group, queue, job, read_app_date);
    uint64_t epoch = 0;
    if (dispatch_group_wait(group, deadline)) {
        dispatch_group_notify_f(group, queue, job, free);
    } else {
        epoch = job->epoch;
        free(job);
    }
    dispatch_release(group);
    return epoch;
#else
    (void)path; (void)n; (void)wait_ms;
    return 0;
#endif
}

// Check registered applications too, including bundles outside /Applications.
// A missing registration is expected for a newly copied or synthetic app.
int32_t sweep_app_absent(const uint8_t *id, size_t len) {
#ifdef __APPLE__
    if (!len || len > 255) return 0;
    CFStringRef key = CFStringCreateWithBytes(NULL, id, len, kCFStringEncodingUTF8, false);
    if (!key) return 0;
    CFErrorRef error = NULL;
    CFArrayRef apps = LSCopyApplicationURLsForBundleIdentifier(key, &error);
    CFRelease(key);
    int absent = apps ? (!error && CFArrayGetCount(apps) == 0) :
        (error && CFErrorGetCode(error) == kLSApplicationNotFoundErr);
    if (!absent && (error || !apps)) absent = -1;
    if (error) CFRelease(error);
    if (apps) CFRelease(apps);
    return absent;
#else
    (void)id; (void)len;
    return 0;
#endif
}

int32_t sweep_app_unique(const uint8_t *path, size_t n, const uint8_t *id, size_t len) {
#ifdef __APPLE__
    char selected[PATH_MAX];
    if (!n || n >= sizeof selected || !len || len > 255 || memchr(path, 0, n)) return 0;
    memcpy(selected, path, n);
    selected[n] = 0;
    struct stat expected;
    if (lstat(selected, &expected) || !S_ISDIR(expected.st_mode)) return 0;
    CFStringRef key = CFStringCreateWithBytes(NULL, id, len, kCFStringEncodingUTF8, false);
    if (!key) return 0;
    CFErrorRef error = NULL;
    CFArrayRef apps = LSCopyApplicationURLsForBundleIdentifier(key, &error);
    CFRelease(key);
    int ok = apps != NULL || (error && CFErrorGetCode(error) == kLSApplicationNotFoundErr);
    if (error) CFRelease(error);
    if (apps) {
        for (CFIndex i = 0; i < CFArrayGetCount(apps); i++) {
            CFURLRef url = CFArrayGetValueAtIndex(apps, i);
            uint8_t resolved[PATH_MAX];
            struct stat other;
            if (!CFURLGetFileSystemRepresentation(url, true, resolved, sizeof resolved) ||
                stat((const char *)resolved, &other) ||
                other.st_dev != expected.st_dev || other.st_ino != expected.st_ino) {
                ok = 0;
                break;
            }
        }
        CFRelease(apps);
    }
    return ok;
#else
    (void)path; (void)n; (void)id; (void)len;
    return 0;
#endif
}

// A permanent uninstall may consume only this exact, in-memory manifest.
// No command accepts a path to an existing Trash item for deletion.
struct app_node {
    struct stat identity;
    struct app_node *next, *children;
    char name[];
};

struct app_plan {
    struct stat trash;
    struct app_node *roots;
    size_t entries;
};

static void free_nodes(struct app_node *node) {
    while (node) {
        struct app_node *next = node->next;
        free_nodes(node->children);
        free(node);
        node = next;
    }
}

void sweep_app_release(uint64_t handle) {
    struct app_plan *plan = (void *)(uintptr_t)handle;
    if (plan) {
        free_nodes(plan->roots);
        free(plan);
    }
}

static int private_dir(int fd, struct stat *st) {
    return !fstat(fd, st) && S_ISDIR(st->st_mode) && st->st_uid == geteuid() &&
        (st->st_mode & 07777) == 0700;
}

uint64_t sweep_app_plan(uint64_t trash) {
    if (!geteuid() || geteuid() != getuid()) return 0;
    struct app_plan *plan = calloc(1, sizeof *plan);
    if (!plan || !private_dir(dirfd((DIR *)(uintptr_t)trash), &plan->trash)) {
        free(plan);
        return 0;
    }
    return (uintptr_t)plan;
}

#ifdef __APPLE__
#define APP_MTIME(st) ((st)->st_mtimespec)
#define APP_CTIME(st) ((st)->st_ctimespec)
#else
#define APP_MTIME(st) ((st)->st_mtim)
#define APP_CTIME(st) ((st)->st_ctim)
#endif

static int same_object(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_mode == b->st_mode && a->st_uid == b->st_uid && a->st_gid == b->st_gid;
}

static int same_version(const struct stat *a, const struct stat *b, int renamed) {
    // Moving a selected root into staging changes its ctime.
    return same_object(a, b) && a->st_nlink == b->st_nlink && a->st_size == b->st_size &&
        APP_MTIME(a).tv_sec == APP_MTIME(b).tv_sec && APP_MTIME(a).tv_nsec == APP_MTIME(b).tv_nsec &&
        (renamed || (APP_CTIME(a).tv_sec == APP_CTIME(b).tv_sec && APP_CTIME(a).tv_nsec == APP_CTIME(b).tv_nsec));
}

static int app_subdir(int parent, const char *name, const struct stat *expected) {
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (!fstat(fd, &st) && same_object(&st, expected)) return fd;
    close(fd);
    return -1;
}

static int record_node(struct app_plan *plan, struct app_node **head, int parent,
                       const char *name, const char *dest, unsigned depth) {
    struct stat st;
    // Never stage a compiled model cache under a running macOS daemon.
    if (!strcasecmp(name, "com.apple.e5rt.e5bundlecache")) return 0;
    if (depth > 48 || ++plan->entries > 32768 ||
        fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) || st.st_dev != plan->trash.st_dev ||
        st.st_uid != geteuid() || (st.st_mode & 07022) ||
        !(S_ISDIR(st.st_mode) ? (st.st_mode & 0700) == 0700 :
          (S_ISREG(st.st_mode) && st.st_nlink == 1))) return 0;
#ifdef __APPLE__
    if (st.st_flags & (SF_DATALESS | UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND)) return 0;
#endif
    struct app_node *node = calloc(1, sizeof *node + strlen(dest) + 1);
    if (!node) return 0;
    node->identity = st;
    strcpy(node->name, dest);
    node->next = *head;
    *head = node;
    if (S_ISREG(st.st_mode)) return 1;
    int fd = app_subdir(parent, name, &st);
    if (fd < 0) return 0;
    DIR *dir = fdopendir(fd);
    if (!dir) { close(fd); return 0; }
    int ok = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { ok = !errno; break; }
        const char *leaf = entry->d_name;
        if (!strcmp(leaf, ".") || !strcmp(leaf, "..")) continue;
        if (!record_node(plan, &node->children, fd, leaf, leaf, depth + 1)) break;
    }
    closedir(dir);
    return ok;
}

int32_t sweep_app_add(uint64_t handle, uint64_t source, const uint8_t *name, size_t n,
                      const uint8_t *dest, size_t len, const uint64_t *stamp, size_t count) {
    struct app_plan *plan = (void *)(uintptr_t)handle;
    int parent = dirfd((DIR *)(uintptr_t)source);
    struct stat owner;
    char from[NAME_MAX + 1], to[NAME_MAX + 1];
    if (!plan || count != 6 || !app_leaf(from, name, n) || !app_leaf(to, dest, len) ||
        fstat(parent, &owner) || owner.st_uid != geteuid() || (owner.st_mode & 0022) ||
        !record_node(plan, &plan->roots, parent, from, to, 0)) return 0;
    const struct stat *st = &plan->roots->identity;
    return (uint64_t)st->st_dev == stamp[0] && (uint64_t)st->st_ino == stamp[1] &&
        (uint64_t)APP_MTIME(st).tv_sec == stamp[2] && (uint64_t)APP_MTIME(st).tv_nsec == stamp[3] &&
        (uint64_t)APP_CTIME(st).tv_sec == stamp[4] && (uint64_t)APP_CTIME(st).tv_nsec == stamp[5];
}

// An exact count plus successful stat of each expected name rejects extras.
// Never enumerate new names for unlink, even inside our private staging area.
static int exact_count(int fd, const struct app_node *nodes) {
    int copy = openat(fd, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (copy < 0) return 0;
    DIR *dir = fdopendir(copy);
    if (!dir) { close(copy); return 0; }
    int ok = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { ok = !errno && !nodes; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (!nodes) break;
        nodes = nodes->next;
    }
    closedir(dir);
    return ok;
}

static int staged_nodes(int fd, const struct app_node *nodes, int roots, int commit) {
    if (!exact_count(fd, nodes)) return 0;
    for (const struct app_node *node = nodes; node; node = node->next) {
        struct stat st;
        if (fstatat(fd, node->name, &st, AT_SYMLINK_NOFOLLOW) ||
            !same_version(&st, &node->identity, roots)) return 0;
        if (S_ISDIR(st.st_mode)) {
            int child = app_subdir(fd, node->name, &st);
            if (child < 0) return 0;
            int ok = staged_nodes(child, node->children, 0, commit);
            close(child);
            if (!ok) return 0;
        }
        if (!commit) continue;
        struct stat last;
        if (fstatat(fd, node->name, &last, AT_SYMLINK_NOFOLLOW) ||
            !(S_ISDIR(st.st_mode) ? same_object(&st, &last) : same_version(&st, &last, 0)) ||
            unlinkat(fd, node->name, S_ISDIR(st.st_mode) ? AT_REMOVEDIR : 0)) return 0;
    }
    return 1;
}

// Before moving any data, check the approved bundle in its original
// directory. Its siblings are unrelated and must never enter the manifest.
int32_t sweep_app_unchanged(uint64_t handle, uint64_t source) {
    struct app_plan *plan = (void *)(uintptr_t)handle;
    if (!plan || !plan->roots || plan->roots->next) return 0;
    struct app_node *root = plan->roots;
    int fd = app_subdir(dirfd((DIR *)(uintptr_t)source), root->name, &root->identity);
    if (fd < 0) return 0;
    struct stat st;
    int ok = !fstat(fd, &st) && same_version(&st, &root->identity, 0) &&
        staged_nodes(fd, root->children, 0, 0);
    close(fd);
    return ok;
}

int32_t sweep_app_purge(uint64_t handle, uint64_t trash, const uint8_t *ticket,
                        size_t n, uint64_t stage) {
    struct app_plan *plan = (void *)(uintptr_t)handle;
    int parent = dirfd((DIR *)(uintptr_t)trash), fd = dirfd((DIR *)(uintptr_t)stage);
    char leaf[NAME_MAX + 1];
    struct stat original, staging, current;
    if (!plan || !plan->roots || n != 32 || !app_leaf(leaf, ticket, n) ||
        strspn(leaf, "0123456789abcdef") != n || !private_dir(parent, &original) ||
        !same_object(&original, &plan->trash) || !private_dir(fd, &staging) ||
        staging.st_dev != original.st_dev || fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW) ||
        !same_object(&staging, &current) || !staged_nodes(fd, plan->roots, 1, 0)) return 0;
    if (fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW) || !same_version(&staging, &current, 0)) return 0;
    if (!staged_nodes(fd, plan->roots, 1, 1) ||
        fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW) || !same_object(&staging, &current) ||
        unlinkat(parent, leaf, AT_REMOVEDIR)) return -1;
    return 1;
}

extern int sweep_capture_root(char *const [], char *, size_t, size_t *, int);
extern int32_t sweep_login_home(const uint8_t *, size_t);

struct agent_domain {
    char target[300], missing[360];
};

// launchctl print has no stable schema. Require the complete identity prefix
// before any arguments or user-supplied environment strings. Changes to the
// layout, another domain, or a job in transition leave the service alone.
static int agent_status(const struct agent_domain *domain, const char *plist,
                        const uint8_t *program, size_t width) {
    const char *target = domain->target;
    char result[16384], expected[2 * PATH_MAX + 512];
    char *argv[] = {"/bin/launchctl", "print", (char *)target, NULL};
    size_t used = 0;
    int status = sweep_capture_root(argv, result, sizeof result - 1, &used, 2000);
    if (memchr(result, 0, used)) return 0;
    result[used] = 0;
    if (status == 113) {
        const char *line = result;
        if (!strncmp(line, "Bad request.\n", 13)) line += 13;
        return !strcmp(line, domain->missing);
    }
    if (status || !plist) return 0;
    int size = snprintf(expected, sizeof expected,
        "%s = {\n\tactive count = 0\n\tpath = %s\n\ttype = LaunchAgent\n"
        "\tstate = not running\n\n\tprogram = %.*s\n", target, plist, (int)width, (const char *)program);
    if (size <= 0 || (size_t)size >= sizeof expected || (size_t)size >= used ||
        memcmp(result, expected, size) || strcmp(result + used - 2, "}\n")) return 0;
    return 2;
}

// A user-domain registration can appear while launchd removes the GUI job.
// Require it to be absent on both sides of bootout, before moving the app.
static int agent_domains(const struct agent_domain domains[2], const char *plist,
                         const uint8_t *program, size_t width) {
    if (agent_status(&domains[0], NULL, program, width) != 1) return 0;
    return agent_status(&domains[1], plist, program, width);
}

int32_t sweep_app_agent_state(const uint8_t *base, size_t len, const uint8_t *id, size_t n,
                              const uint8_t *program, size_t width, const uint64_t *stamp,
                              size_t count, int32_t unload) {
    if (!sweep_login_home(base, len) || getenv("MOLE_TEST_MODE") || getenv("MOLE_TEST_NO_AUTH") ||
        len >= PATH_MAX || !n || n > 249 || memchr(id, '/', n) || memchr(id, 0, n) ||
        count != 6 || !width || width >= PATH_MAX || memchr(program, 0, width)) return 0;
    unsigned long uid = (unsigned long)geteuid();
    char plist[PATH_MAX];
    struct agent_domain domains[2];
    int size = snprintf(plist, sizeof plist, "%.*s/Library/LaunchAgents/%.*s.plist",
                        (int)len, (const char *)base, (int)n, (const char *)id);
    if (size <= 0 || (size_t)size >= sizeof plist) return 0;
    for (int gui = 0; gui <= 1; ++gui) {
        struct agent_domain *domain = &domains[gui];
        snprintf(domain->target, sizeof domain->target, "%s/%lu/%.*s", gui ? "gui" : "user", uid, (int)n, (const char *)id);
        snprintf(domain->missing, sizeof domain->missing, "Could not find service \"%.*s\" in domain for %s: %lu\n",
                 (int)n, (const char *)id, gui ? "user gui" : "uid", uid);
    }
    int state = agent_domains(domains, plist, program, width);
    if (!unload) return state;

    // Never let launchctl reopen a mutable plist to choose which job to
    // remove. Bind bootout to the exact service target we just inspected.
    struct stat st;
    if (state != 2 || lstat(plist, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        st.st_uid != geteuid() || (st.st_mode & 0022) || (uint64_t)st.st_dev != stamp[0] ||
        (uint64_t)st.st_ino != stamp[1] || (uint64_t)APP_MTIME(&st).tv_sec != stamp[2] ||
        (uint64_t)APP_MTIME(&st).tv_nsec != stamp[3] || (uint64_t)APP_CTIME(&st).tv_sec != stamp[4] ||
        (uint64_t)APP_CTIME(&st).tv_nsec != stamp[5]) return 0;
    char *argv[] = {"/bin/launchctl", "bootout", domains[1].target, NULL};
    char result[1024];
    size_t used = 0;
    return !sweep_capture_root(argv, result, sizeof result, &used, 5000) &&
        agent_domains(domains, NULL, program, width) == 1;
}
