// SPDX-License-Identifier: GPL-3.0-only
// OS operations for reversible, descriptor-relative moves. No unlink fallback.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <CoreFoundation/CoreFoundation.h>
#include <strings.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#else
#define _GNU_SOURCE 1
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <poll.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define STORE ".sweep-quarantine"
static int fdof(uint64_t dir) { return dirfd((DIR *)(uintptr_t)dir); }
static int owner(struct stat *st) {
    return st->st_uid == geteuid() && !(st->st_mode & 0022);
}

static int leaf(char out[NAME_MAX + 1], const uint8_t *s, size_t n) {
    if (!n || n > NAME_MAX || memchr(s, '/', n) || memchr(s, 0, n)) return 0;
    memcpy(out, s, n);
    out[n] = 0;
    return strcmp(out, ".") && strcmp(out, "..");
}

// A snapshot binds a reviewed directory to its device, inode and last update.
static void stamp(const struct stat *st, uint64_t *out) {
    out[0] = st->st_dev;
    out[1] = st->st_ino;
#ifdef __APPLE__
    out[2] = st->st_mtimespec.tv_sec;
    out[3] = st->st_mtimespec.tv_nsec;
    out[4] = st->st_ctimespec.tv_sec;
    out[5] = st->st_ctimespec.tv_nsec;
#else
    out[2] = st->st_mtim.tv_sec;
    out[3] = st->st_mtim.tv_nsec;
    out[4] = st->st_ctim.tv_sec;
    out[5] = st->st_ctim.tv_nsec;
#endif
}

// Metadata only. No path traversal, command execution or privilege changes.
// The caller restricts the parent paths, extensions and retention windows.
int32_t sweep_q_system_stamp(uint64_t parent, const uint8_t *name, size_t n,
                             uint64_t size, uint64_t *out, size_t count) {
    char child[NAME_MAX + 1];
    struct stat folder, st;
    if (!parent || !geteuid() || getuid() != geteuid() || count != 8 || !leaf(child, name, n)) return 0;
    int fd = fdof(parent);
    if (fstat(fd, &folder) || (folder.st_uid && folder.st_uid != geteuid()) ||
        ((folder.st_mode & 0022) && !(folder.st_mode & S_ISVTX)) ||
        faccessat(fd, ".", W_OK | X_OK, 0) ||
        fstatat(fd, child, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode) ||
        st.st_dev != folder.st_dev || !owner(&st) || (st.st_mode & 07111) ||
        st.st_nlink != 1 || !size || (uint64_t)st.st_size != size) return 0;
#ifdef __APPLE__
    if (st.st_flags & (SF_DATALESS | UF_IMMUTABLE | SF_IMMUTABLE | UF_APPEND | SF_APPEND)) return 0;
#endif
    time_t now = time(NULL);
    if (st.st_mtime <= 0 || st.st_mtime >= now) return 0;
    stamp(&st, out);
    out[6] = folder.st_ino;
    out[7] = now - st.st_mtime;
    return 1;
}

int32_t sweep_q_stamp(uint64_t dir, int32_t private, uint64_t *out, size_t cap) {
    struct stat st;
    if (cap < 6 || fstat(fdof(dir), &st) || !owner(&st) ||
        (private && (st.st_mode & 0777) != 0700)) return 0;
    stamp(&st, out);
    return 1;
}

// Do not create the store during a preview or a history query.
int32_t sweep_q_store(uint64_t home, int32_t create) {
    int fd = fdof(home);
    struct stat st;
    if (create && mkdirat(fd, STORE, 0700) && errno != EEXIST) return -1;
    if (fstatat(fd, STORE, &st, AT_SYMLINK_NOFOLLOW)) return errno == ENOENT ? 0 : -1;
    return S_ISDIR(st.st_mode) && owner(&st) && (st.st_mode & 0777) == 0700 ? 1 : -1;
}

// Allocate a fresh transaction. A collision, including a symlink, fails closed.
int32_t sweep_q_new(uint64_t store, uint8_t *name, size_t n) {
    if (n != 32) return 0;
    unsigned char random[16];
#ifdef __APPLE__
    arc4random_buf(random, sizeof random);
#else
    if (getentropy(random, sizeof random)) return 0;
#endif
    char ticket[33];
    for (size_t i = 0; i < sizeof random; i++)
        snprintf(ticket + i * 2, 3, "%02x", random[i]);
    if (mkdirat(fdof(store), ticket, 0700)) return 0;
    memcpy(name, ticket, n);
    return 1;
}

int32_t sweep_q_write(uint64_t dir, const uint8_t *data, size_t n) {
    if (!n || n >= 32768) return 0;
    int fd = openat(fdof(dir), "origin.json", O_CREAT | O_WRONLY | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return 0;
    int ok = write(fd, data, n) == (ssize_t)n && !fsync(fd);
    return !close(fd) && ok && !fsync(fdof(dir));
}

int64_t sweep_q_read(uint64_t dir, uint8_t *data, size_t cap) {
    int fd = openat(fdof(dir), "origin.json", O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    ssize_t n = -1;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && owner(&st) &&
        st.st_nlink == 1 && (st.st_mode & 0777) == 0600 &&
        st.st_size > 0 && (uint64_t)st.st_size < cap) {
        n = read(fd, data, cap);
        if (n != st.st_size) n = -1;
    }
    close(fd);
    return n;
}

static int64_t millis(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int capture_cancelled(void) {
    sigset_t pending;
    return sigpending(&pending) || sigismember(&pending, SIGINT) ||
           sigismember(&pending, SIGTERM) || sigismember(&pending, SIGHUP);
}

// Keep output in memory only. Overflow, timeout and signals block the move.
int sweep_capture_child(char *const argv[], char *result, size_t cap, size_t *length, int timeout, int from_root, const sigset_t *mask) {
    int64_t start = millis();
    if (start < 0 || capture_cancelled()) return -1;
    int pipefd[2];
    if (pipe(pipefd)) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        char *const env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C",
            "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0", NULL};
        if (setpgid(0, 0) || (from_root && chdir("/"))) _exit(127);
        close(pipefd[0]);
        int nullfd = open("/dev/null", O_RDONLY);
        if (nullfd < 0 || dup2(nullfd, STDIN_FILENO) < 0) _exit(127);
        if (nullfd != STDIN_FILENO) close(nullfd);
        if (sigprocmask(SIG_SETMASK, mask, NULL)) _exit(127);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0 || dup2(pipefd[1], STDERR_FILENO) < 0) _exit(127);
        close(pipefd[1]);
        execve(argv[0], argv, env);
        _exit(127);
    }
    close(pipefd[1]);
    if (pid < 0) { close(pipefd[0]); return -1; }
    size_t used = 0;
    while (used < cap) {
        struct pollfd input = { .fd = pipefd[0], .events = POLLIN };
        int64_t now = millis();
        if (capture_cancelled() || now < start || now - start >= timeout) break;
        int remaining = (int)(timeout - (now - start));
        int ready = poll(&input, 1, remaining > 100 ? 100 : remaining);
        if (!ready || (ready < 0 && errno == EINTR)) continue;
        if (ready < 0) break;
        ssize_t got = read(pipefd[0], result + used, cap - used);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { used = cap; break; }
        if (!got) goto finished;
        used += (size_t)got;
    }
    // Overflow or a deadline failure is a refusal.
    // Stop only our child and descendants in its private process group.
    kill(-pid, SIGKILL);
    kill(pid, SIGKILL);
    close(pipefd[0]);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    return -1;
finished:
    close(pipefd[0]);
    int status;
    for (;;) {
        pid_t rc = waitpid(pid, &status, WNOHANG);
        if (rc == pid) break;
        if (rc < 0 && errno != EINTR) return -1;
        int64_t now = millis();
        if (capture_cancelled() || now < start || now - start >= timeout) {
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
            return -1;
        }
        usleep(1000);
    }
    *length = used;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// Homebrew must restore surviving links before pending cancellation is sent.
// Keep one mask per operation and pass the original mask to the exec child.
int sweep_capture_block(sigset_t *previous) {
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGHUP);
    return sigprocmask(SIG_BLOCK, &signals, previous);
}

// Defer terminal cancellation until the private process group has been
// stopped and reaped. Restoring the caller's mask delivers pending signals.
static int capture(char *const argv[], char *result, size_t cap, size_t *length, int timeout, int from_root) {
    sigset_t previous;
    if (sweep_capture_block(&previous)) return -1;
    int status = sweep_capture_child(argv, result, cap, length, timeout, from_root, &previous);
    if (sigprocmask(SIG_SETMASK, &previous, NULL)) return -1;
    return status;
}

// Shared by maintenance operations. No inherited overrides or working directory.
int sweep_capture_root(char *const argv[], char *result, size_t cap, size_t *length, int timeout) {
    return capture(argv, result, cap, length, timeout, 1);
}

static int probe(char *const argv[], const char *expected) {
    char result[64];
    size_t used = 0;
    int status = capture(argv, result, sizeof result, &used, expected ? 15000 : 1000, 0);
    if (!expected) return status == 1 && used == 0;
    // lsof +D may exit 1 if some files are not open. Require our own PID.
    return (status == 0 || (*expected && status == 1)) &&
        used == strlen(expected) && !memcmp(result, expected, used);
}

// Gemini can run under Node, and the browser under a generic Chromium
// executable. Match the profile argument too. A direct quarantine command
// can match its own path, so accept only no matches or exactly our PID.
int32_t sweep_q_antigravity_idle(void) {
    if (!geteuid() || geteuid() != getuid()) return 0;
    char user[32], self[32], result[64];
    snprintf(user, sizeof user, "%lu", (unsigned long)geteuid());
    snprintf(self, sizeof self, "%ld\n", (long)getpid());
    char *argv[] = {"/usr/bin/pgrep", "-if", "-u", user,
        "antigravity-browser-profile|/Antigravity[.]app/|(^|[ /])(gemini|antigravity)( |$|[.])", NULL};
    size_t n = 0;
    int status = capture(argv, result, sizeof result, &n, 1000, 0);
    return (status == 1 && !n) ||
           (status == 0 && n == strlen(self) && !memcmp(result, self, n));
}

struct cwd_entry { pid_t pid, parent; int shell, inside; };

// Parse only cwd records. Ignore Sweep and its uninterrupted chain of
// launching shells, never sibling shells or non-shell ancestors.
static int cwd_clear(char *data, const char *path) {
    struct cwd_entry rows[8192];
    size_t count = 0, len = strlen(path);
    int seen = 0;
    char *rest = data;
    while (*rest) {
        if (count == sizeof rows / sizeof *rows) return 0;
        char *pid = strsep(&rest, "\n");
        // Process fields are tagged, not ordered. Older lsof versions
        // also emit an f field even when it was not requested.
        char *parent = NULL, *cmd = NULL;
        for (int i = 0; i < 2; i++) {
            char *field = strsep(&rest, "\n");
            if (!field || !*field || !field[1]) return 0;
            if (*field == 'R' && !parent) parent = field;
            else if (*field == 'c' && !cmd) cmd = field;
            else return 0;
        }
        char *cwd = strsep(&rest, "\n");
        if (cwd && !strcmp(cwd, "fcwd")) cwd = strsep(&rest, "\n");
        if (!rest || *pid != 'p' || *cwd != 'n' || cwd[1] != '/') return 0;
        char *end;
        long id = strtol(pid+1, &end, 10);
        if (*end || id <= 0 || id > INT_MAX) return 0;
        long ppid = strtol(parent+1, &end, 10);
        if (*end || !parent[1] || ppid < 0 || ppid > INT_MAX) return 0;
        int shell = 0;
        const char *names[] = {"bash","zsh","sh","dash","ksh","fish","tcsh","csh"};
        for (size_t j = 0; j < sizeof names / sizeof *names; j++)
            if (!strcmp(cmd + 1, names[j])) shell = 1;
        if (id == getpid()) { seen = 1; continue; }
        ++cwd;
        rows[count++] = (struct cwd_entry){(pid_t)id, (pid_t)ppid, shell,
            !strncmp(cwd, path, len) && (!cwd[len] || cwd[len] == '/')};
    }
    pid_t ancestor = getppid();
    for (int depth = 0; depth < 64 && ancestor > 1; depth++) {
        size_t i = 0;
        while (i < count && rows[i].pid != ancestor) i++;
        if (i == count || !rows[i].shell) break;
        rows[i].inside = 0;
        ancestor = rows[i].parent;
    }
    for (size_t i = 0; i < count; i++) if (rows[i].inside) return 0;
    return seen;
}

static int project_idle(char *path, char *user) {
    char actual[PATH_MAX], encoded[4 * PATH_MAX];
    if (!realpath(path, actual)) return 0;
    // lsof escapes non-ASCII bytes and backslashes in the C locale.
    char *out = encoded;
    for (unsigned char *p = (unsigned char *)actual; *p; ++p) {
        if (*p < 32 || *p == 127) return 0;
        if (*p >= 128) out += snprintf(out, 5, "\\x%02x", *p);
        else { if (*p == '\\') *out++ = '\\'; *out++ = *p; }
    }
    *out = 0;
#ifdef __APPLE__
    char *program = "/usr/sbin/lsof";
#else
    char *program = "/usr/bin/lsof";
#endif
    char *argv[] = {program, "-nP", "-a", "-u", user, "-d", "cwd", "-FpcRn", NULL};
    size_t cap = 2 * 1024 * 1024, n = 0;
    char *data = malloc(cap);
    if (!data) return 0;
    int ok = capture(argv, data, cap, &n, 3000, 1) == 0 && n && !memchr(data, 0, n);
    data[n] = 0;
    if (ok) ok = cwd_clear(data, encoded);
    free(data);
    return ok;
}

// pgrep emits only PIDs. Never collect command lines, read the environment
// of another process or pass project names through a shell.
static char *pattern_path(char *dst, const char *path) {
    for (; *path; path++) {
        if (strchr(".^$*+?()[]{}|\\", *path)) *dst++ = '\\';
        *dst++ = *path;
    }
    return dst;
}

int32_t sweep_q_runtime_idle(const uint8_t *raw, size_t n, int32_t project) {
    if (!geteuid() || geteuid() != getuid() || n < 2 || n >= PATH_MAX || raw[0] != '/') return 0;
    for (size_t i = 0; i < n; i++) if (raw[i] < 32 || raw[i] == 127) return 0;
    char path[PATH_MAX], pattern[6 * PATH_MAX + 64], user[32];
    memcpy(path, raw, n);
    path[n] = 0;
    const char *name = path;
#ifdef __APPLE__
    // An unanchored /var/... also matches its /private/var/... spelling.
    if (!strncasecmp(path, "/private/var/", 13) || !strncasecmp(path, "/private/tmp/", 13) ||
        !strncasecmp(path, "/private/etc/", 13)) name += 8;
#endif
    pattern[0] = '(';
    char *end = pattern_path(pattern + 1, name);
#ifdef __APPLE__
    // Command-line and directory names may differ in Unicode composition.
    int ascii = 1;
    for (size_t i = 0; i < n; i++) if (raw[i] >= 128) ascii = 0;
    if (!ascii) {
        CFMutableStringRef text = CFStringCreateMutable(NULL, 0);
        if (!text) return 0;
        CFStringAppendCString(text, name, kCFStringEncodingUTF8);
        char form[PATH_MAX];
        for (int i = 0; i < 2; i++) {
            CFStringNormalize(text, i ? kCFStringNormalizationFormC : kCFStringNormalizationFormD);
            if (!CFStringGetCString(text, form, sizeof form, kCFStringEncodingUTF8) || !form[0]) {
                CFRelease(text);
                return 0;
            }
            if (strcmp(form, name)) {
                *end++ = '|';
                end = pattern_path(end, form);
            }
        }
        CFRelease(text);
    }
#endif
    strcpy(end, ")([^[:alnum:]._-]|$)");
    snprintf(user, sizeof user, "%lu", (unsigned long)geteuid());
    char *argv[] = {"/usr/bin/pgrep", "-if", "-u", user, pattern, NULL};
    return (!project || project_idle(path, user)) && probe(argv, NULL);
}

int32_t sweep_q_idle(const uint8_t *path, size_t n) {
    char p[PATH_MAX], self[32];
    if (!n || n >= sizeof p || path[0] != '/' || memchr(path, 0, n)) return 0;
    memcpy(p, path, n);
    p[n] = 0;
    // The pinned artifact descriptor must itself be visible. Any other PID
    // indicates an open file, current working directory, or executable.
    snprintf(self, sizeof self, "%ld\n", (long)getpid());
#ifdef __APPLE__
    char *program = "/usr/sbin/lsof";
#else
    char *program = "/usr/bin/lsof";
#endif
    char *argv[] = {program, "-nP", "-t", "+D", p, NULL};
    return probe(argv, self);
}

int32_t sweep_q_untracked(const uint8_t *path, size_t n, const uint8_t *file, size_t size) {
    char p[PATH_MAX], spec[NAME_MAX + 32] = ":(icase,literal)";
    size_t prefix = strlen(spec);
    if (!n || n >= sizeof p || path[0] != '/' || memchr(path, 0, n) ||
        !leaf(spec + prefix, file, size)) return 0;
    memcpy(p, path, n);
    p[n] = 0;
    // Detect worktrees and repositories even when the artifact's parent
    // has no manifest at the repository root.
    struct stat st;
    for (size_t len = n;;) {
        char check[PATH_MAX + 6];
        snprintf(check, sizeof check, "%.*s/.git", (int)len, p);
        if (!lstat(check, &st)) break;
        if (errno != ENOENT) return 0;
        if (!len) return 1;
        while (len && p[--len] != '/') {}
    }
    char *argv[] = {"/usr/bin/git", "-C", p, "-c", "core.fsmonitor=false",
        "ls-files", "-z", "--", spec, NULL};
    return probe(argv, "");
}

// Revalidate the source at the point of mutation. Never emulate no-replace
// with a separate existence check or a cross-filesystem copy.
int32_t sweep_q_move(uint64_t from, const uint8_t *src, size_t ns,
                     uint64_t to, const uint8_t *dst, size_t nd,
                     const uint64_t *expected, size_t count) {
    char a[NAME_MAX + 1], b[NAME_MAX + 1];
    struct stat st;
    uint64_t current[6];
    if (count != 6 || !leaf(a, src, ns) || !leaf(b, dst, nd) ||
        fstatat(fdof(from), a, &st, AT_SYMLINK_NOFOLLOW) || !owner(&st) ||
        !(S_ISDIR(st.st_mode) || (S_ISREG(st.st_mode) && st.st_nlink == 1)))
        return 0;
    stamp(&st, current);
    if (memcmp(expected, current, sizeof current)) return 0;
#ifdef __APPLE__
    return !renameatx_np(fdof(from), a, fdof(to), b, RENAME_EXCL);
#else
    return !renameat2(fdof(from), a, fdof(to), b, RENAME_NOREPLACE);
#endif
}

int32_t sweep_q_present(uint64_t dir, const uint8_t *name, size_t n) {
    char s[NAME_MAX + 1];
    struct stat st;
    if (!leaf(s, name, n)) return -1;
    if (!fstatat(fdof(dir), s, &st, AT_SYMLINK_NOFOLLOW)) return 1;
    return errno == ENOENT ? 0 : -1;
}

// Inspect a direct child only. Keep the candidate open across the lsof
// probe so that "no result" is never interpreted as "unused".
int32_t sweep_q_candidate(uint64_t parent, const uint8_t *name, size_t n,
                          const uint8_t *path, size_t len, int32_t directory,
                          uint64_t *out, size_t count) {
    char child[NAME_MAX + 1], absolute[PATH_MAX];
    if (count != 6 || !leaf(child, name, n) || !len || len >= PATH_MAX ||
        path[0] != '/' || memchr(path, 0, len)) return 0;
    memcpy(absolute, path, len);
    absolute[len] = 0;
    struct stat st;
    if (fstatat(fdof(parent), child, &st, AT_SYMLINK_NOFOLLOW) || !owner(&st) ||
        (directory ? !S_ISDIR(st.st_mode) : (!S_ISREG(st.st_mode) || st.st_nlink != 1))) return 0;
#ifdef __APPLE__
    if (st.st_flags & SF_DATALESS) return 0;
#endif
    int fd = openat(fdof(parent), child, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    struct stat pinned;
    int ok = !fstat(fd, &pinned) && pinned.st_ino == st.st_ino && pinned.st_dev == st.st_dev;
    if (ok && directory) ok = sweep_q_idle(path, len);
    else if (ok) {
        char self[32];
        snprintf(self, sizeof self, "%ld\n", (long)getpid());
        char *argv[] = {"/usr/sbin/lsof", "-nP", "-t", "--", absolute, NULL};
        ok = probe(argv, self);
    }
    close(fd);
    struct stat visible;
    if (ok && (lstat(absolute, &visible) || visible.st_dev != pinned.st_dev ||
               visible.st_ino != pinned.st_ino)) return 0;
    if (ok) stamp(&st, out);
    return ok;
}

// Untracked alone is insufficient for irreversible removal.
int32_t sweep_q_ignored(const uint8_t *path, size_t n, const uint8_t *file, size_t size) {
    char p[PATH_MAX], name[NAME_MAX + 2];
    if (!n || n >= sizeof p || path[0] != '/' || memchr(path, 0, n) ||
        !leaf(name, file, size)) return 0;
    memcpy(p, path, n);
    p[n] = 0;
    // A trailing slash preserves directory-only rules after the move.
    name[size] = '/';
    name[size + 1] = 0;
    char *argv[] = {"/usr/bin/git", "-C", p, "-c", "core.fsmonitor=false",
                    "check-ignore", "-q", "--", name, NULL};
    return probe(argv, "");
}

// Compare with the running image, not just the executable pathname. The
// on-disk executable may already have been replaced by another process.
static int running_image(const struct stat *st) {
#ifdef __APPLE__
    struct proc_regionwithpathinfo region;
    uint64_t address = (uintptr_t)_dyld_get_image_header(0);
    if (!address || proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO, address,
                                 &region, sizeof region) != (int)sizeof region) return 0;
    return region.prp_vip.vip_vi.vi_stat.vst_dev == (uint32_t)st->st_dev &&
           region.prp_vip.vip_vi.vi_stat.vst_ino == st->st_ino;
#else
    struct stat image;
    return !stat("/proc/self/exe", &image) &&
           image.st_dev == st->st_dev && image.st_ino == st->st_ino;
#endif
}

static const char *const launchers[] = { "mo", "mole", "sweep" };

static int launcher_stamp(int fd, int index, uint64_t *out) {
    struct stat st;
    const char *name = launchers[index];
    if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) ||
        st.st_uid != geteuid() || st.st_nlink != 1) return 0;
    if (index == 2) {
        if (!S_ISREG(st.st_mode) || (st.st_mode & 06022) || !running_image(&st)) return 0;
    } else {
        const char target[] = "../sweep";
        char text[sizeof target];
        if (!S_ISLNK(st.st_mode) ||
            readlinkat(fd, name, text, sizeof text) != (ssize_t)sizeof target - 1 ||
            memcmp(text, target, sizeof target - 1)) return 0;
    }
    stamp(&st, out);
    return 1;
}

// A repair may fill absent names only. A dangling symlink or unrelated
// entry is never permission to replace it, even inside a verified package.
static int launcher_inventory(uint64_t root, uint64_t compat, uint64_t *out, size_t count) {
    struct stat dir, sub, entry;
    if (count != 18 || fstat(fdof(root), &dir) || !owner(&dir) ||
        fstat(fdof(compat), &sub) || !owner(&sub) || dir.st_dev != sub.st_dev ||
        fstatat(fdof(root), "compat", &entry, AT_SYMLINK_NOFOLLOW) ||
        sub.st_ino != entry.st_ino || sub.st_dev != entry.st_dev) return -1;
    int missing = 0;
    for (int i = 0; i < 3; i++) {
        int fd = fdof(i == 2 ? root : compat);
        if (i < 2 && fstatat(fd, launchers[i], &entry, AT_SYMLINK_NOFOLLOW) && errno == ENOENT) {
            missing |= 1 << i;
            memset(out + 6*i, 0, 6*sizeof *out);
            continue;
        }
        if (!launcher_stamp(fd, i, out + 6*i) || out[6*i] != (uint64_t)dir.st_dev) return -1;
    }
    return missing;
}

int32_t sweep_q_launchers(uint64_t root, uint64_t compat, uint64_t *out, size_t count) {
    return launcher_inventory(root, compat, out, count) == 0;
}

int32_t sweep_q_alias_plan(uint64_t root, uint64_t compat, uint64_t *out, size_t count) {
    return launcher_inventory(root, compat, out, count);
}

int32_t sweep_q_alias_repair(uint64_t root, uint64_t compat, const uint64_t *expected, size_t count) {
    uint64_t current[18];
    int missing = launcher_inventory(root, compat, current, count);
    if (!geteuid() || missing <= 0 || memcmp(current, expected, sizeof current)) return 0;
    for (int i = 0; i < 2; i++) {
        if ((missing & (1 << i)) && symlinkat("../sweep", fdof(compat), launchers[i])) return 0;
    }
    return sweep_q_launchers(root, compat, current, count) &&
        !memcmp(current + 12, expected + 12, 6*sizeof *expected);
}

// Stage exactly three reviewed launchers under a fresh private directory.
// Preserve the stage on any failure. Never follow links or recurse into
// package contents, which can include unrelated, user-created files.
int32_t sweep_q_retire(uint64_t root, uint64_t compat, const uint64_t *expected,
                       size_t count, uint8_t *token, size_t n) {
    uint64_t current[18];
    if (!geteuid() || !sweep_q_launchers(root, compat, current, count) ||
        memcmp(expected, current, sizeof current) || !sweep_q_new(root, token, n)) return 0;
    char ticket[33];
    memcpy(ticket, token, 32);
    ticket[32] = 0;
    int stage = openat(fdof(root), ticket, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (stage < 0) return -1;
    struct stat dir, child;
    int result = -1;
    if (fstat(stage, &dir) || !owner(&dir) || (dir.st_mode & 0777) != 0700) goto done;
    for (int i = 0; i < 3; i++) {
        int src = fdof(i == 2 ? root : compat);
        const char *name = launchers[i];
        if (!launcher_stamp(src, i, current) || memcmp(current, expected + 6*i, 6*sizeof *current)) goto done;
#ifdef __APPLE__
        if (renameatx_np(src, name, stage, name, RENAME_EXCL)) goto done;
#else
        if (renameat2(src, name, stage, name, RENAME_NOREPLACE)) goto done;
#endif
        if (!launcher_stamp(stage, i, current) || memcmp(current, expected + 6*i, 4*sizeof *current)) goto done;
    }
    for (int i = 0; i < 3; i++)
        if (!launcher_stamp(stage, i, current) || memcmp(current, expected + 6*i, 4*sizeof *current) ||
            unlinkat(stage, launchers[i], 0)) goto done;
    if (!fstatat(fdof(root), ticket, &child, AT_SYMLINK_NOFOLLOW) &&
        dir.st_dev == child.st_dev && dir.st_ino == child.st_ino &&
        !unlinkat(fdof(root), ticket, AT_REMOVEDIR)) result = 1;
done:
    close(stage);
    return result;
}
