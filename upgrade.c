// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE 1
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern int32_t sweep_q_launchers(uint64_t, uint64_t, uint64_t *, size_t);
extern uint64_t sweep_clock_ms(void);
extern uint64_t sweep_open(uint64_t, const uint8_t *, size_t);
extern void sweep_close(uint64_t);

// Run only fixed tools with sanitized environments and bounded output.
// All work is relative to the private stage, including the version probe.
static int run_once(int stage, char **args, int in, int out, rlim_t limit, int *code) {
    if (in >= 0 && lseek(in, 0, SEEK_SET) < 0) return 0;
    if (out >= 0 && (ftruncate(out, 0) || lseek(out, 0, SEEK_SET) < 0)) return 0;
    uint64_t start = sweep_clock_ms();
    if (!start) return 0;
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
        int null = open("/dev/null", O_RDWR);
        struct rlimit max = {limit, limit};
        if (null < 0 || fchdir(stage) || setpgid(0, 0) || setrlimit(RLIMIT_FSIZE, &max) ||
            dup2(in < 0 ? null : in, STDIN_FILENO) < 0 ||
            dup2(out < 0 ? null : out, STDOUT_FILENO) < 0 ||
            dup2(null, STDERR_FILENO) < 0) _exit(127);
        execve(args[0], args, env);
        _exit(127);
    }
    for (;;) {
        int status;
        pid_t rc = waitpid(pid, &status, WNOHANG);
        if (rc == pid) {
            if (!WIFEXITED(status)) return 0;
            *code = WEXITSTATUS(status);
            return *code == 0;
        }
        if (rc < 0 && errno != EINTR) return 0;
        if (sweep_clock_ms() - start > 65000) {
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
            return 0;
        }
        usleep(10000);
    }
}

// Only retry transient curl failures, as in Mole's curl_download_with_retry.
// Each run truncates and rewinds the same private archive descriptor.
static int run(int stage, char **args, int in, int out, rlim_t limit) {
    for (int attempt = 0; ; ++attempt) {
        int code = -1;
        if (run_once(stage, args, in, out, limit, &code)) return 1;
        if (attempt >= 2 || strcmp(args[0], "/usr/bin/curl")) return 0;
        switch (code) {
        case 6: case 7: case 18: case 28: case 35: case 52: case 55: case 56:
            if (sleep(1)) return 0;
            break;
        default: return 0;
        }
    }
}

// Anonymous scratch files cannot be redirected by a renamed pathname.
static int scratch(int stage, const char *name) {
    int fd = openat(stage, name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd >= 0 && unlinkat(stage, name, 0)) { close(fd); return -1; }
    return fd;
}

static int matches(int fd, const char *prefix) {
    char text[128];
    size_t n = strlen(prefix);
    return n && n < sizeof text && pread(fd, text, n, 0) == (ssize_t)n && !memcmp(text, prefix, n);
}

static int pinned(int dir, const struct stat *expected) {
    struct stat st;
    return !fstatat(dir, "sweep", &st, AT_SYMLINK_NOFOLLOW) &&
           st.st_dev == expected->st_dev && st.st_ino == expected->st_ino &&
           st.st_nlink == 1 && st.st_size == expected->st_size &&
           st.st_mode == expected->st_mode && st.st_uid == geteuid();
}

// A same-size edit after verification changes the status-change timestamp.
// Do not compare it after the exchange, which itself changes that timestamp.
static int unchanged(int dir, const struct stat *expected) {
    struct stat now;
    if (fstatat(dir, "sweep", &now, AT_SYMLINK_NOFOLLOW)) return 0;
#ifdef __APPLE__
    struct timespec a = expected->st_ctimespec, b = now.st_ctimespec;
#else
    struct timespec a = expected->st_ctim, b = now.st_ctim;
#endif
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec && pinned(dir, expected);
}

// Only after the archive matches GitHub's SHA-256 may tar stream the
// requested binary. No other member or archive permission is installed.
static int prepare(int stage, int archive, int output, char *url, char *member,
                   const char *digest, const char *version, struct stat *candidate) {
    char *fetch[] = {"/usr/bin/curl", "-q", "--proto", "=https", "--proto-redir", "=https",
        "-fsSL", "--connect-timeout", "10", "--max-time", "60", "--max-filesize", "33554432", url, NULL};
    char *hash[] = {"/usr/bin/shasum", "-a", "256", NULL};
    char *extract[] = {"/usr/bin/tar", "-xOzf", "-", member, NULL};
    if (!run(stage, fetch, -1, archive, 33554432) ||
        !run(stage, hash, archive, output, 1024) || !matches(output, digest)) return 0;
    int dst = openat(stage, "sweep", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (dst < 0) return 0;
    int ok = run(stage, extract, archive, dst, 67108864) && !fchmod(dst, 0755) &&
             !fsync(dst) && !fstat(dst, candidate) && candidate->st_size > 0;
    if (close(dst) || !ok || !unchanged(stage, candidate)) return 0;
#ifdef __APPLE__
    char *sign[] = {"/usr/bin/codesign", "--verify", "--strict", "./sweep", NULL};
    if (!run(stage, sign, -1, -1, 8192)) return 0;
#endif
    char *check[] = {"./sweep", "--version", NULL};
    return unchanged(stage, candidate) && run(stage, check, -1, output, 8192) &&
           matches(output, version) && unchanged(stage, candidate);
}

// A pinned descriptor survives a rename, but the advertised installation
// and rollback paths must also still lead to these exact directories.
static int directory_matches(int fd, const struct stat *named) {
    struct stat held;
    return !fstat(fd, &held) && S_ISDIR(named->st_mode) &&
           held.st_dev == named->st_dev && held.st_ino == named->st_ino &&
           held.st_uid == geteuid() && !(held.st_mode & 0022);
}

static int layout_pinned(int install, int aliases, int stage, const uint8_t *path, size_t len,
                         const char *ticket) {
    uint64_t current = sweep_open(0, path, len); // O_NOFOLLOW for each component.
    if (!current) return 0;
    int fd = dirfd((DIR *)(uintptr_t)current);
    struct stat entry;
    int ok = !fstat(fd, &entry) && directory_matches(install, &entry) &&
             !fstatat(fd, "compat", &entry, AT_SYMLINK_NOFOLLOW) && directory_matches(aliases, &entry) &&
             !fstatat(fd, ticket, &entry, AT_SYMLINK_NOFOLLOW) && directory_matches(stage, &entry) &&
             (entry.st_mode & 0777) == 0700;
    sweep_close(current);
    return ok;
}

int32_t sweep_q_upgrade(uint64_t root, uint64_t compat, const uint64_t *files, size_t count,
                        uint64_t folder, const uint8_t *path, size_t len, const uint8_t *token, size_t nt,
                        const uint8_t *version, size_t nv,
                        const uint8_t *name, size_t nn, const uint8_t *digest, size_t nd) {
    uint64_t now[18];
    if (!len || path[0] != '/' || nt != 32 || memchr(token, '/', nt) || memchr(token, 0, nt)) return 0;
    char ticket[33];
    memcpy(ticket, token, nt);
    ticket[nt] = 0;
    if (!geteuid() || !nv || nv > 48 || !nn || nn > 80 || nd != 64 ||
        !sweep_q_launchers(root, compat, now, count) || memcmp(now, files, sizeof now)) return 0;
    int stage = dirfd((DIR *)(uintptr_t)folder), install = dirfd((DIR *)(uintptr_t)root);
    int aliases = dirfd((DIR *)(uintptr_t)compat);
    struct stat dir, candidate, previous;
    if (fstat(stage, &dir) || (uint64_t)dir.st_dev != now[0] ||
        !layout_pinned(install, aliases, stage, path, len, ticket) ||
        fstatat(install, "sweep", &previous, AT_SYMLINK_NOFOLLOW) ||
        (uint64_t)previous.st_dev != files[12] || previous.st_ino != files[13]) return 0;
    char url[256], member[96], hash[65], label[64];
    snprintf(url, sizeof url, "https://github.com/iarmankhan/sweep/releases/download/v%.*s/%.*s.tar.gz",
             (int)nv, version, (int)nn, name);
    snprintf(member, sizeof member, "%.*s/sweep", (int)nn, name);
    snprintf(label, sizeof label, "sweep %.*s\n", (int)nv, version);
    memcpy(hash, digest, 64);
    hash[64] = 0;
    int archive = scratch(stage, "archive");
    int output = scratch(stage, "output");
    int ok = archive >= 0 && output >= 0 && prepare(stage, archive, output, url, member, hash, label, &candidate);
    if (archive >= 0) close(archive);
    if (output >= 0) close(output);
    if (!ok || !sweep_q_launchers(root, compat, now, count) || memcmp(now, files, sizeof now) ||
        !unchanged(stage, &candidate) || !layout_pinned(install, aliases, stage, path, len, ticket)) return 0;
#ifdef __APPLE__
    if (renameatx_np(install, "sweep", stage, "sweep", RENAME_SWAP)) return 0;
#else
    if (renameat2(install, "sweep", stage, "sweep", RENAME_EXCHANGE)) return 0;
#endif
    if (!pinned(install, &candidate) || !pinned(stage, &previous) ||
        !layout_pinned(install, aliases, stage, path, len, ticket)) return -1;
    return 1;
}
