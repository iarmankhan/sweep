// SPDX-License-Identifier: GPL-3.0-only
// Only edit Sweep's private overlay. Never rewrite a Mole configuration file.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE 1
#endif
#ifdef __APPLE__
#include <copyfile.h>
#else
#include <sys/xattr.h>
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

static const char *filename(int32_t key) {
    switch (key) {
        case 0: return "purge_paths";
        case 1: return "whitelist";
        case 2: return "whitelist_optimize";
        case 3: return "whitelist_checks";
        case 4: return "status_prefs";
        default: return NULL;
    }
}

static int64_t read_setting(int folder, int32_t key, uint8_t *buf, size_t cap) {
    if (!filename(key)) return -2;
    int fd = openat(folder, filename(key), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? -1 : -2;
    struct stat st;
    size_t used = 0;
    int valid = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid()
                && !(st.st_mode & 0022);
    while (valid && used < cap) {
        ssize_t n = read(fd, buf + used, cap - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) valid = 0;
        if (n <= 0) break;
        used += n;
    }
    close(fd);
    return valid && used < cap ? (int64_t)used : -2;
}

int64_t sweep_paths(uint64_t dir, int32_t key, uint8_t *buf, size_t cap) {
    return read_setting(dirfd((DIR *)(uintptr_t)dir), key, buf, cap);
}

static int open_owned_child(int parent, const char *name) {
    int fd = openat(parent, name, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    return fd;
}

static int owned_child(int parent, const char *name) {
    if (mkdirat(parent, name, 0700) && errno != EEXIST) return -1;
    return open_owned_child(parent, name);
}

// Only first use of an explicitly configured editor creates a Mole file.
// Exclusive creation leaves a racing settings file untouched.
int sweep_create_paths_template(uint64_t home) {
    static const char text[] =
        "# Mole purge paths. Add one local project directory per line.\n"
        "# Example: ~/Projects\n"
        "# An empty list previews default roots. Sweep requires explicit roots for moves.\n";
    int root = dirfd((DIR *)(uintptr_t)home);
    struct stat st;
    if (fstat(root, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) return 0;
    int config = owned_child(root, ".config");
    if (config < 0) return 0;
    int folder = owned_child(config, "mole");
    close(config);
    if (folder < 0) return 0;
    int fd = openat(folder, "purge_paths", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    close(folder);
    if (fd < 0) return 0;
    int ok = write(fd, text, sizeof text - 1) == (ssize_t)(sizeof text - 1) && !fsync(fd);
    return !close(fd) && ok;
}

int32_t sweep_settings_save(uint64_t home, int32_t key, const uint8_t *old, size_t len,
                             const uint8_t *data, size_t size) {
    uint8_t previous[65536];
    if (key < 0 || (key > 2 && key != 4) || size >= sizeof previous) return 0;
    int config = owned_child(dirfd((DIR *)(uintptr_t)home), ".config");
    if (config < 0) return 0;
    int folder = owned_child(config, "sweep");
    close(config);
    if (folder < 0) return 0;
    int ok = 0;
    if (flock(folder, LOCK_EX | LOCK_NB)) goto done;
    int64_t n = read_setting(folder, key, previous, sizeof previous);
    if ((n < 0 && (n != -1 || len)) || (n >= 0 && ((size_t)n != len || (len && memcmp(previous, old, len))))) goto done;
    char tmp[64];
    snprintf(tmp, sizeof tmp, ".edit-%ld-%d", (long)getpid(), key);
    int fd = openat(folder, tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) goto done;
    size_t used = 0;
    while (used < size) {
        ssize_t written = write(fd, data + used, size - used);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) break;
        used += written;
    }
    int synced = used == size && !fsync(fd);
    if (!close(fd) && synced && !renameat(folder, tmp, folder, filename(key))) ok = 1;
    if (!ok) unlinkat(folder, tmp, 0);
done:
    close(folder);
    return ok;
}

// Append only summary counters to a private, bounded log. Never replace a
// pre-existing file, follow a link, or include names from scanned folders.
static int append_summary(uint64_t home, const char *subdir, const char *file, const char *line, size_t n) {
    struct stat st;
    int root = dirfd((DIR *)(uintptr_t)home);
    if (fstat(root, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) return 0;
    int library = owned_child(root, "Library");
    if (library < 0) return 0;
    int logs = owned_child(library, "Logs");
    close(library);
    if (logs < 0) return 0;
    int folder = owned_child(logs, subdir);
    close(logs);
    if (folder < 0) return 0;
    int fd = openat(folder, file, O_WRONLY | O_APPEND | O_CREAT |
                    O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    close(folder);
    if (fd < 0) return 0;
    int ok = !flock(fd, LOCK_EX | LOCK_NB) &&
        !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 0077) &&
        st.st_nlink == 1 && st.st_size >= 0 && (uint64_t)st.st_size <= 1048576 - n && write(fd, line, n) == (ssize_t)n;
    close(fd);
    return ok;
}

struct report_path { const char *parent, *dir, *name, *header; };
static const struct report_path preview = {".config", "mole", "clean-list.txt", "# Sweep cleanup preview v1\n"};
static const struct report_path notice = {".cache", "sweep", "update", "# Sweep update v1\n"};

static int still_named(int parent, const char *name, int fd) {
    struct stat visible, held;
    return !fstat(fd, &held) && !fstatat(parent, name, &visible, AT_SYMLINK_NOFOLLOW) &&
           held.st_dev == visible.st_dev && held.st_ino == visible.st_ino;
}

static int private_report_mode(int fd) {
    struct stat st;
#ifdef __APPLE__
    // Extended access may survive mode 0600. Refuse inherited ACLs before
    // writing any path, including to a temporary file.
    filesec_t security = filesec_init();
    if (!security) return 0;
    int acl = 1;
    int ok = !fstatx_np(fd, &st, security) &&
             !filesec_query_property(security, FILESEC_ACL, &acl) && !acl;
    filesec_free(security);
    if (!ok) return 0;
#else
    if (fstat(fd, &st)) return 0;
#endif
    return S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0600 && st.st_nlink == 1 && st.st_size <= 1048576;
}

static int private_report(int fd, const struct report_path *path) {
    char header[64];
    size_t n = strlen(path->header);
    return n <= sizeof header && private_report_mode(fd) &&
        pread(fd, header, n, 0) == (ssize_t)n && !memcmp(header, path->header, n);
}

static int staged_file(int parent, char tmp[64]) {
    uint64_t nonce;
#ifdef __APPLE__
    arc4random_buf(&nonce, sizeof nonce);
#else
    if (getentropy(&nonce, sizeof nonce)) return -1;
#endif
    snprintf(tmp, 64, ".sweep-stage-%016llx", (unsigned long long)nonce);
    return openat(parent, tmp, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
}

// Never replace an unseen file. On refresh the old file stays at the
// temporary name until the caller verifies its identity and contents.
static int publish_staged(int folder, const char *tmp, const char *name, int refresh) {
#ifdef __APPLE__
    return !renameatx_np(folder, tmp, folder, name, refresh ? RENAME_SWAP : RENAME_EXCL);
#else
    return !renameat2(folder, tmp, folder, name, refresh ? RENAME_EXCHANGE : RENAME_NOREPLACE);
#endif
}

static int save_report(uint64_t home, const uint8_t *data, size_t size, const struct report_path *path) {
    if (!home || !data || size < strlen(path->header) || size > 1048576 ||
        memcmp(data, path->header, strlen(path->header)) || memchr(data, 0, size)) return 0;
    int root = dirfd((DIR *)(uintptr_t)home);
    struct stat st;
    if (fstat(root, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) return 0;
    int config = owned_child(root, path->parent);
    if (config < 0) return 0;
    int folder = owned_child(config, path->dir);
    int previous = -1, fd = -1, ok = 0;
    char tmp[64];
    if (folder < 0 || flock(folder, LOCK_EX | LOCK_NB)) goto done;
    if (path == &notice && (fstat(folder, &st) || (st.st_mode & 0777) != 0700)) goto done;
    if (!fstatat(folder, path->name, &st, AT_SYMLINK_NOFOLLOW)) {
        if (!S_ISREG(st.st_mode)) goto done;
        previous = openat(folder, path->name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (previous < 0 || flock(previous, LOCK_EX | LOCK_NB) || !private_report(previous, path)) goto done;
    } else if (errno != ENOENT) goto done;

    fd = staged_file(folder, tmp);
    if (fd < 0 || !private_report_mode(fd)) goto done;
    size_t used = 0;
    while (used < size) {
        ssize_t n = write(fd, data + used, size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    if (fsync(fd) || !private_report(fd, path) || !still_named(root, path->parent, config) ||
        !still_named(config, path->dir, folder) || !still_named(folder, tmp, fd)) goto done;
    if (previous >= 0 && (!private_report(previous, path) || !still_named(folder, path->name, previous))) goto done;
    if (!publish_staged(folder, tmp, path->name, previous >= 0)) goto done;
    if (previous >= 0) {
        if (!private_report(previous, path) || !still_named(folder, tmp, previous)) {
            // A concurrent replacement won the race. Swap back only while
            // our new report is still visible. Never unlink the unknown file.
            if (!still_named(folder, path->name, fd) || !publish_staged(folder, tmp, path->name, 1))
                fprintf(stderr, "sweep: report changed during publication, inspect ~/%s/%s/%s\n", path->parent, path->dir, tmp);
            goto done;
        }
        if (unlinkat(folder, tmp, 0)) goto done;
    }
    ok = still_named(folder, path->name, fd) && private_report(fd, path);
done:
    if (fd >= 0) {
        if (!ok && still_named(folder, tmp, fd)) unlinkat(folder, tmp, 0);
        close(fd);
    }
    if (previous >= 0) close(previous);
    if (folder >= 0) close(folder);
    close(config);
    return ok;
}

int32_t sweep_clean_preview(uint64_t home, const uint8_t *data, size_t size) {
    return save_report(home, data, size, &preview);
}

int32_t sweep_q_notice_save(uint64_t home, const uint8_t *data, size_t size) {
    return size < 128 && save_report(home, data, size, &notice);
}

// Menu reads must never create a cache. Ignore notices from an older
// installation, a future timestamp or a check more than a day old.
int64_t sweep_q_notice_read(uint64_t home, uint64_t install, uint8_t *buf, size_t cap) {
    int root = dirfd((DIR *)(uintptr_t)home);
    struct stat st, binary;
    if (fstat(root, &st) || st.st_uid != geteuid() || (st.st_mode & 0022) ||
        fstatat(dirfd((DIR *)(uintptr_t)install), "sweep", &binary, AT_SYMLINK_NOFOLLOW)) return 0;
    int cache = open_owned_child(root, notice.parent);
    if (cache < 0) return 0;
    int dir = open_owned_child(cache, notice.dir);
    close(cache);
    if (dir < 0) return 0;
    int fd = -1;
    if (!fstat(dir, &st) && (st.st_mode & 0777) == 0700)
        fd = openat(dir, notice.name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(dir);
    if (fd < 0) return 0;
    time_t now = time(NULL);
    int64_t n = 0;
    if (private_report(fd, &notice) && !fstat(fd, &st) && st.st_mtime >= binary.st_mtime &&
        st.st_mtime <= now && now - st.st_mtime <= 86400 && st.st_size > 0 && (uint64_t)st.st_size < cap &&
        read(fd, buf, (size_t)st.st_size) == st.st_size) n = st.st_size;
    close(fd);
    return n;
}

int32_t sweep_clean_summary(uint64_t home, uint64_t count) {
    struct timespec now;
    struct tm tm;
    char stamp[32], line[256];
    if (!home || clock_gettime(CLOCK_REALTIME, &now) || !localtime_r(&now.tv_sec, &tm) ||
        !strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm)) return 0;
    int n = snprintf(line, sizeof line,
        "# ========== clean-dry-run run=%lld-%09ld-%ld session ended at %s, %llu items, 0B ==========\n",
        (long long)now.tv_sec, now.tv_nsec, (long)getpid(), stamp, (unsigned long long)count);
    return n > 0 && (size_t)n < sizeof line &&
        append_summary(home, "mole", "operations.log", line, (size_t)n);
}

int32_t sweep_debug_log(uint64_t home, uint64_t items, uint64_t bytes, uint64_t errors, int32_t preview) {
    struct utsname sys;
    if (uname(&sys)) return 0;
    char line[1024];
    int n = snprintf(line, sizeof line, "Mole Debug Session (Sweep) %lld\nUser: uid %lu\nArchitecture: %s\n"
                     "Clean %s inventory: %llu items, %llu logical bytes, %llu errors\n",
                     (long long)time(NULL), (unsigned long)geteuid(), sys.machine, preview ? "preview" : "interactive",
                     (unsigned long long)items, (unsigned long long)bytes, (unsigned long long)errors);
    return n > 0 && (size_t)n < sizeof line &&
        append_summary(home, "mole", "mole_debug_session.log", line, (size_t)n);
}

int32_t sweep_q_audit(uint64_t home, const uint8_t *ticket, size_t len, uint64_t bytes) {
    if (len != 32 || !ticket) return 0;
    for (size_t i = 0; i < len; ++i)
        if (!ticket[i] || !strchr("0123456789abcdef", ticket[i])) return 0;
    time_t now = time(NULL);
    char stamp[32], line[512];
    struct tm tm;
    if (now == (time_t)-1 || !localtime_r(&now, &tm) ||
        !strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm)) return 0;
    int n = snprintf(line, sizeof line,
        "[%s] [purge run=%.32s] REMOVED\n"
        "# ========== purge run=%.32s session ended at %s, 1 items, %lluB ==========\n",
        stamp, (const char *)ticket, (const char *)ticket, stamp, (unsigned long long)bytes);
    return n > 0 && (size_t)n < sizeof line &&
        append_summary(home, "sweep", "operations.log", line, (size_t)n);

}

enum completion_state { UNSAFE, AVAILABLE, SWEEP_SETUP, MOLE_SETUP };

// Recognize only standalone hooks emitted or accepted by Mole. A comment,
// alias, or another command mentioning completion must not count as setup.
static int completion_line(const char *line, int shell) {
    if (!strstr(line, " completion ")) return AVAILABLE;
    static const char *names[] = {"bash", "zsh", "fish"};
    static const char *commands[] = {"mo", "mole", "sweep"};
    static const char *hooks[] = {
        "eval \"$(%s completion %s)\"",
        "source <(%s completion %s)",
        "if output=\"$(%s completion %s 2>/dev/null)\"; then eval \"$output\"; fi",
        "%s completion %s | source",
        "set -l output (%s completion %s 2>/dev/null); and echo \"$output\" | source"
    };
    for (int i = 0; i < 3; i++) {
        for (int j = shell == 2 ? 3 : 0; j < (shell == 2 ? 5 : 3); j++) {
            char hook[128];
            snprintf(hook, sizeof hook, hooks[j], commands[i], names[shell]);
            if (!strcmp(line, hook)) return i == 2 ? SWEEP_SETUP : MOLE_SETUP;
        }
    }
    return AVAILABLE;
}

static int inspect_completion(int fd, int shell) {
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_nlink != 1 || (st.st_mode & 0022) || st.st_size > 1048576) return UNSAFE;
    int reader = dup(fd);
    if (reader < 0) return UNSAFE;
    FILE *stream = fdopen(reader, "r");
    if (!stream) { close(reader); return UNSAFE; }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int result = AVAILABLE, in_block = 0;
    while ((n = getline(&line, &cap, stream)) >= 0) {
        if (memchr(line, 0, n)) { result = UNSAFE; break; }
        while (n && strchr(" \t\r\n", line[n-1])) line[--n] = 0;
        char *text = line + strspn(line, " \t");
        if (!strcmp(text, "# Sweep shell completion")) {
            if (in_block) { result = UNSAFE; break; }
            in_block = 1;
        } else if (!strcmp(text, "# End Sweep shell completion")) {
            if (!in_block) { result = UNSAFE; break; }
            in_block = 0;
            result = SWEEP_SETUP;
        } else if (!in_block && result == AVAILABLE) result = completion_line(text, shell);
    }
    if (in_block || (n < 0 && !feof(stream))) result = UNSAFE;
    free(line);
    fclose(stream);
    return result;
}

static int profile(int parent, const char *name, int shell) {
    int fd = openat(parent, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? AVAILABLE : UNSAFE;
    int state = inspect_completion(fd, shell);
    close(fd);
    return state;
}

// Fish loads each alias on demand from a separate file. Leave existing
// completions in place, even when generated by another package manager.
static int fish_setup(int fish) {
    int state = profile(fish, "config.fish", 2);
    if (state != AVAILABLE) return state;
    int dir = open_owned_child(fish, "completions");
    if (dir < 0) return errno == ENOENT ? AVAILABLE : UNSAFE;
    struct stat st;
    const char *files[] = {"mo.fish", "mole.fish", "sweep.fish"};
    for (int i = 0; i < 3; i++) {
        if (!fstatat(dir, files[i], &st, AT_SYMLINK_NOFOLLOW)) {
            state = S_ISREG(st.st_mode) && st.st_size && st.st_nlink == 1 &&
                    st.st_uid == geteuid() && !(st.st_mode & 0022) ? (i == 2 ? SWEEP_SETUP : MOLE_SETUP) : UNSAFE;
            break;
        }
        if (errno != ENOENT) { state = UNSAFE; break; }
    }
    close(dir);
    return state;
}

// Snapshot the chosen filename, nearest existing parent and initial file.
// A changed login profile, replacement file or redirected Fish tree must
// never inherit a confirmation for the previous target.
static void profile_identity(uint64_t *stamp, const struct stat *st) {
    stamp[4] = st->st_dev;
    stamp[5] = st->st_ino;
#ifdef __APPLE__
    stamp[6] = st->st_ctimespec.tv_sec;
    stamp[7] = st->st_ctimespec.tv_nsec;
#else
    stamp[6] = st->st_ctim.tv_sec;
    stamp[7] = st->st_ctim.tv_nsec;
#endif
}

static int resident_profile(const struct stat *st, dev_t device) {
#ifdef __APPLE__
    if (st->st_flags & SF_DATALESS) return 0;
#endif
    return st->st_dev == device;
}

// A later setting must never be lost to a partial in-place rewrite. Stage
// the two untouched ranges beside the profile, then exchange the files.
// A concurrent replacement stays recoverable until we verify the old file.
static int splice_profile(int parent, const char *name, int fd, const struct stat *original,
                          const char *text, size_t prefix, size_t end) {
    char tmp[64];
    int out = staged_file(parent, tmp);
    if (out < 0) return 0;
    int ok = 0, published = 0;
    char *prior = NULL;
    struct stat now;
    size_t tail = original->st_size - end;
    // The leading newline belongs to the block unless it separates two
    // commands in a profile that had no final newline before installation.
    if (prefix && text[prefix-1] != '\n' && text[end] != '\n') prefix++;
    if (!private_report_mode(out) || flock(out, LOCK_EX | LOCK_NB) ||
        write(out, text, prefix) != (ssize_t)prefix || write(out, text+end, tail) != (ssize_t)tail) goto done;
#ifdef __APPLE__
    if (fcopyfile(fd, out, NULL, COPYFILE_METADATA)) goto done;
#else
    // Never strip extended attributes or ACLs on an unsupported profile.
    if (flistxattr(out, NULL, 0) != 0 || fchmod(out, original->st_mode & 0777)) goto done;
#endif
    uint64_t before[8] = {0}, after[8] = {0};
    profile_identity(before, original);
    if (fsync(out) || fstat(out, &now) || now.st_nlink != 1 || now.st_uid != original->st_uid ||
        now.st_gid != original->st_gid || now.st_mode != original->st_mode ||
        now.st_size != (off_t)(prefix + tail) || !still_named(parent, tmp, out) ||
        !still_named(parent, name, fd) || fstat(fd, &now)) goto done;
    profile_identity(after, &now);
    prior = malloc(original->st_size);
    if (!prior || memcmp(before, after, sizeof before) || !publish_staged(parent, tmp, name, 1)) goto done;

    published = 1;
    int unchanged = still_named(parent, tmp, fd) && !fstat(fd, &now) &&
        now.st_nlink == 1 && now.st_size == original->st_size &&
        pread(fd, prior, original->st_size, 0) == original->st_size && !memcmp(prior, text, original->st_size);
    if (!unchanged) {
        // Either file may have acquired new edits after publication. Keep
        // both copies rather than swapping back over an intervening edit.
        fprintf(stderr, "sweep: profile changed during cleanup, compare ~/%s and ~/%s\n", name, tmp);
        goto done;
    }
    ok = still_named(parent, name, out) && still_named(parent, tmp, fd) && !unlinkat(parent, tmp, 0);
    if (!ok) fprintf(stderr, "sweep: could not finish cleanup, inspect ~/%s and ~/%s\n", name, tmp);
done:
    free(prior);
    if (!published && still_named(parent, tmp, out)) unlinkat(parent, tmp, 0);
    close(out);
    return ok;
}

// Require one byte-exact generated block. Never infer ownership from a
// marker alone. Fish's dedicated file must still contain only that block.
int32_t sweep_completion_remove(uint64_t home, int32_t target, const uint8_t *script, size_t size,
                               uint64_t *reviewed, size_t count, int32_t apply) {
    const char *names[] = {".bashrc", ".bash_profile", ".zshrc", "sweep.fish"};
    if (!home || !geteuid() || getuid() != geteuid() || target < 0 || target > 3 ||
        !script || !size || size > 65536 || !reviewed || count != 8) return 0;
    int parent = dup(dirfd((DIR *)(uintptr_t)home));
    if (parent < 0) return 0;
    int fd = -1, ok = 0;
    char *text = NULL;
    struct stat folder, st, after;
    if (fstat(parent, &folder) || folder.st_uid != geteuid() || (folder.st_mode & 0022)) goto done;
    dev_t device = folder.st_dev;
    if (target == 3) {
        const char *dirs[] = {".config", "fish", "conf.d"};
        for (size_t i = 0; i < 3; i++) {
            if (fstatat(parent, dirs[i], &st, AT_SYMLINK_NOFOLLOW) || !S_ISDIR(st.st_mode) ||
                !resident_profile(&st, device)) goto done;
            int child = open_owned_child(parent, dirs[i]);
            if (child < 0) goto done;
            close(parent);
            parent = child;
            if (fstat(parent, &folder) || !resident_profile(&folder, device) || folder.st_ino != st.st_ino) goto done;
        }
    }
    const char *name = names[target];
    if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode) ||
        !resident_profile(&st, device)) goto done;
    ino_t original = st.st_ino;
    fd = openat(parent, name, (apply ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 || flock(fd, (apply ? LOCK_EX : LOCK_SH) | LOCK_NB) || fstat(fd, &st) ||
        !resident_profile(&st, device) || st.st_ino != original ||
        !S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
        (st.st_mode & 07022) || !(st.st_mode & S_IWUSR) ||
        st.st_size < (off_t)size || st.st_size > 1048576 + (off_t)size) goto done;
    if (target == 3 && st.st_size != (off_t)size) goto done;
    uint64_t stamp[8] = {target, folder.st_dev, folder.st_ino, st.st_size};
    profile_identity(stamp, &st);
    if (apply && memcmp(stamp, reviewed, sizeof stamp)) goto done;
    text = malloc(st.st_size + 1);
    if (!text || pread(fd, text, st.st_size, 0) != st.st_size || memchr(text, 0, st.st_size)) goto done;
    text[st.st_size] = 0;
    const char *start = strstr(text, "# Sweep shell completion");
    const char *finish = "# End Sweep shell completion\n";
    if (!start || start == text || strstr(start+1, "# Sweep shell completion") || size < strlen(finish)) goto done;
    size_t prefix = start - text - 1;
    size_t end = prefix + size;
    if (end > (size_t)st.st_size || memcmp(text + prefix, script, size) ||
        strstr(text, "# End Sweep shell completion") != text + end - strlen(finish) ||
        strstr(text + end, "# End Sweep shell completion")) goto done;
#ifndef __APPLE__
    if (end < (size_t)st.st_size && flistxattr(fd, NULL, 0) != 0) goto done;
#endif
    if (!still_named(parent, name, fd) || fstat(fd, &after) || after.st_nlink != 1 ||
        !resident_profile(&after, device) || after.st_size != st.st_size) goto done;
    profile_identity(stamp, &after);
    if (!apply) { memcpy(reviewed, stamp, sizeof stamp); ok = 1; }
    else if (!memcmp(stamp, reviewed, sizeof stamp)) {
        ok = end == (size_t)st.st_size ? !ftruncate(fd, prefix) && !fsync(fd) :
             splice_profile(parent, name, fd, &after, text, prefix, end);
    }
done:
    free(text);
    if (fd >= 0) close(fd);
    close(parent);
    return ok;
}

int32_t sweep_completion_install(uint64_t home, int32_t shell, const uint8_t *script, size_t size,
                                 uint64_t *reviewed, size_t count) {
    if (!geteuid() || shell < 0 || shell > 2 || size > 65536 || count != 8) return UNSAFE;
    int parent = dup(dirfd((DIR *)(uintptr_t)home));
    if (parent < 0) return UNSAFE;
    const char *dirs[] = {".config", "fish", "conf.d"};
    const char *file = shell == 0 ? ".bashrc" : shell == 1 ? ".zshrc" : "sweep.fish";
    struct stat st;
    uint64_t stamp[8] = {0};
    int result = UNSAFE;
    if (fstat(parent, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) goto done;
    if (shell == 0) {
        if (!fstatat(parent, ".bash_profile", &st, AT_SYMLINK_NOFOLLOW)) {
            result = profile(parent, ".bashrc", shell);
            if (result != AVAILABLE) goto done;
            file = ".bash_profile";
            stamp[0] = 1;
        } else if (errno != ENOENT) goto done;
    }
    size_t depth = 0;
    while (shell == 2 && depth < 3) {
        if (depth == 2) {
            result = fish_setup(parent);
            if (result != AVAILABLE) goto done;
        }
        int next = open_owned_child(parent, dirs[depth]);
        if (next < 0) {
            if (errno == ENOENT) break;
            result = UNSAFE;
            goto done;
        }
        close(parent);
        parent = next;
        depth++;
    }
    result = UNSAFE;
    if (fstat(parent, &st)) goto done;
    stamp[1] = depth;
    stamp[2] = st.st_dev;
    stamp[3] = st.st_ino;
    int exists = 0;
    if (shell != 2 || depth == 3) {
        exists = !fstatat(parent, file, &st, AT_SYMLINK_NOFOLLOW);
        if (!exists && errno != ENOENT) goto done;
        if (exists) {
            if (!S_ISREG(st.st_mode)) goto done;
            profile_identity(stamp, &st);
        }
    }
    if (!size) {
        memcpy(reviewed, stamp, sizeof stamp);
        result = exists ? profile(parent, file, shell) : AVAILABLE;
        if (shell == 2 && exists && st.st_size && result == AVAILABLE) result = UNSAFE;
        goto done;
    }
    if (memcmp(stamp, reviewed, sizeof stamp)) goto done;
    while (shell == 2 && depth < 3) {
        if (mkdirat(parent, dirs[depth], 0700)) goto done;
        int next = open_owned_child(parent, dirs[depth++]);
        if (next < 0) goto done;
        close(parent);
        parent = next;
    }
    int flags = O_RDWR | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    int fd = openat(parent, file, exists ? flags : flags | O_CREAT | O_EXCL, 0600);
    if (fd < 0) goto done;
    if (!flock(fd, LOCK_EX | LOCK_NB) && !fstat(fd, &st)) {
        if (exists) profile_identity(stamp, &st);
        if (!memcmp(stamp, reviewed, sizeof stamp)) result = inspect_completion(fd, shell);
        if (result == AVAILABLE && shell == 2 && st.st_size) result = UNSAFE;
        if (result == AVAILABLE) {
            ssize_t n = write(fd, script, size);
            if (n != (ssize_t)size) {
                result = UNSAFE;
                struct stat now;
                if (n > 0 && !fstat(fd, &now) && now.st_size == st.st_size + n) (void)ftruncate(fd, st.st_size);
            }
        }
    }
    close(fd);
done:
    close(parent);
    return result;
}

// The command suffix distinguishes previews from confirmed operations in history.
// Store only counters, never preference names, database paths or command output.
int32_t sweep_optimize_log(uint64_t home, uint64_t items, uint64_t failed, int32_t preview) {
    struct timespec now;
    struct tm tm;
    char stamp[32], line[512];
    if (clock_gettime(CLOCK_REALTIME, &now) || !localtime_r(&now.tv_sec, &tm) ||
        !strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm)) return 0;
    int n = snprintf(line, sizeof line,
        "# ========== optimize%s run=%lld-%09ld-%ld session ended at %s, %llu items, 0B ==========\n",
        preview ? "-dry-run" : "", (long long)now.tv_sec, now.tv_nsec, (long)getpid(),
        stamp, (unsigned long long)items);
    if (n <= 0 || (size_t)n >= sizeof line) return 0;
    if (failed) {
        int added = snprintf(line+n, sizeof line-(size_t)n,
            "[%s] [optimize run=%lld-%09ld-%ld] FAILED_COUNT %llu\n",
            stamp, (long long)now.tv_sec, now.tv_nsec, (long)getpid(), (unsigned long long)failed);
        if (added <= 0 || (size_t)added >= sizeof line-(size_t)n) return 0;
        n += added;
    }
    return append_summary(home, "sweep", "operations.log", line, (size_t)n);
}

// One atomic, path-free entry per successful move. An interrupted batch still
// has a record for each completed item. Never describe quarantine as deletion.
int32_t sweep_q_event(uint64_t home, int32_t event) {
    const char *command, *action;
    switch (event) {
        case 1: command = "clean"; action = "QUARANTINED"; break;
        case 2: command = "purge"; action = "QUARANTINED"; break;
        case 3: command = "uninstall"; action = "TRASHED"; break;
        case 4: command = "uninstall"; action = "REMOVED"; break;
        case 5: command = "installer"; action = "TRASHED"; break;
        case 6: command = "restore"; action = "RESTORED"; break;
        case 7: command = "trash"; action = "TRASHED"; break;
        case 8: command = "quarantine"; action = "QUARANTINED"; break;
        case 9: command = "analyze"; action = "TRASHED"; break;
        case 10: command = "clean"; action = "TRASHED"; break;
        case 11: case 12: case 13: command = "clean"; action = "REMOVED"; break;
        default: return 0;
    }
    struct timespec now;
    struct tm tm;
    char stamp[32], line[512], tag[96];
    if (clock_gettime(CLOCK_REALTIME, &now) || !localtime_r(&now.tv_sec, &tm) ||
        !strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm)) return 0;
    int n = snprintf(tag, sizeof tag, "%s run=%lld-%09ld-%ld", command,
                     (long long)now.tv_sec, now.tv_nsec, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof tag) return 0;
    n = snprintf(line, sizeof line, "[%s] [%s] %s\n"
                 "# ========== %s session ended at %s, 1 items, unknown ==========\n",
                 stamp, tag, action, tag, stamp);
    return n > 0 && (size_t)n < sizeof line && append_summary(home, "sweep", "operations.log", line, (size_t)n);
}

// Share Mole's seven-day cleanup window. Preview never creates the cache.
int32_t sweep_audit_brew_stamp(uint64_t home, int32_t save) {
    int root = dirfd((DIR *)(uintptr_t)home);
    int (*child)(int, const char *) = save ? owned_child : open_owned_child;
    int cache = child(root, ".cache");
    if (cache < 0) return 0;
    int folder = child(cache, "mole");
    close(cache);
    if (folder < 0) return 0;
    const char *name = "brew_last_cleanup";
    time_t now = time(NULL);
    char buf[64];
    int ok = 0;
    if (save && now > 0) {
        char tmp[64];
        snprintf(tmp, sizeof tmp, ".brew-%ld", (long)getpid());
        int fd = openat(folder, tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            int len = snprintf(buf, sizeof buf, "%lld\n", (long long)now);
            ok = write(fd, buf, len) == len && !fsync(fd);
            if (close(fd) || !ok || renameat(folder, tmp, folder, name)) {
                unlinkat(folder, tmp, 0);
                ok = 0;
            }
        }
    } else if (!save) {
        int fd = openat(folder, name, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
        if (fd >= 0) {
            struct stat st;
            if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
                st.st_size > 0 && st.st_size < (off_t)sizeof buf && read(fd, buf, sizeof buf) == st.st_size) {
                buf[st.st_size] = 0;
                char *end;
                long long last = strtoll(buf, &end, 10);
                ok = last > 0 && last <= now && now - last < 604800 &&
                     (end == buf + st.st_size || (*end == '\n' && end + 1 == buf + st.st_size));
            }
            close(fd);
        }
    }
    close(folder);
    return ok;
}
