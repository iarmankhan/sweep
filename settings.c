// SPDX-License-Identifier: GPL-3.0-only
// Only edit Sweep's private overlay. Never rewrite a Mole configuration file.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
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

static int owned_child(int parent, const char *name) {
    if (mkdirat(parent, name, 0700) && errno != EEXIST) return -1;
    int fd = openat(parent, name, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) {
        close(fd);
        return -1;
    }
    return fd;
}

int32_t sweep_settings_save(uint64_t home, int32_t key, const uint8_t *old, size_t len,
                             const uint8_t *data, size_t size) {
    uint8_t previous[65536];
    if (key < 0 || key > 2 || size >= sizeof previous) return 0;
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
int32_t sweep_debug_log(uint64_t home, uint64_t items, uint64_t bytes, uint64_t errors, int32_t preview) {
    struct stat st;
    struct utsname sys;
    int root = dirfd((DIR *)(uintptr_t)home);
    if (fstat(root, &st) || st.st_uid != geteuid() || (st.st_mode & 0022) || uname(&sys)) return 0;
    int library = owned_child(root, "Library");
    if (library < 0) return 0;
    int logs = owned_child(library, "Logs");
    close(library);
    if (logs < 0) return 0;
    int folder = owned_child(logs, "mole");
    close(logs);
    if (folder < 0) return 0;
    int fd = openat(folder, "mole_debug_session.log", O_WRONLY | O_APPEND | O_CREAT |
                    O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    close(folder);
    if (fd < 0) return 0;
    char line[1024];
    int n = snprintf(line, sizeof line, "Mole Debug Session (Sweep) %lld\nUser: uid %lu\nArchitecture: %s\n"
                     "Clean %s inventory: %llu items, %llu logical bytes, %llu errors\n",
                     (long long)time(NULL), (unsigned long)geteuid(), sys.machine, preview ? "preview" : "interactive",
                     (unsigned long long)items, (unsigned long long)bytes, (unsigned long long)errors);
    int ok = n > 0 && (size_t)n < sizeof line && !flock(fd, LOCK_EX | LOCK_NB) &&
        !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 0077) &&
        st.st_nlink == 1 && st.st_size <= 1048576 - n && write(fd, line, n) == n;
    close(fd);
    return ok;
}

// Append generated completion code only after confirmation. Never replace
// existing startup files or follow aliases into a managed dotfiles tree.
int32_t sweep_completion_install(uint64_t home, int32_t shell, const uint8_t *script, size_t size) {
    if (!geteuid() || shell < 0 || shell > 2 || !size || size > 65536) return 0;
    int parent = dup(dirfd((DIR *)(uintptr_t)home));
    if (parent < 0) return 0;
    struct stat st;
    if (fstat(parent, &st) || st.st_uid != geteuid() || (st.st_mode & 0022)) {
        close(parent);
        return 0;
    }
    const char *file = shell == 0 ? ".bashrc" : ".zshrc";
    if (shell == 2) {
        const char *dirs[] = {".config", "fish", "conf.d"};
        for (size_t i = 0; i < 3; i++) {
            int next = owned_child(parent, dirs[i]);
            close(parent);
            if (next < 0) return 0;
            parent = next;
        }
        file = "sweep.fish";
    }
    int fd = openat(parent, file, O_RDWR | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    close(parent);
    if (fd < 0) return 0;
    int result = 0;
    if (flock(fd, LOCK_EX | LOCK_NB) || fstat(fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || st.st_nlink != 1 || (st.st_mode & 0022) || st.st_size > 1048576) goto done;
    int reader = dup(fd);
    if (reader < 0) goto done;
    FILE *stream = fdopen(reader, "r");
    if (!stream) { close(reader); goto done; }
    char line[1024];
    while (fgets(line, sizeof line, stream)) {
        if (!strcmp(line, "# Sweep shell completion\n")) { result = 2; break; }
    }
    int bad = ferror(stream);
    fclose(stream);
    if (bad || result || (shell == 2 && st.st_size)) goto done;
    ssize_t n = write(fd, script, size);
    if (n == (ssize_t)size) result = 1;
    else if (n > 0) {
        struct stat now;
        if (!fstat(fd, &now) && now.st_size == st.st_size + n) (void)ftruncate(fd, st.st_size);
    }
done:
    close(fd);
    return result;
}
