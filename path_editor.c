// SPDX-License-Identifier: GPL-3.0-only
// Only used for an explicit Mole-compatible purge --paths editor request.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <crt_externs.h>
#else
#define _POSIX_C_SOURCE 200809L
extern char **environ;
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

uint64_t sweep_open(uint64_t parent, const uint8_t *path, size_t len);
void sweep_close(uint64_t dir);
int sweep_create_paths_template(uint64_t home);

enum { EDITOR_BYTES = 8192, EDITOR_ARGS = 128 };

// Split words in place, preserving quoted empty arguments and escaped spaces.
// There is no shell, expansion, globbing, redirection or command substitution.
static int split_editor(char *command, char **args) {
    struct stat st;
    if (strchr(command, '/') && !stat(command, &st) && S_ISREG(st.st_mode) && !access(command, X_OK)) {
        args[0] = command;
        return 1;
    }
    int count = 0;
    char *out = command;
    while (*command) {
        while (*command == ' ' || *command == '\t') ++command;
        if (!*command) break;
        if (count == EDITOR_ARGS) return -1;
        args[count++] = out;
        char quote = 0;
        while (*command) {
            char c = *command++;
            if (!quote && (c == ' ' || c == '\t')) break;
            if (!quote && (c == '\'' || c == '"')) { quote = c; continue; }
            if (c == quote) { quote = 0; continue; }
            if (!quote && strchr(";&|<>()`", c)) return -1;
            if (c == '\\' && quote != '\'') {
                if (!*command) return -1;
                if (!quote || strchr("\\\"$`", *command)) c = *command++;
            }
            *out++ = c;
        }
        if (quote) return -1;
        *out++ = 0;
    }
    return count && args[0][0] ? count : -1;
}

static int trusted(const struct stat *st) {
    return st->st_uid == geteuid() && !(st->st_mode & 0022);
}

static int same_object(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

// Check every component of the supplied absolute HOME using the same
// no-follow walk as the scanner. Inspect the file via the pinned directory.
static int editable(uint64_t home, const uint8_t *base, size_t len, const char *path, const char *app) {
    uint64_t visible = sweep_open(0, base, len);
    if (!visible) return 0;
    int root = dirfd((DIR *)(uintptr_t)home);
    struct stat st, current;
    int match = !fstat(root, &st) && trusted(&st) &&
                !fstat(dirfd((DIR *)(uintptr_t)visible), &current) && same_object(&st, &current);
    sweep_close(visible);
    if (!match) return 0;

    const int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW;
    int config = openat(root, ".config", flags | O_DIRECTORY);
    if (config < 0) return 0;
    int folder = -1, file = -1, ok = 0;
    if (fstat(config, &st) || !trusted(&st)) goto done;
    folder = openat(config, app, flags | O_DIRECTORY);
    if (folder < 0 || fstat(folder, &st) || !trusted(&st)) goto done;
    if (fstatat(folder, "purge_paths", &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode) ||
        !trusted(&st) || st.st_nlink != 1 || !(st.st_mode & S_IRUSR)) goto done;
    file = openat(folder, "purge_paths", flags | O_NONBLOCK);
    ok = file >= 0 && !fstat(file, &current) && same_object(&st, &current) &&
         !lstat(path, &st) && same_object(&st, &current) && trusted(&st) && st.st_nlink == 1;
done:
    if (file >= 0) close(file);
    if (folder >= 0) close(folder);
    close(config);
    return ok;
}

int32_t sweep_path_editor(uint64_t home, int32_t overlay, const uint8_t *base, size_t base_len,
                          const uint8_t *editor, size_t editor_len) {
    char path[PATH_MAX], command[EDITOR_BYTES + 1], *args[EDITOR_ARGS + 2];
    int create = overlay == 2;
    if (create) overlay = 0;
    const char *suffix = overlay ? "/.config/sweep/purge_paths" : "/.config/mole/purge_paths";
    if (!home || (overlay != 0 && overlay != 1) || !base || base_len <= 1 ||
        base_len >= sizeof path - strlen(suffix) || base[0] != '/' || memchr(base, 0, base_len) ||
        !editor || !editor_len || editor_len > EDITOR_BYTES || memchr(editor, 0, editor_len) ||
        getuid() != geteuid() || getgid() != getegid()) return -1;
    memcpy(path, base, base_len);
    strcpy(path + base_len, suffix);
    if (strstr(path, "//") || strstr(path, "/./") || strstr(path, "/../")) return -1;
    memcpy(command, editor, editor_len);
    command[editor_len] = 0;
    if (strpbrk(command, "\r\n")) return -1;
    int count = split_editor(command, args);
    if (count < 0 || (create && !sweep_create_paths_template(home)) ||
        !editable(home, base, base_len, path, overlay ? "sweep" : "mole")) return -1;
    args[count] = path;
    args[count + 1] = NULL;

#ifdef __APPLE__
    char **env = *_NSGetEnviron();
#else
    char **env = environ;
#endif
    pid_t pid;
    if (posix_spawnp(&pid, args[0], NULL, NULL, args, env)) return -1;
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1;
}
