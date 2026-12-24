// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE
#endif
#ifdef __APPLE__
#include <crt_externs.h>
#include <mach-o/dyld.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#endif
#include <limits.h>
#include <stdio.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

int32_t sweep_menu_mole_alias(void) {
#ifdef __APPLE__
    const char *name = getprogname();
#else
    const char *name = program_invocation_short_name;
#endif
    return name && (!strcmp(name, "mo") || !strcmp(name, "mole"));
}

// A wrapper may set argv[0] independently of the executable it invokes.
// For irreversible defaults require both names to identify the same alias.
int32_t sweep_menu_purge_alias(void) {
    if (!sweep_menu_mole_alias()) return 0;
    const char *path = NULL, *arg = NULL;
#ifdef __APPLE__
    char executable[PATH_MAX];
    uint32_t length = sizeof executable;
    if (_NSGetExecutablePath(executable, &length)) return 0;
    path = executable;
    arg = (*_NSGetArgv())[0];
#elif defined(__linux__)
    path = (const char *)getauxval(AT_EXECFN);
    arg = program_invocation_short_name;
#endif
    if (!path || !arg) return 0;
    const char *leaf = strrchr(path, '/');
    const char *name = strrchr(arg, '/');
    leaf = leaf ? leaf + 1 : path;
    name = name ? name + 1 : arg;
    return !strcmp(leaf, name) && (!strcmp(name, "mo") || !strcmp(name, "mole"));
}

// self_path resolves symlinks. Keep the original opt prefix for the
// version display, without giving the invocation path any install authority.
int32_t sweep_menu_opt_prefix(const char *prefix, size_t len) {
#ifdef __APPLE__
    const char *path = (*_NSGetArgv())[0];
#elif defined(__linux__)
    const char *path = (const char *)getauxval(AT_EXECFN);
#else
    const char *path = NULL;
#endif
    if (!path) return 0;
    const char suffix[] = "/opt/mole/bin/mole";
    size_t size = strlen(path);
    if (!strcmp(path, suffix + 1)) {
        char cwd[PATH_MAX];
        return getcwd(cwd, sizeof cwd) && strlen(cwd) == len && !memcmp(cwd, prefix, len);
    }
    if (size < sizeof suffix - 1) return 1;
    size -= sizeof suffix - 1;
    if (strcmp(path + size, suffix)) return 1;
    if (size >= PATH_MAX) return 0;
    char dir[PATH_MAX], resolved[PATH_MAX];
    memcpy(dir, path, size);
    dir[size] = 0;
    return realpath(dir, resolved) && strlen(resolved) == len && !memcmp(resolved, prefix, len);
}

// OSC 7501 is only for interactive terminals. No user text enters the
// escape sequence, including when invoked through an arbitrary symlink.
void sweep_menu_state(int32_t state) {
    if (!isatty(STDERR_FILENO)) return;
    // Mole clean reports to terminal stderr even when stdout is a pipe.
    if (state < 3 && (!isatty(STDOUT_FILENO) || !isatty(STDIN_FILENO))) return;
    const char *term = getenv("TERM");
    if (state < 3 && term && !strcmp(term, "dumb")) return;
    const char *app = sweep_menu_mole_alias() ? "mole" : "sweep";
    const char *states[] = {"clear", "idle", "working", "working", "done", "error"};
    if (state < 0 || state >= 6) return;
    const char *value = states[state];
    fprintf(stderr, "\033]7501;state=%s:app=%s\033\\", value, app);
}

// --yes permits unattended purge only with non-terminal input. Redirecting
// output or failing to inspect stdin must never bypass the picker.
int32_t sweep_menu_purge_input(void) {
    if (!isatty(STDIN_FILENO)) return errno == ENOTTY ? 0 : -1;
    struct stat input, output;
    if (!isatty(STDOUT_FILENO) || fstat(STDIN_FILENO, &input) || fstat(STDOUT_FILENO, &output)) return -1;
    return input.st_rdev == output.st_rdev ? 1 : -1;
}

// 0 is a dumb terminal, 1/2 compact and 3/4 full (plain/color).
int32_t sweep_menu_screen(void) {
    const char *term = getenv("TERM"), *plain = getenv("NO_COLOR");
    if (term && !strcmp(term, "dumb")) return 0;
    struct winsize size = {0};
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &size);
    int compact = (size.ws_col && size.ws_col < 66) || (size.ws_row && size.ws_row < 16);
    return (compact ? 1 : 3) + !(plain && *plain);
}

static int read_byte(int timeout) {
    struct pollfd fd = { .fd = STDIN_FILENO, .events = POLLIN };
    unsigned char key;
    int ready = poll(&fd, 1, timeout);
    if (!ready) return 0;
    if (ready < 0 || !(fd.revents & POLLIN) || read(fd.fd, &key, 1) != 1) return -1;
    return key;
}

extern uint64_t sweep_clock_ms(void);

// A bracketed paste is one filter edit. Never return individual bytes to
// the shortcut handler. Ignore multiline, overlong and control-only input.
static int read_paste(uint8_t *text, size_t cap) {
    size_t n = 0;
    int valid = text != NULL;
    uint64_t start = sweep_clock_ms();
    for (; start && n < 65536 && sweep_clock_ms() - start < 1000; n++) {
        int c = read_byte(200);
        if (c <= 0) break;
        if (c == 27) {
            const char *end = "[201~";
            while (*end && read_byte(70) == *end) end++;
            if (!*end) return valid ? 512 + (int)n : 0;
            break;
        }
        if (c < 32 || c == 127 || n >= cap) valid = 0;
        if (valid) text[n] = (uint8_t)c;
    }
    tcflush(STDIN_FILENO, TCIFLUSH);
    return -1;
}

// Alt shortcuts and modified keys are not a standalone Escape. Consume
// CSI/SS3 sequences and bracketed pastes without dispatching their bytes.
static int status_sequence(int prefix) {
    if (prefix != '[' && prefix != 'O') return 0;
    char seq[32];
    for (size_t n = 0; n < sizeof seq; n++) {
        int ch = read_byte(70);
        if (ch <= 0) break;
        seq[n] = (char)ch;
        if (ch >= 0x40 && ch <= 0x7e) {
            if (prefix == '[' && n == 3 && !memcmp(seq, "200~", 4))
                return read_paste(NULL, 0);
            break;
        }
    }
    return 0;
}

// Only the key read uses noncanonical input. Defer termination and
// suspension until the original settings are back, even on a partial escape.
static int32_t read_key(int browser, int ticks, uint8_t *paste, size_t cap) {
    struct termios saved;
    if (tcgetattr(STDIN_FILENO, &saved)) return -1;
    struct termios input = saved;
    input.c_lflag &= ~(ICANON | ECHO | ISIG | IEXTEN);
    input.c_cc[VMIN] = 1;
    input.c_cc[VTIME] = 0;
    sigset_t signals, previous, pending;
    sigemptyset(&signals);
    const int stop[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP};
    for (size_t i = 0; i < sizeof stop / sizeof *stop; i++) sigaddset(&signals, stop[i]);
    if (sigprocmask(SIG_BLOCK, &signals, &previous)) return -1;
    int key = -1;
    const int timed_menu = !browser && ticks > 0;
    const int status = browser && ticks > 0;
    const int bracketed = ticks >= 0;
    if (!tcsetattr(STDIN_FILENO, TCSANOW, &input)) {
        if (bracketed) (void)write(STDOUT_FILENO, "\033[?2004h", 8);
        while (!(key = read_byte(ticks < 0 ? 0 : 100))) {
            if (ticks < 0) break;
            if (sigpending(&pending)) { key = -1; break; }
            for (size_t i = 0; i < sizeof stop / sizeof *stop; i++)
                if (sigismember(&pending, stop[i])) key = -1;
            if (key < 0 || (ticks > 0 && --ticks == 0)) break;
        }
        // Keep a timeout distinct from ignored input (including a paste).
        if (timed_menu && key == 0) key = -2;
        if (key == 27) {
            int prefix = read_byte(70);
            if (status && prefix > 0) key = status_sequence(prefix);
            else if (prefix == '[' || prefix == 'O') {
                int arrow = read_byte(70);
                // Consume an entire paste even in shortcut-only menus.
                if ((ticks <= 0 || timed_menu) && arrow == '2' && read_byte(70) == '0' &&
                    read_byte(70) == '0' && read_byte(70) == '~') key = read_paste(paste, cap);
                else if (!browser) key = arrow == 'A' ? 'k' : arrow == 'B' ? 'j' : 0;
                else if (arrow >= 'A' && arrow <= 'D') key = 256 + arrow - 'A';
                else if (arrow == '3' && read_byte(70) == '~') key = 262;
                else if ((arrow == '5' || arrow == '6') && read_byte(70) == '~')
                    key = arrow == '5' ? 260 : 261;
                else key = 0;
            }
        }
        if (bracketed) (void)write(STDOUT_FILENO, "\033[?2004l", 8);
        // A numeric shortcut launches immediately. Do not pass its queued
        // Enter or type-ahead to the action's first confirmation prompt.
        if (!browser && key >= '1' && key <= '5') tcflush(STDIN_FILENO, TCIFLUSH);
        while (tcsetattr(STDIN_FILENO, TCSANOW, &saved)) {
            if (errno != EINTR) { key = -1; break; }
        }
    }
    sigprocmask(SIG_SETMASK, &previous, NULL);
    return key;
}

int32_t sweep_menu_main_key(void) { return read_key(0, 10, NULL, 0); }
int32_t sweep_menu_key(void) { return read_key(0, 0, NULL, 0); }
int32_t sweep_menu_browse_key(void) { return read_key(1, 0, NULL, 0); }

int32_t sweep_menu_browse_input(uint8_t *text, size_t cap) { return read_key(1, 0, text, cap); }

// A negative timeout polls without waiting or repainting paste controls.
int32_t sweep_menu_scan_key(void) { return read_key(1, -1, NULL, 0); }

// Read for up to one status frame. Restore the terminal even on signals.
int32_t sweep_menu_status_key(void) { return read_key(1, 10, NULL, 0); }

// Pack rows and columns in a positive signed result.
int32_t sweep_menu_browse_size(void) {
    struct winsize size = {0};
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &size);
    int rows = size.ws_row ? size.ws_row : 24;
    int cols = size.ws_col ? size.ws_col : 80;
    return ((rows < 500 ? rows : 500) << 16) | cols;
}

// A pasted key sequence must not confirm an action by itself.
int32_t sweep_menu_prepare(void) {
    return tcflush(STDIN_FILENO, TCIFLUSH) == 0;
}

#ifdef __APPLE__
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>

static int run_action(char *const argv[], int input) {
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return 0;
    pid_t pid;
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=en_US.UTF-8", NULL};
    int failed = (input < 0
        ? posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
        : posix_spawn_file_actions_adddup2(&actions, input, 0)) ||
        posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0) ||
        posix_spawn_file_actions_adddup2(&actions, 1, 2) ||
        posix_spawn(&pid, argv[0], &actions, NULL, argv, env);
    posix_spawn_file_actions_destroy(&actions);
    if (failed) return 0;
    // Quick Look holds its child until the user closes the preview.
    int preview = !strcmp(argv[0], "/usr/bin/qlmanage");
    for (int tries = 0; tries < 500; ++tries) {
        int status;
        pid_t rc = waitpid(pid, &status, preview ? 0 : WNOHANG);
        if (rc == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (rc < 0 && errno != EINTR) return 0;
        usleep(10000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    return 0;
}
#endif

int32_t sweep_menu_action(int32_t key, const uint8_t *paths, size_t n) {
#ifdef __APPLE__
    if (!n || !isatty(0) || !isatty(1) || !getuid() || getuid() != geteuid() ||
        paths[0] != '/' || memchr(paths, 0, n)) return 0;
    if (key == 'c') {
        // Stage the entire input before spawning pbcopy. No temporary file,
        // SIGPIPE or partial clipboard if the list exceeds the pipe capacity.
        int fd[2];
        if (n > 16384 || pipe(fd)) return 0;
        int ready = !fcntl(fd[1], F_SETFL, O_NONBLOCK) && write(fd[1], paths, n) == (ssize_t)n;
        close(fd[1]);
        char *argv[] = {"/usr/bin/pbcopy", NULL};
        int ok = ready && run_action(argv, fd[0]);
        close(fd[0]);
        return ok;
    }
    if ((key != 'o' && key != 'f' && key != 'p') || n >= 20 * PATH_MAX) return 0;
    char text[20 * PATH_MAX], *argv[23] = {"/usr/bin/open"};
    memcpy(text, paths, n);
    text[n] = 0;
    int argc = 1;
    if (key == 'f') argv[argc++] = "-R";
    if (key == 'p') { argv[0] = "/usr/bin/qlmanage"; argv[argc++] = "-p"; }
    int start = argc;
    char *next = text;
    while (next) {
        if (argc - start >= (key == 'p' ? 1 : 20) || *next != '/') return 0;
        argv[argc++] = strsep(&next, "\n");
    }
    return run_action(argv, -1);
#else
    (void)key; (void)paths; (void)n;
    return 0;
#endif
}
