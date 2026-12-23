// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

// OSC 7501 is only for interactive terminals. No user text enters the
// escape sequence, including when invoked through an arbitrary symlink.
void sweep_menu_state(int32_t state) {
    if (!isatty(STDERR_FILENO) || !isatty(STDOUT_FILENO) || !isatty(STDIN_FILENO)) return;
    const char *term = getenv("TERM");
    if (term && !strcmp(term, "dumb")) return;
#ifdef __APPLE__
    const char *name = getprogname();
#else
    const char *name = program_invocation_short_name;
#endif
    const char *app = name && (!strcmp(name, "mo") || !strcmp(name, "mole")) ? "mole" : "sweep";
    const char *value = state == 1 ? "idle" : state == 2 ? "working" : "clear";
    fprintf(stderr, "\033]7501;state=%s:app=%s\033\\", value, app);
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

// Only the blocking key read uses noncanonical input. Defer termination and
// suspension until the original settings are back, even on a partial escape.
static int32_t read_key(int browser) {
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
    if (!tcsetattr(STDIN_FILENO, TCSANOW, &input)) {
        while (!(key = read_byte(100))) {
            if (sigpending(&pending)) { key = -1; break; }
            for (size_t i = 0; i < sizeof stop / sizeof *stop; i++)
                if (sigismember(&pending, stop[i])) key = -1;
            if (key < 0) break;
        }
        if (key == 27) {
            int prefix = read_byte(70);
            if (prefix == '[' || prefix == 'O') {
                int arrow = read_byte(70);
                if (!browser) key = arrow == 'A' ? 'k' : arrow == 'B' ? 'j' : 0;
                else if (arrow >= 'A' && arrow <= 'D') key = 256 + arrow - 'A';
                else if ((arrow == '5' || arrow == '6') && read_byte(70) == '~')
                    key = arrow == '5' ? 260 : 261;
                else key = 0;
            }
        }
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

int32_t sweep_menu_key(void) { return read_key(0); }
int32_t sweep_menu_browse_key(void) { return read_key(1); }

// Pack rows and columns in a positive signed result.
int32_t sweep_menu_browse_size(void) {
    struct winsize size = {0};
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &size);
    int rows = size.ws_row ? size.ws_row : 24;
    int cols = size.ws_col ? size.ws_col : 80;
    return ((rows < 500 ? rows : 500) << 16) | cols;
}
