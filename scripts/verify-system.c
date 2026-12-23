// SPDX-License-Identifier: GPL-3.0-only
// No system paths, login account probes, lsof or privileged commands.
#include "../quarantine.c"
#include <assert.h>

static void fixture(int dir, const char *name) {
    int fd = openat(dir, name, O_CREAT | O_EXCL | O_WRONLY, 0600);
    assert(fd >= 0 && write(fd, "xyz", 3) == 3);
    time_t old = time(NULL) - 9 * 86400;
    struct timespec times[2] = {{old, 0}, {old, 0}};
    assert(!futimens(fd, times));
    assert(!close(fd));
}

// Run a second copy as the captured helper so we can inspect its actual
// exec-time mask. A cancellation must still allow the owner to finish its
// restoration work before the caller receives the original signal.
static void cancellation(const char *self) {
    char executable[PATH_MAX];
    assert(realpath(self, executable));
    int done[2];
    assert(!pipe(done));
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        close(done[0]);
        assert(signal(SIGTERM, SIG_DFL) != SIG_ERR);
        sigset_t empty, previous;
        sigemptyset(&empty);
        assert(!sigprocmask(SIG_SETMASK, &empty, NULL));
        assert(!sweep_capture_block(&previous));
        char ready[32], out[64];
        snprintf(ready, sizeof ready, "%d", done[1]);
        char *args[] = {executable, "cancel", ready, NULL};
        size_t used;
        assert(sweep_capture_child(args, out, sizeof out, &used, 3000, 1, &previous) == -1);
        assert(capture_cancelled() && write(done[1], "x", 1) == 1);
        sigprocmask(SIG_SETMASK, &previous, NULL);
        _exit(1);
    }
    close(done[1]);
    char marker;
    int status;
    assert(read(done[0], &marker, 1) == 1 && marker == 'r');
    assert(!kill(pid, SIGTERM));
    assert(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    assert(read(done[0], &marker, 1) == 1 && marker == 'x');
    close(done[0]);
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "cancel")) {
        sigset_t mask;
        assert(!sigprocmask(SIG_SETMASK, NULL, &mask) && !sigismember(&mask, SIGTERM));
        assert(write(atoi(argv[2]), "r", 1) == 1);
        pause();
        return 1;
    }
    cancellation(argv[0]);
    char root[] = "/tmp/sweep-system-XXXXXX";
    assert(getuid() && mkdtemp(root));
    DIR *source = opendir(root);
    assert(source);
    int src = dirfd(source);
    assert(!mkdirat(src, "Trash", 0700));
    DIR *trash = fdopendir(openat(src, "Trash", O_DIRECTORY | O_NOFOLLOW | O_RDONLY));
    assert(trash);
    int dst = dirfd(trash);
    uint64_t from = (uintptr_t)source, to = (uintptr_t)trash, id[8], current[8];
    const uint8_t name[] = "x.ips";
    fixture(src, "x.ips");
    assert(sweep_q_system_stamp(from, name, 5, 3, id, 8) && id[7] > 604800);
    assert(!linkat(src, "x.ips", src, "alias", 0));
    assert(!sweep_q_system_stamp(from, name, 5, 3, current, 8));
    assert(!unlinkat(src, "alias", 0));
    assert(!renameat(src, "x.ips", src, "original"));
    assert(!symlinkat("original", src, "x.ips"));
    assert(!sweep_q_system_stamp(from, name, 5, 3, current, 8));
    assert(!unlinkat(src, "x.ips", 0));
    fixture(src, "x.ips");
    assert(!sweep_q_move(from, name, 5, to, name, 5, id, 6));
    assert(sweep_q_system_stamp(from, name, 5, 3, current, 8));
    fixture(dst, "x.ips");
    assert(!sweep_q_move(from, name, 5, to, name, 5, current, 6));
    assert(!unlinkat(dst, "x.ips", 0));
    assert(sweep_q_move(from, name, 5, to, name, 5, current, 6));
    assert(sweep_q_system_stamp(to, name, 5, 3, id, 8) && id[1] == current[1]);
    assert(sweep_q_move(to, name, 5, from, name, 5, id, 6));
    assert(!unlinkat(src, "original", 0) && !unlinkat(src, "x.ips", 0));
    assert(!closedir(trash) && !unlinkat(src, "Trash", AT_REMOVEDIR));
    assert(!closedir(source) && !rmdir(root));
    return 0;
}
