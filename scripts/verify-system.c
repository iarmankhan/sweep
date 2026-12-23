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

int main(void) {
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
