// SPDX-License-Identifier: GPL-3.0-only
// Only a disposable, unconnected socket. No Docker or curl processes.
#include <limits.h>
static char executable[PATH_MAX];
#define DOCKER_CLI executable
#include "../docker.c"
#include <assert.h>
#include <sys/socket.h>
#include <sys/un.h>

static char context[256];
static int requests;

int32_t sweep_login_home(const uint8_t *base, size_t n) {
    return n == strlen((const char *)base);
}

int sweep_capture_root(char *const argv[], char *out, size_t cap, size_t *n, int timeout) {
    (void)timeout;
    const char *reply = context;
    if (!strcmp(argv[0], "/usr/bin/curl")) {
        requests++;
        reply = "OK\n200";
    }
    *n = strlen(reply);
    assert(*n < cap);
    memcpy(out, reply, *n);
    return 0;
}

int main(void) {
    char dir[] = "/tmp/sweep-docker-XXXXXX", home[PATH_MAX];
    assert(mkdtemp(dir) && realpath(dir, home));
    assert(!chdir(home) && !mkdir(".docker", 0700) && !mkdir(".docker/run", 0700));
    const char *path = ".docker/run/docker.sock";
    struct sockaddr_un addr = {.sun_family=AF_UNIX};
    strcpy(addr.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0 && !bind(fd, (struct sockaddr *)&addr, sizeof addr));
    unsetenv("DOCKER_CONTEXT");
    unsetenv("DOCKER_HOST");
    unsetenv("DOCKER_CONFIG");
    uint8_t buf[256];
    uint64_t id[2] = {0};
    const uint8_t *base = (const uint8_t *)home;
    size_t n = strlen(home);
    assert(n < 128);
    snprintf(executable, sizeof executable, "%.*s/docker", (int)n, home);
    assert(!symlink("/bin/sh", executable));
    snprintf(context, sizeof context, "desktop-linux unix://%.*s/%s\n", (int)n, home, path);
    assert(!sweep_audit_docker(base, n, 0, id, 2, buf, sizeof buf) && requests == 0);
    assert(!unlink(executable));
    FILE *fixture = fopen(executable, "w");
    assert(fixture && !fclose(fixture) && !chmod(executable, 0700));
    assert(!sweep_audit_docker(base, n, 2, id, 2, buf, sizeof buf) && requests == 0);
    assert(sweep_audit_docker(base, n, 0, id, 2, buf, sizeof buf) == 2 && requests == 1);
    assert(!setenv("DOCKER_HOST", "ssh://other", 1));
    assert(!sweep_audit_docker(base, n, 2, id, 2, buf, sizeof buf) && requests == 1);
    unsetenv("DOCKER_HOST");
    strcpy(context, "remote ssh://other\n");
    assert(!sweep_audit_docker(base, n, 2, id, 2, buf, sizeof buf) && requests == 1);
    snprintf(context, sizeof context, "desktop-linux unix://%.*s/%s\n", (int)n, home, path);
    assert(!rename(path, "old"));
    int next = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(next >= 0 && !bind(next, (struct sockaddr *)&addr, sizeof addr));
    assert(!sweep_audit_docker(base, n, 1, id, 2, buf, sizeof buf) && requests == 1);
    assert(!unlink(executable));
    close(fd);
    close(next);
    assert(!unlink("old") && !unlink(path) && !rmdir(".docker/run") && !rmdir(".docker"));
    assert(!chdir("/") && !rmdir(home));
    return 0;
}
