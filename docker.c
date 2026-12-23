// SPDX-License-Identifier: GPL-3.0-only
// Only Docker Desktop's local Engine is eligible. A selected Buildx builder
// can be remote even when Docker's active context is local. Bypass plugins
// entirely and bind Engine calls to the socket reviewed at the prompt.
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int sweep_capture_root(char *const [], char *, size_t, size_t *, int);
extern int32_t sweep_login_home(const uint8_t *, size_t);

#ifndef DOCKER_CLI
#define DOCKER_CLI "/Applications/Docker.app/Contents/Resources/bin/docker"
#endif

static int docker_context(char *home, char *socket_path) {
    char actual[PATH_MAX];
    struct stat cli;
    if (!realpath(DOCKER_CLI, actual) || strcmp(actual, DOCKER_CLI) ||
        lstat(actual, &cli) || !S_ISREG(cli.st_mode) || (cli.st_mode & 0022) ||
        (cli.st_uid != 0 && cli.st_uid != getuid()) || access(actual, X_OK)) return 0;
    char *inspect[] = {"/usr/bin/env", home, actual,
        "context", "inspect", "--format", "{{.Name}} {{.Endpoints.docker.Host}}", NULL};
    char response[PATH_MAX+256];
    size_t n;
    if (sweep_capture_root(inspect, response, sizeof response, &n, 2000) || !n ||
        response[n-1] != '\n' || memchr(response, 0, n) || memchr(response, '\n', n-1)) return 0;
    response[n-1] = 0;
    char *host = strchr(response, ' ');
    if (!host) return 0;
    *host++ = 0;
    if (strncmp(host, "unix://", 7)) return 0;
    host += 7;
    // The default system socket may be Docker Desktop's symlink. Never
    // follow it for a request, even if it matches during discovery.
    if (!strcmp(host, "/var/run/docker.sock")) {
        char target[PATH_MAX];
        if (!realpath(host, target) || strcmp(target, socket_path)) return 0;
    } else if (strcmp(host, socket_path)) return 0;
    for (size_t i = 0; response[i]; i++) {
        char c = response[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) continue;
        if (!i || !strchr("._-", c)) return 1;
    }
    return *response ? 2 : 1;
}

// 0 probes, 1 prunes dangling images, 2 prunes build cache. POST requests
// require the original socket device/inode and a fresh local context check.
int32_t sweep_audit_docker(const uint8_t *base, size_t len, int32_t step,
                           uint64_t *id, size_t fields, uint8_t *buf, size_t cap) {
    if (step < 0 || step > 2 || fields != 2 || cap < 16 || len > PATH_MAX ||
        !sweep_login_home(base, len) || getenv("DOCKER_CONTEXT") ||
        getenv("DOCKER_HOST") || getenv("DOCKER_CONFIG")) return 0;
    char home[PATH_MAX+6], socket_path[PATH_MAX], path[PATH_MAX];
    snprintf(home, sizeof home, "HOME=%.*s", (int)len, base);
    int size = snprintf(socket_path, sizeof socket_path, "%.*s/.docker/run/docker.sock", (int)len, base);
    struct stat st;
    if (size <= 0 || (size_t)size >= sizeof socket_path || !realpath(socket_path, path) ||
        strcmp(socket_path, path) || lstat(path, &st) || !S_ISSOCK(st.st_mode) ||
        st.st_uid != getuid()) return 0;
    int plan = docker_context(home, socket_path);
    if (!plan || step > plan) return 0;
    struct stat now;
    if (lstat(path, &now) || st.st_dev != now.st_dev || st.st_ino != now.st_ino) return 0;
    if (step && (id[0] != (uint64_t)st.st_dev || id[1] != (uint64_t)st.st_ino)) return 0;

    // --get puts the encoded filters in the query, even on POST. Never
    // request all images/cache or follow redirects to a different engine.
    char *urls[] = {"http://localhost/v1.47/_ping", "http://localhost/v1.47/images/prune",
        "http://localhost/v1.47/build/prune"};
    char *filters[] = {NULL, "filters={\"dangling\":[\"true\"]}", "filters={\"until\":[\"168h\"]}"};
    char *args[] = {"/usr/bin/curl", "--disable", "--silent", "--fail", "--noproxy", "*",
        "--unix-socket", socket_path, "--request", step ? "POST" : "GET",
        "--write-out", "\n%{http_code}", urls[step], "--get", step ? "--data-urlencode" : NULL,
        filters[step], NULL};
    size_t n;
    if (sweep_capture_root(args, (char *)buf, cap, &n, step ? 60000 : 2000) ||
        n <= 4 || memcmp(buf+n-4, "\n200", 4)) return 0;
    if (step) return (int32_t)(n-4);
    if (n != 6 || memcmp(buf, "OK", 2)) return 0;
    id[0] = st.st_dev;
    id[1] = st.st_ino;
    return plan;
}
