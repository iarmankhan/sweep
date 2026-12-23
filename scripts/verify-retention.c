// SPDX-License-Identifier: GPL-3.0-only
#include "../database.c"
#include "../history_db.c"
#include <signal.h>
#include <sys/resource.h>

int main(int argc, char **argv) {
    if (argc != 3 || !getuid() || argv[1][0] != '/' ||
        (strcmp(argv[2], "prune") && strcmp(argv[2], "refuse") && strcmp(argv[2], "short-copy"))) return 1;
    struct stat driver, current;
    if (stat(argv[0], &driver) || lstat("./retention", &current) ||
        driver.st_ino != current.st_ino || driver.st_dev != current.st_dev) return 1;
    DIR *fixture = opendir(".");
    if (!fixture) return 1;
    uint64_t dir = (uintptr_t)fixture, info[10] = {0};
    int mode = !strcmp(strrchr(argv[1], '/') + 1, "knowledgeC.db");
    int audit = sweep_audit_history(dir, mode, info, 10);
    if (audit != 3 || info[1] != 1) return 1;
    if (!strcmp(argv[2], "short-copy")) {
        struct rlimit limit = {65536, 65536};
        if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit)) return 1;
    }
    int result = sweep_audit_prune(dir, dir, (const uint8_t *)argv[1], strlen(argv[1]), info, 10);
    closedir(fixture);
    return result != (!strcmp(argv[2], "prune") ? 1 : -1);
}
