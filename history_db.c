// SPDX-License-Identifier: GPL-3.0-only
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
#include <sys/stat.h>
#include <unistd.h>

int32_t sweep_audit_same_log(int32_t first, int32_t second) {
    struct stat a, b;
    if (fstat(first, &a) || fstat(second, &b)) return -1;
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

int64_t sweep_audit_user_dir(uint8_t *path, size_t cap) {
#ifdef __APPLE__
    size_t n = confstr(_CS_DARWIN_USER_DIR, (char *)path, cap);
    if (n > 1 && n <= cap && path[0] == '/') return (int64_t)n - 1;
#else
    (void)path; (void)cap;
#endif
    return -1;
}

static int safe_file(const struct stat *st, dev_t device) {
#ifdef __APPLE__
    if (st->st_flags & SF_DATALESS) return 0;
#endif
    return S_ISREG(st->st_mode) && st->st_uid == geteuid() && st->st_dev == device &&
        st->st_nlink == 1 && !(st->st_mode & 07022) && st->st_blocks >= 0 && st->st_size >= 0;
}

#ifdef __APPLE__
#include <dlfcn.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <time.h>

static int history_timeout(void *arg) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC) >= *(uint64_t *)arg;
}

// Reject views and schema callbacks. Only the aggregate and the Cocoa time
// cutoff are needed. A table with an unexpected schema is left uncounted.
static int history_authorize(void *ctx, int action, const char *table, const char *arg,
                             const char *schema, const char *source) {
    (void)schema;
    if (source) return SQLITE_DENY;
    if (action == SQLITE_SELECT) return SQLITE_OK;
    if (action == SQLITE_READ && table && !sqlite3_stricmp(ctx, table)) return SQLITE_OK;
    if (action == SQLITE_FUNCTION && arg &&
        (!strcmp(arg, "count") || !strcmp(arg, "typeof") || !strcmp(arg, "strftime"))) return SQLITE_OK;
    return SQLITE_DENY;
}

// Query only a bounded memory snapshot. The audit never passes the path of a
// live history database, even a read-only open can create journal sidecars.
static int history_count(unsigned char *bytes, size_t size, int mode, uint64_t *count) {
    typedef int (*deserialize_fn)(sqlite3 *, const char *, unsigned char *, sqlite3_int64, sqlite3_int64, unsigned);
    deserialize_fn load = (deserialize_fn)dlsym(RTLD_DEFAULT, "sqlite3_deserialize");
    if (!load || memcmp(bytes, "SQLite format 3", 16) || bytes[18] != 1 || bytes[19] != 1) return 0;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int ok = 0;
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 2000000000ULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL) != SQLITE_OK ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL) != SQLITE_OK ||
        load(db, "main", bytes, size, size, SQLITE_DESERIALIZE_READONLY) != SQLITE_OK) goto done;
    sqlite3_progress_handler(db, 1000, history_timeout, &deadline);
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 1024 * 1024);
    sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0);
    const char *tables[] = {"record", "ZOBJECT", "LSQuarantineEvent"};
    if (sqlite3_set_authorizer(db, history_authorize, (void *)tables[mode]) != SQLITE_OK) goto done;
    const char *queries[] = {
        "SELECT count(*) FROM main.record WHERE typeof(delivered_date) IN ('integer','real') "
        "AND delivered_date < strftime('%s','now','-30 days') - 978307200",
        "SELECT count(*) FROM main.ZOBJECT WHERE typeof(ZCREATIONDATE) IN ('integer','real') "
        "AND ZCREATIONDATE < strftime('%s','now','-90 days') - 978307200",
        "SELECT count(*) FROM main.LSQuarantineEvent"
    };
    if (sqlite3_prepare_v3(db, queries[mode], -1, SQLITE_PREPARE_NO_VTAB, &stmt, NULL) != SQLITE_OK ||
        !sqlite3_stmt_readonly(stmt) || sqlite3_step(stmt) != SQLITE_ROW ||
        sqlite3_column_type(stmt, 0) != SQLITE_INTEGER) goto done;
    *count = (uint64_t)sqlite3_column_int64(stmt, 0);
    ok = sqlite3_step(stmt) == SQLITE_DONE;
done:
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok;
}

static int history_same(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
        a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec && a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
}
#endif

// 0 absent, 1 below Mole's threshold, 2 size only, 3 aggregate count, -1 unsafe.
int32_t sweep_audit_history(uint64_t dir, int32_t mode, uint64_t *out, size_t cap) {
    const char *files[] = {"db", "knowledgeC.db", "com.apple.LaunchServices.QuarantineEventsV2"};
    if (!dir || mode < 0 || mode > 2 || cap < 2) return -1;
    const char *name = files[mode];
    int parent = dirfd((DIR *)(uintptr_t)dir);
    struct stat folder, st;
    if (fstat(parent, &folder) || folder.st_uid != geteuid() || (folder.st_mode & 0022)) return -1;
    if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW)) return errno == ENOENT ? 0 : -1;
    if (!safe_file(&st, folder.st_dev)) return -1;
    uint64_t blocks = st.st_blocks;
    int active = 0;
    const char *suffix[] = {"-wal", "-shm", "-journal"};
    for (int i = 0; i < 3; ++i) {
        char sidecar[96];
        snprintf(sidecar, sizeof sidecar, "%s%s", name, suffix[i]);
        struct stat other;
        if (fstatat(parent, sidecar, &other, AT_SYMLINK_NOFOLLOW)) {
            if (errno != ENOENT) return -1;
            continue;
        }
        if (!safe_file(&other, folder.st_dev)) return -1;
        active = 1;
        if (i < 2) blocks += other.st_blocks;
    }
    out[0] = mode == 1 ? blocks * 512 : (uint64_t)st.st_size;
    if ((!mode && (out[0]+1023)/1024 < 51200) || (mode == 1 && (blocks+1)/2 < 102400)) return 1;
    if (active || st.st_size < 100 || st.st_size > 128*1024*1024) return 2;
#ifdef __APPLE__
    int fd = openat(parent, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 2;
    struct stat current, after;
    size_t size = (size_t)st.st_size;
    unsigned char *data = malloc(size);
    int ok = data && !fstat(fd, &current) && history_same(&st, &current) &&
        pread(fd, data, size, 0) == st.st_size && !fstat(fd, &current) && history_same(&st, &current) &&
        !fstat(parent, &after) && history_same(&folder, &after);
    close(fd);
    if (ok) ok = history_count(data, size, mode, &out[1]);
    free(data);
    if (ok && cap == 10) {
        out[2] = st.st_dev; out[3] = st.st_ino;
        out[4] = st.st_mtimespec.tv_sec; out[5] = st.st_mtimespec.tv_nsec;
        out[6] = st.st_ctimespec.tv_sec; out[7] = st.st_ctimespec.tv_nsec;
        out[8] = st.st_size; out[9] = folder.st_ino;
    }
    if (ok) return 3;
#endif
    return 2;
}
