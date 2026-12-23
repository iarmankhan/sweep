// SPDX-License-Identifier: GPL-3.0-only
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <sqlite3.h>
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int clean_journal(int dir, const char *leaf) {
    const char *suffix[] = {"-journal", "-wal", "-shm"};
    for (size_t i = 0; i < 3; i++) {
        struct stat st;
        char sidecar[NAME_MAX + 1];
        if (snprintf(sidecar, sizeof sidecar, "%s%s", leaf, suffix[i]) >= (int)sizeof sidecar ||
            !fstatat(dir, sidecar, &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT) return 0;
    }
    return 1;
}

static int stamp(const struct stat *st, uint64_t *out) {
    if (!S_ISREG(st->st_mode) || st->st_uid != geteuid() || st->st_nlink != 1 ||
        (st->st_mode & 07022) || st->st_size < 100) return 0;
#ifdef __APPLE__
    if (st->st_flags & SF_DATALESS) return 0;
    struct timespec m = st->st_mtimespec, c = st->st_ctimespec;
#else
    struct timespec m = st->st_mtim, c = st->st_ctim;
#endif
    out[0] = st->st_dev; out[1] = st->st_ino;
    out[2] = m.tv_sec; out[3] = m.tv_nsec;
    out[4] = c.tv_sec; out[5] = c.tv_nsec;
    out[6] = st->st_size;
    return 1;
}

static int unchanged(int dir, const char *leaf, const uint64_t *expected) {
    struct stat st;
    uint64_t now[7];
    return !fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW) && stamp(&st, now) &&
        !memcmp(expected, now, sizeof now) && clean_journal(dir, leaf);
}

static uint64_t be32(const uint8_t *p) {
    return (uint64_t)p[0] << 24 | (uint64_t)p[1] << 16 | (uint64_t)p[2] << 8 | p[3];
}

// Read the SQLite header without invoking the pager: even opening a live
// database read-only through SQLite can create or modify shared memory.
static int inspect(int dir, const char *leaf, uint64_t *out) {
    struct stat st, folder;
    if (fstat(dir, &folder) || folder.st_uid != geteuid() || (folder.st_mode & 0022)) return -1;
    if (fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW)) return errno == ENOENT ? 0 : -1;
    if (!stamp(&st, out) || st.st_dev != folder.st_dev || !clean_journal(dir, leaf)) return -1;
    out[8] = folder.st_ino;
    int fd = openat(dir, leaf, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    uint8_t header[100];
    uint64_t actual[7];
    int ok = !fstat(fd, &st) && stamp(&st, actual) && !memcmp(out, actual, sizeof actual) &&
        pread(fd, header, sizeof header, 0) == sizeof header;
    close(fd);
    if (!ok || !unchanged(dir, leaf, out) || memcmp(header, "SQLite format 3", 16)) return -1;
    if (out[6] > 100 * 1024 * 1024) return 3;
    uint64_t page = (uint64_t)header[16] << 8 | header[17];
    if (page == 1) page = 65536;
    uint64_t pages = be32(header + 28), free_pages = be32(header + 36);
    if (page < 512 || (page & (page - 1)) || header[18] != 1 || header[19] != 1 ||
        be32(header + 24) != be32(header + 92) || !pages || page * pages != out[6] ||
        free_pages >= pages) return -1;
    out[7] = free_pages * page;
    return free_pages * 100 >= pages * 5 ? 1 : 2;
}

#ifdef __APPLE__
static int expired(void *limit) {
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec >= *(time_t *)limit;
}

static int single(sqlite3 *db, const char *sql, const char *expected) {
    sqlite3_stmt *stmt = NULL;
    int ok = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_text(stmt, 0) &&
        !strcmp((const char *)sqlite3_column_text(stmt, 0), expected) && sqlite3_step(stmt) == SQLITE_DONE;
    sqlite3_finalize(stmt);
    return ok;
}

// VACUUM can renumber implicit row IDs. Only handle ordinary tables with
// explicit integer row IDs or WITHOUT ROWID, and never virtual tables.
static int stable_rows(sqlite3 *db) {
    // Schema objects can shadow table-valued PRAGMAs. Verify their absence
    // directly in the catalog before relying on any of those results.
    if (!single(db, "SELECT count(*) FROM main.sqlite_schema WHERE lower(name) GLOB 'pragma_*'", "0"))
        return 0;
    return single(db,
        "SELECT count(*) FROM pragma_table_list AS t WHERE t.schema='main' AND "
        "t.name NOT GLOB 'sqlite_*' AND (t.type IN ('virtual','shadow') OR "
        "(t.type='table' AND t.wr=0 AND ("
        "NOT EXISTS (SELECT 1 FROM pragma_table_info(t.name) WHERE pk=1 AND upper(type)='INTEGER') "
        "OR EXISTS (SELECT 1 FROM pragma_index_list(t.name) WHERE origin='pk'))))", "0");
}

// SQLite opens an absolute filename while preview holds a directory
// descriptor. Rebind both names to the approved objects before each write.
static int visible_database(sqlite3 *db, int dir, const char *leaf, const char *path,
                            const uint64_t *expected) {
    char resolved[PATH_MAX];
    struct stat folder, visible;
    uint64_t current[7];
    int moved = 1;
    if (!realpath(path, resolved) || strcmp(path, resolved) || leaf <= path + 1) return 0;
    resolved[leaf - path - 1] = 0;
    if (lstat(resolved, &folder) || !S_ISDIR(folder.st_mode) || folder.st_uid != geteuid() ||
        (folder.st_mode & 0022) || (uint64_t)folder.st_dev != expected[0] ||
        (uint64_t)folder.st_ino != expected[8] || lstat(path, &visible) ||
        !stamp(&visible, current) || memcmp(current, expected, sizeof current) ||
        !unchanged(dir, leaf, expected)) return 0;
    return !db || (sqlite3_file_control(db, "main", SQLITE_FCNTL_HAS_MOVED, &moved) == SQLITE_OK && !moved);
}

static int compact(int dir, const char *leaf, const char *path, const uint64_t *expected) {
    struct timespec now;
    sqlite3 *db = NULL;
    int result = -1, lock = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &now) || !visible_database(NULL, dir, leaf, path, expected)) return -1;
    time_t deadline = now.tv_sec + 10;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, NULL) != SQLITE_OK) goto done;
    sqlite3_progress_handler(db, 1000, expired, &deadline);
    if (sqlite3_db_readonly(db, "main") != 0 ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL) != SQLITE_OK ||
        sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL) != SQLITE_OK ||
        (!sqlite3_compileoption_used("OMIT_LOAD_EXTENSION") &&
         sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, NULL) != SQLITE_OK) ||
        !single(db, "PRAGMA locking_mode=EXCLUSIVE", "exclusive") ||
        !visible_database(db, dir, leaf, path, expected) ||
        sqlite3_exec(db, "BEGIN EXCLUSIVE", NULL, NULL, NULL) != SQLITE_OK ||
        !stable_rows(db) || !single(db, "PRAGMA integrity_check", "ok") ||
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_file_control(db, "main", SQLITE_FCNTL_LOCKSTATE, &lock) != SQLITE_OK ||
        lock != SQLITE_LOCK_EXCLUSIVE ||
        expired(&deadline) ||
        clock_gettime(CLOCK_MONOTONIC, &now)) goto done;
    deadline = now.tv_sec + 20;
    if (visible_database(db, dir, leaf, path, expected) &&
        sqlite3_exec(db, "VACUUM", NULL, NULL, NULL) == SQLITE_OK &&
        single(db, "PRAGMA integrity_check", "ok")) result = 1;
done:
    if (db && sqlite3_close(db) != SQLITE_OK) result = -1;
    return result;
}
#endif

int32_t sweep_database(uint64_t parent, const uint8_t *raw, size_t n,
                       uint64_t *info, size_t count, int32_t apply) {
    if (!parent || !n || n >= PATH_MAX || raw[0] != '/' || memchr(raw, 0, n) ||
        count != 9 || !geteuid() || getuid() != geteuid()) return -1;
    char path[PATH_MAX];
    memcpy(path, raw, n);
    path[n] = 0;
    const char *leaf = strrchr(path, '/') + 1;
    if (strcmp(leaf, "chat.db") && strcmp(leaf, "History.db") && strcmp(leaf, "TopSites.db")) return -1;
    int dir = dirfd((DIR *)(uintptr_t)parent);
    if (!apply) return inspect(dir, leaf, info);
#ifdef __APPLE__
    uint64_t fresh[9];
    if (inspect(dir, leaf, fresh) == 1 && !memcmp(info, fresh, sizeof fresh))
        return compact(dir, leaf, path, fresh);
#endif
    return -1;
}
