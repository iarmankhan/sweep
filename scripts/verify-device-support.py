#!/usr/bin/env python3
"""Exercise DeviceSupport and browser caches in a private macOS build without observing live processes."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import verify_clean
import verify_quarantine

# Include libproc before substituting the two calls in the staged editor.c.
# No UID spoofing. Exercise the normal owner checks and executable matcher.
PROCESSES = r"""
#include <errno.h>
#include <libproc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fixture_list(uint32_t type, uint32_t uid, void *buffer, int size) {
    const pid_t pids[] = {getpid(), getpid() == 42 ? 43 : 42};
    if (type != PROC_UID_ONLY || uid != geteuid() || !getenv("HOME") ||
        strcmp(getenv("HOME"), FIXTURE_HOME)) return -1;
    if (!buffer) return sizeof pids;
    if (size < (int)sizeof pids) return -1;
    memcpy(buffer, pids, sizeof pids);
    return sizeof pids;
}

static int fixture_path(int pid, void *buffer, uint32_t size) {
    (void)pid;
    const char *path = getenv("FIXTURE_EXECUTABLE");
    if (path && !*path) { errno = EACCES; return -1; }
    if (!access(FIXTURE_HOME "/busy", F_OK)) path = "/fixture/XCTRunner";
    return snprintf(buffer, size, "%s", path ? path : "/fixture/idle");
}

#define proc_listpids fixture_list
#define proc_pidpath fixture_path
"""


def build(stage, home):
    for pattern in ("*.blood", "*.c"):
        for source in ROOT.glob(pattern):
            if not source.is_file() or source.is_symlink():
                continue
            shutil.copyfile(source, stage / source.name)
    editor = stage / "editor.c"
    editor.write_text(f"#define FIXTURE_HOME {json.dumps(str(home))}\n" + PROCESSES + editor.read_text())

    # Quarantine's lsof check expects only the pinned descriptor held by its
    # caller. Return that fixture response without enumerating other processes.
    inspector = stage / "fixture-lsof"
    inspector.write_text('#!/bin/sh\nprintf "%s\\n" "$PPID"\n')
    inspector.chmod(0o700)
    quarantine = stage / "quarantine.c"
    source = quarantine.read_text()
    if '"/usr/sbin/lsof"' not in source:
        raise RuntimeError("open-file inspector changed, update the fixture")
    quarantine.write_text(source.replace('"/usr/sbin/lsof"', json.dumps(str(inspector))))
    subprocess.run(["blood", "build", "-o", "sweep"], cwd=stage, check=True)


def check(stage, home):
    # Reuse the retention, whitelist, confirmation race and restore checks.
    binary = stage / "sweep"
    verify_clean.BIN = verify_quarantine.BINARY = binary
    verify_clean.check_device_support(home)
    root = home / "Library/Developer/Xcode"
    old = root / "iOS DeviceSupport/old"
    for folder in ("mole", "sweep"):
        (home / ".config" / folder / "whitelist").unlink()
    env = dict(HOME=str(home), TERM="dumb", PATH="/usr/bin:/bin", MO_NO_OPLOG="1")

    def inventory(**overrides):
        data = subprocess.check_output([binary, "clean", "-n", "--json"], env=dict(env, **overrides))
        return [Path(row["path"]) for row in json.loads(data)["items"]]

    index = inventory().index(old) + 1
    for tool in ("Xcode", "Simulator", "xcodebuild", "xctest", "XCTRunner", "simctl",
                 "XCBBuildService", "swift-frontend", "com.apple.dt.XCTest/Helper", ""):
        rows = inventory(FIXTURE_EXECUTABLE=f"/fixture/{tool}" if tool else "")
        assert not any(root in path.parents for path in rows), (tool, rows)

    def start_tool():
        (home / "busy").touch()
        return b"yes\n"

    verify_quarantine.interact(home, env, ["clean"], [(b"by number", f"{index}\n".encode()),
                                (b"Type yes", start_tool)], expected=1, binary=binary)
    assert (old / "payload").read_bytes() == b"data"


def check_browser(stage, home):
    binary = stage / "sweep"
    env = dict(HOME=str(home), TERM="dumb", PATH="/usr/bin:/bin", MO_NO_OPLOG="1")
    subprocess.run(["git", "init", "-q", home], check=True, env=env)
    profile = home / "Library/Caches/com.ardia.browser/Chromium/Profile p-12"
    cache = profile / "Cache"
    verify_clean.put(cache / "payload", b"cache")
    verify_clean.put(profile / "Accounts/session", b"private")
    lock = home / "Library/Application Support/com.ardia.browser/Chromium/SingletonLock"
    lock.parent.mkdir(parents=True)
    command = [binary, "quarantine", cache, "--apply"]
    for exe in ("/fixture/Ardia.app/Contents/Frameworks/Helper", "/fixture/Ardia Helper", ""):
        result = subprocess.run(command, env=dict(env, FIXTURE_EXECUTABLE=exe), capture_output=True)
        assert result.returncode and b"profile lock" in result.stderr, result
    lock.symlink_to("missing")
    result = subprocess.run(command, env=env, capture_output=True)
    assert result.returncode and b"profile lock" in result.stderr, result
    lock.unlink()
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert not cache.exists() and (profile / "Accounts/session").read_bytes() == b"private"
    [receipt] = json.loads(subprocess.check_output([binary, "history", "--receipts", "--json"], env=env))
    restore = [binary, "restore", receipt["receipt"], "--apply"]
    result = subprocess.run(restore, env=dict(env, FIXTURE_EXECUTABLE="/fixture/Ardia"), capture_output=True)
    assert result.returncode and b"profile lock" in result.stderr and not cache.exists(), result
    paired_lock = lock.parent / "Profile p-12/SingletonLock"
    paired_lock.parent.mkdir()
    paired_lock.symlink_to("missing")
    result = subprocess.run(restore, env=env, capture_output=True)
    assert result.returncode and b"profile lock" in result.stderr and not cache.exists(), result
    paired_lock.unlink()
    subprocess.run(restore, env=env, check=True, capture_output=True)
    assert (cache / "payload").read_bytes() == b"cache"


def check_guarded_cache(stage, home, relative, private, owners):
    binary = stage / "sweep"
    env = dict(HOME=str(home), TERM="dumb", PATH="/usr/bin:/bin", MO_NO_OPLOG="1")
    root = home / "Library/Application Support"
    cache = root / relative
    verify_clean.put(cache / "module.bin", b"fixture")
    verify_clean.put(root / private, b"private")
    command = [binary, "quarantine", cache, "--apply"]
    for owner in (*owners, ""):
        exe = f"/fixture/{owner}" if owner else ""
        result = subprocess.run(command, env=dict(env, FIXTURE_EXECUTABLE=exe), capture_output=True)
        assert result.returncode and cache.is_dir(), result
    subprocess.run(command, env=env, check=True, capture_output=True)
    assert not cache.exists() and (root / private).read_bytes() == b"private"
    [receipt] = json.loads(subprocess.check_output([binary, "history", "--receipts", "--json"], env=env))
    restore = [binary, "restore", receipt["receipt"], "--apply"]
    result = subprocess.run(restore, env=dict(env, FIXTURE_EXECUTABLE=f"/fixture/{owners[-1]}"), capture_output=True)
    assert result.returncode and not cache.exists()
    subprocess.run(restore, env=env, check=True, capture_output=True)
    assert (cache / "module.bin").read_bytes() == b"fixture"


def check_guarded_caches(stage, home):
    check_guarded_cache(stage, home, "pyinstaller/bincache00py311", "pyinstaller/hooks/user.py",
                        ("pyinstaller", "python3.13", "PyPy3", "Python"))
    check_guarded_cache(stage, home, "CodeBuddyExtension/logs", "CodeBuddyExtension/User/state",
                        ("CodeBuddy", "CodeBuddy CN.app/Contents/Frameworks/Helper", "WorkBuddy"))
    check_guarded_cache(stage, home, "Zed/node/node-v24.11.0-darwin-arm64/cache", "Zed/db/state", ("Zed",))
    check_guarded_cache(stage, home, "Notion/Partitions/default/Code Cache", "Notion/Partitions/default/IndexedDB/state",
                        ("Notion", "Notion Helper"))
    check_guarded_cache(stage, home, "Postman/Partitions/dev/Cache", "Postman/Partitions/dev/IndexedDB/state",
                        ("Postman", "Postman Helper"))


if __name__ == "__main__":
    if sys.platform != "darwin" or not os.geteuid():
        raise SystemExit("Run as a non-root macOS user")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp).resolve()
        home = stage / "home"
        home.mkdir()
        build(stage, home)
        check(stage, home)
        (home / "busy").unlink()
        check_browser(stage, home)
        check_guarded_caches(stage, home)
    print("Application and browser caches, DeviceSupport retention, restore and synthetic activity guards passed")
