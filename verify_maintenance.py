"""Verify maintenance under a disposable HOME and an isolated Homebrew prefix."""
from contextlib import closing
import json
import os
import plistlib
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

from verify import BIN, put
import verify_quarantine


def verify_retention(home):
    # Exercise the native transaction directly. The CLI intentionally refuses
    # access to history when HOME is different from the login directory.
    if sys.platform != "darwin":
        return
    home.mkdir(mode=0o700)
    driver = home / "retention"
    source = Path(__file__).resolve().parent
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", str(source / "scripts/verify-retention.c"),
                    "-lsqlite3", "-o", driver], check=True)

    for name, table, column, days, mib in (("db", "record", "delivered_date", 30, 51),
                                          ("knowledgeC.db", "ZOBJECT", "ZCREATIONDATE", 90, 101)):
        path = home / name
        with closing(sqlite3.connect(path)) as conn:
            conn.execute(f"CREATE TABLE {table}(id INTEGER PRIMARY KEY, {column} REAL, data BLOB)")
            cutoff = int(time.time()) - 978307200 - days * 86400
            conn.execute(f"INSERT INTO {table} VALUES (1, ?, zeroblob(?)), (2, ?, NULL), "
                         "(3, NULL, NULL), (4, '000-invalid', NULL), (5, x'00', NULL)",
                         (cutoff - 86400, mib * 1024**2, cutoff + 86400))
            conn.commit()
        original = path.read_bytes()
        backup = home / ".sweep-history-backups"
        if name == "db":
            backup.symlink_to(home)
            subprocess.run([driver, path, "refuse"], check=True, cwd=home)
            assert path.read_bytes() == original
            backup.unlink()
            backup.mkdir(mode=0o700)
            stat = path.stat()
            sec, ns = divmod(stat.st_ctime_ns, 10**9)
            prior = backup / f"{name}.{stat.st_ino}.{sec}.{ns}"
            prior.write_bytes(b"existing")
            subprocess.run([driver, path, "refuse"], check=True, cwd=home)
            assert path.read_bytes() == original and prior.read_bytes() == b"existing"
            prior.unlink()
            subprocess.run([driver, path, "short-copy"], check=True, cwd=home)
            assert path.read_bytes() == original and not list(backup.iterdir())
        subprocess.run([driver, path, "prune"], check=True, cwd=home)
        copy, = backup.glob(name + ".*")
        assert copy.stat().st_mode & 0o777 == 0o600 and copy.read_bytes() == original
        with closing(sqlite3.connect(path)) as conn:
            assert list(conn.execute(f"SELECT id FROM {table} ORDER BY id")) == [(2,), (3,), (4,), (5,)]
            assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def verify_touchid(home):
    home.mkdir(mode=0o700)
    env = dict(HOME=str(home), PATH="/usr/bin:/bin")
    policy = home / "sudo"
    overlay = home / "sudo_local"
    policy.write_text("auth include sudo_local\nauth required pam_opendirectory.so\n")
    overlay.write_text("auth sufficient pam_tid.so\n")
    overlay.chmod(0o444)
    for flag in ("MOLE_TEST_MODE", "MOLE_TEST_NO_AUTH"):
        fixture = dict(env, MOLE_PAM_SUDO_FILE=str(policy), **{flag: "1"})
        assert b"already enabled" in subprocess.check_output([BIN, "touchid", "enable", "-n"], env=fixture)
        preview = subprocess.check_output([BIN, "touchid", "disable", "-n"], env=fixture)
        assert b"Would disable" in preview and json.loads(preview.split(b"Target file: ", 1)[1]) == str(overlay)
    overlay = overlay.rename(home / "explicit-local")
    pam = dict(env, MOLE_TEST_MODE="1", MOLE_PAM_SUDO_FILE=str(policy), MOLE_PAM_SUDO_LOCAL_FILE=str(overlay))
    verify_quarantine.interact(home, pam, ("touchid",), [(b"show instructions (disable)", b"q")])
    verify_quarantine.interact(home, pam, ("touchid", "-n"), [(b"preview (disable)", b"\r"), (b"Would disable Touch ID", b"")])
    assert overlay.read_text() == "auth sufficient pam_tid.so\n"
    policy.write_text("#auth include sudo_local\nauth required pam_opendirectory.so\n")
    assert b"not configured" in subprocess.check_output([BIN, "touchid", "status"], env=pam)
    assert subprocess.run([BIN, "touchid", "enable"], env=pam, capture_output=True).returncode
    policy.write_text("auth include sudo_local\nauth sufficient pam_tid.so\nauth required pam_opendirectory.so\n")
    before = policy.read_bytes(), overlay.read_bytes()
    for action, expected in (("enable", b"Migrate"), ("disable", b"Disable")):
        result = subprocess.check_output([BIN, "touchid", action, "-n"], env=pam)
        assert expected in result and b"legacy rule" in result
        assert subprocess.run([BIN, "touchid", action], env=pam, input=b"yes\n", capture_output=True).returncode
        assert (policy.read_bytes(), overlay.read_bytes()) == before

    # Recognize active custom policies without offering to rewrite them.
    overlay.chmod(0o600)
    for include, module in (("sudo_local # local settings", "pam_tid.so"),
                            ("sudo_local", "/usr/lib/pam/pam_tid.so")):
        policy.write_text(f"auth include {include}\nauth required pam_opendirectory.so\n")
        overlay.write_text(f"auth sufficient {module}\n")
        before = policy.read_bytes(), overlay.read_bytes()
        assert b"is enabled" in subprocess.check_output([BIN, "touchid", "status"], env=pam)
        preview = subprocess.check_output([BIN, "touchid", "disable", "-n"], env=pam)
        assert b"Manual review required" in preview and b"Would disable" not in preview
        assert subprocess.run([BIN, "touchid", "disable"], env=pam, capture_output=True).returncode
        assert (policy.read_bytes(), overlay.read_bytes()) == before


def verify_databases(home):
    home.mkdir(mode=0o700)
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", MOLE_ASSUME_VPN_ACTIVE="1")
    rules = home / ".config/mole/whitelist_optimize"
    put(rules, b"prevent_network_dsstore\nlegacy_overrides_audit\nspotlight_index_optimize\n"
               b"launch_agents_cleanup\nsaved_state_cleanup\nnetwork_optimization\nperiodic_maintenance\n"
               b"cache_refresh\nshared_file_list_repair\nfix_broken_configs\n")
    chat = home / "Library/Messages/chat.db"
    chat.parent.mkdir(parents=True)
    conn = sqlite3.connect(chat)
    try:
        conn.executescript("CREATE TABLE events(id INTEGER PRIMARY KEY, payload BLOB);"
                           "INSERT INTO events VALUES(1, zeroblob(131072)), (2, 'keep');")
        conn.commit()
        safari = home / "Library/Safari"
        safari.mkdir()
        compact = safari / "TopSites.db"
        shutil.copyfile(chat, compact)
        conn.execute("DELETE FROM events WHERE id=1")
        conn.commit()
    finally:
        conn.close()
    original = chat.read_bytes()
    oversized = safari / "History.db"
    put(oversized, original)
    with oversized.open("ab") as stream:
        stream.truncate(104857601)

    def plan():
        return subprocess.check_output([BIN, "optimize", "-n"], env=env)

    preview = plan()
    assert b"in free pages] SQLite Messages/chat.db" in preview, preview
    assert b"already compact] SQLite Safari/TopSites.db" in preview, preview
    assert b"over 100 MiB] SQLite Safari/History.db" in preview, preview
    assert chat.read_bytes() == original and list(chat.parent.iterdir()) == [chat]
    for suffix in ("-shm", "-wal", "-journal"):
        sidecar = chat.with_name(chat.name + suffix)
        sidecar.touch()
        assert b"in free pages]" not in plan() and sidecar.is_file()
        sidecar.unlink()
    link = chat.with_name("shared")
    os.link(chat, link)
    assert b"in free pages]" not in plan()
    link.unlink()
    chat.rename(link)
    chat.symlink_to(link)
    assert b"in free pages]" not in plan()
    chat.unlink()
    link.rename(chat)
    whitelist = rules.with_name("whitelist")
    put(whitelist, b"~/Library/Messages/chat.db\n")
    assert b"Messages/chat.db" not in plan()
    whitelist.unlink()
    previous = rules.read_bytes()
    rules.write_bytes(previous + b"sqlite_vacuum\n")
    assert b"] SQLite " not in plan()
    rules.write_bytes(previous)
    if sys.platform != "darwin":
        return
    if b"Close Mail, Safari and Messages" in preview:
        print("SQLite compaction skipped because an owning app was active or could not be verified")
        return

    prompt = b"Compact SQLite Messages/chat.db"
    verify_quarantine.interact(home, env, ("optimize",), [(prompt, b"no\n")])
    assert chat.read_bytes() == original

    def replace_before_consent():
        chat.rename(link)
        chat.write_bytes(original)
        return b"yes\n"

    verify_quarantine.interact(home, env, ("optimize",), [(prompt, replace_before_consent)], expected=1)
    assert chat.read_bytes() == link.read_bytes() == original
    verify_quarantine.interact(home, env, ("optimize",), [(prompt, b"yes\n")])
    assert chat.stat().st_size < len(original)
    conn = sqlite3.connect(chat)
    try:
        assert conn.execute("SELECT id, payload FROM events").fetchall() == [(2, "keep")]
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        # A schema object can hide tables that would have row IDs renumbered.
        conn.executescript("CREATE TABLE implicit_ids(value BLOB);"
                           "INSERT INTO implicit_ids VALUES(zeroblob(131072)), ('keep');"
                           "DELETE FROM implicit_ids WHERE rowid=1;"
                           "CREATE TABLE PRAGMA_Table_LIST(schema, name, type, wr);")
    finally:
        conn.close()
    shadowed = chat.read_bytes()
    verify_quarantine.interact(home, env, ("optimize",), [(prompt, b"yes\n")], expected=1)
    assert chat.read_bytes() == shadowed


def verify_repairs(home):
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", MOLE_ASSUME_VPN_ACTIVE="1")
    library = home / "Library"
    cache = library / "Caches/com.apple.iconservices"
    put(cache / "thumb", b"sample")
    (cache.parent / "com.apple.iconservices.store").symlink_to(cache)
    rules = home / ".config/mole/whitelist_optimize"
    put(rules, b"prevent_network_dsstore\nlegacy_overrides_audit\nspotlight_index_optimize\n"
               b"launch_agents_cleanup\nsaved_state_cleanup\nnetwork_optimization\nperiodic_maintenance\n")
    quicklook = cache.parent / "com.apple.QuickLook.thumbnailcache"
    put(quicklook / "kept", b"private")
    put(rules.with_name("whitelist"), b"~/Library/Caches/com.apple.QuickLook.thumbnailcache/kept\n")
    preview = subprocess.check_output([BIN, "optimize", "-n"], env=env)
    assert b"[protected] Reset Quick Look" in preview and str(quicklook).encode() not in preview
    assert b"Finder cache" in preview and str(cache).encode() in preview
    assert b"com.apple.iconservices.store" not in preview and (cache / "thumb").is_file()
    original_rules = rules.read_bytes()
    rules.write_bytes(original_rules.replace(b"network_optimization", b"system_maintenance") +
                      b"~/Library/Caches/com.apple.iconservices")
    protected = subprocess.check_output([BIN, "optimize", "-n"], env=env)
    assert b"Finder cache" not in protected and (cache / "thumb").is_file()
    assert b"[protected] Flush directory service caches" in protected
    rules.write_bytes(original_rules.replace(b"network_optimization", b""))
    vpn = subprocess.check_output([BIN, "optimize", "-n"], env=env)
    assert b"DNS cache refresh skipped, active VPN detected" in vpn
    assert b"DNS cache refreshed" not in vpn
    rules.write_bytes(original_rules)
    if sys.platform != "darwin":
        return

    # Only the malformed third-party plist and list may be offered. Never
    # run maintenance commands on the host. Everything else is disabled.
    rules.write_bytes(rules.read_bytes() + b"cache_refresh\n")
    prefs = library / "Preferences"
    lists = library / "Application Support/com.apple.sharedfilelist"
    broken = prefs / "ByHost/org.example.damaged.plist"
    damaged_list = lists / "favorites.sfl3"
    invalid = b"<?xml version='1.0'?><plist><dict><key>missing"
    for path in (broken, damaged_list, prefs / "com.apple.fake.plist", prefs / "loginwindow.plist",
                 prefs / ".GlobalPreferences.plist", prefs / "org.protected.plist",
                 lists / "ApplicationRecentDocuments/keep.sfl3"):
        put(path, invalid)
    put(prefs / "org.valid.plist", plistlib.dumps({"ok": True}, fmt=plistlib.FMT_BINARY))
    (prefs / "alias.plist").symlink_to(broken)
    put(rules.with_name("whitelist"), b"~/Library/Preferences/org.protected.plist\n")
    # Bind the Git ownership check to this fixture, independent of any parent repository.
    subprocess.run(["git", "init", "-q", home], check=True, env=env)
    trash = home / ".Trash"
    trash.mkdir(mode=0o700)
    preview = subprocess.check_output([BIN, "optimize", "-n"], env=env)
    assert preview.count(b"[review]") == 2 and b"Finder cache" not in preview, preview
    assert broken.read_bytes() == damaged_list.read_bytes() == invalid and not list(trash.iterdir())

    # Invalid empty shared lists qualify. A truncated enumeration must
    # discard the whole list family but preserve independent repairs.
    empty = lists / "empty.sfl4"
    empty.touch()
    preview = subprocess.check_output([BIN, "optimize", "-n"], env=env)
    assert str(empty).encode() in preview and b"ApplicationRecentDocuments" not in preview
    deep = lists.joinpath(*(["subdir"] * 17))
    deep.mkdir(parents=True)
    partial = subprocess.check_output([BIN, "optimize", "-n"], env=env)
    assert b"[incomplete]" in partial and str(broken).encode() in partial
    assert b"Damaged shared file list" not in partial and empty.exists()
    deep.rmdir()
    empty.unlink()

    def repair_before_consent():
        broken.write_bytes(plistlib.dumps({"fixed": True}))
        return b"yes\n"

    marker = b"Type yes to move"
    verify_quarantine.interact(home, env, ("optimize",), [(marker, repair_before_consent),
                               (marker, b"no\n")], expected=1)
    assert broken.exists() and damaged_list.is_file() and not list(trash.iterdir())
    verify_quarantine.interact(home, env, ("optimize",), [(marker, b"yes\n")])
    assert not damaged_list.exists() and (trash / "Sweep - com.apple.sharedfilelist - favorites.sfl3").read_bytes() == invalid
    assert plistlib.loads(broken.read_bytes()) == {"fixed": True}


def verify_standalone(home):
    home.mkdir(mode=0o700)
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", TERM="dumb")
    version = subprocess.check_output([BIN, "--version"], env=env).splitlines()[0].split()[1].decode()
    root = home / ".local/opt/sweep" / version
    compat = root / "compat"
    compat.mkdir(parents=True)
    binary = root / "sweep"
    shutil.copy2(BIN, binary)
    binary.chmod(0o755)
    mo, mole = compat / "mo", compat / "mole"
    for alias in (mo, mole):
        alias.symlink_to("../sweep")
    notes = compat / "personal"
    notes.write_bytes(b"keep")
    other = home / ".local/bin/mo"
    put(other, b"unrelated")

    preview = subprocess.check_output([mo, "remove", "-n"], env=env)
    assert all(str(p).encode() in preview for p in (mo, mole, binary)) and b"brew uninstall" not in preview
    assert subprocess.run([binary, "remove"], env=env, input=b"yes\n", capture_output=True).returncode
    assert binary.exists() and mo.is_symlink() and mole.is_symlink()
    assert str(binary).encode() in subprocess.check_output([mole, "update", "--force", "-n"], env=env)
    assert b"nightly for the current main commit" in subprocess.check_output([mo, "update", "--nightly", "-n"], env=env)
    assert subprocess.run([mo, "update"], env=env, input=b"yes\n", capture_output=True).returncode
    if os.geteuid() == 0:
        return

    mole.unlink()
    assert b"Repair missing mole" in subprocess.check_output([binary, "update", "-n"], env=env)
    assert not mole.is_symlink()

    def insert_alias():
        mole.symlink_to(other)
        return b"repair\n"

    verify_quarantine.interact(home, env, ["update"], [(b"Type repair", insert_alias)], 1, binary)
    assert mole.resolve() == other
    mole.unlink()
    verify_quarantine.interact(home, env, ["update"], [(b"Type repair", b"repair\n")], 0, binary)
    assert os.readlink(mole) == "../sweep" and notes.read_bytes() == b"keep"

    # Only a recent private Sweep notice can enable U. Dry-run proves
    # dispatch through the normal update command without using the network.
    def hidden():
        verify_quarantine.interact(home, dict(env, MOLE_DRY_RUN="1"), [],
                                   [(b"Q Quit", b"U"), (b"Q Quit", b"q")], binary=mo)

    notice = home / ".cache/sweep/update"
    put(home / ".cache/mole/update_message", b"Update 99.0.0 available, run mo update")
    hidden()
    assert not notice.exists()
    put(notice, f"# Sweep update v1\n{version}\n{version}\n".encode())
    hidden()
    notice.write_text(f"# Sweep update v1\n{version}\n99.0.0\n")
    notice.chmod(0o644)
    hidden()
    notice.chmod(0o600)
    os.utime(notice, (1, 1))
    hidden()
    notice.touch()
    target = home / "redirect"
    notice.rename(target)
    notice.symlink_to(target)
    hidden()
    notice.unlink()
    target.rename(notice)
    verify_quarantine.interact(home, dict(env, MOLE_DRY_RUN="1"), [],
                               [(b"U Update", b"\x1b[200~v\x1b[201~"), (b"U Update", b"u"),
                                (b"Standalone update:", b"")], binary=mo)

    def expire_notice():
        notice.unlink()
        return b"U"

    verify_quarantine.interact(home, dict(env, MOLE_DRY_RUN="1"), [],
                               [(b"Q Quit", expire_notice), (b"Q Quit", b"q")], binary=mo)

    # A separate check can publish an offer while the menu waits for input.
    def publish_notice():
        notice.write_text(f"# Sweep update v1\n{version}\n99.0.0\n")
        notice.chmod(0o600)
        return b""

    verify_quarantine.interact(home, dict(env, MOLE_DRY_RUN="1"), [],
                               [(b"Q Quit", publish_notice), (b"U Update", b"q")], binary=mo)
    notice.unlink()

    def confirm(reply, expected=0):
        verify_quarantine.interact(home, env, ["remove"], [(b"Type yes", reply)], expected, mo)

    rc = home / ".bashrc"
    rc.write_bytes(b"export BEFORE=yes")
    verify_quarantine.interact(home, dict(env, SHELL="/bin/bash"), ["completion"],
                               [(b"[y/N]", b"y\n")], binary=mo)
    original_rc = rc.read_bytes()
    assert b"~/.bashrc" in subprocess.check_output([mo, "remove", "-n"], env=env)
    confirm(b"no\n")
    assert rc.read_bytes() == original_rc

    def replace_alias():
        mole.unlink()
        mole.symlink_to(other)
        return b"yes\n"

    confirm(replace_alias, 1)
    assert binary.exists() and mo.is_symlink() and mole.resolve() == other
    assert subprocess.run([binary, "remove", "-n"], env=env, capture_output=True).returncode
    mole.unlink()
    mole.symlink_to("../sweep")

    def replace_binary():
        binary.rename(home / "original")
        binary.write_bytes(b"replacement")
        return b"yes\n"

    confirm(replace_binary, 1)
    assert binary.read_bytes() == b"replacement" and mo.is_symlink() and mole.is_symlink()
    (home / "original").replace(binary)
    # An in-place upgrade keeps the original version directory and PATH.
    original = root
    root = root.with_name("0.0.1")
    original.rename(root)
    compat = root / "compat"
    binary = root / "sweep"
    mo, mole = compat / "mo", compat / "mole"
    notes = compat / "personal"
    assert rc.read_bytes() == original_rc
    verify_quarantine.interact(home, env, ["remove"],
                               [(b"Type yes", b"yes\n"), (b"blocks too?", b"no\n")], binary=mo)
    assert rc.read_bytes() == original_rc
    assert not binary.exists() and not mo.is_symlink() and not mole.is_symlink()
    assert notes.read_bytes() == b"keep" and other.read_bytes() == b"unrelated"
    assert list(root.iterdir()) == [compat]


def verify_standalone_download(home):
    """Opt-in for a published version. Exercise the real release download in a private HOME."""
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", TERM="dumb")
    version = subprocess.check_output([BIN, "--version"], env=env).splitlines()[0].split()[1].decode()
    for change in ("package", "ticket", "compat", "unchanged"):
        root = home / change / ".local/opt/sweep" / version
        env["HOME"] = str(home / change)
        compat = root / "compat"
        compat.mkdir(parents=True)
        binary = root / "sweep"
        shutil.copy2(BIN, binary)
        binary.chmod(0o755)
        previous = binary.stat().st_ino
        for name in ("mo", "mole"):
            (compat / name).symlink_to("../sweep")

        def move_during_download():
            if change != "unchanged":
                ticket, = (p for p in root.iterdir() if p.is_dir() and p != compat)
                source = {"package": root, "compat": compat, "ticket": ticket}[change]
                moved = source.with_name("moved")
                source.rename(moved)
                source.symlink_to(moved, target_is_directory=True)
            return b""

        verify_quarantine.interact(home, env, ["update", "--force"],
                                    [(b"Type yes", b"yes\n"), (b"Staging in", move_during_download)],
                                    int(change != "unchanged"), binary, prompt_timeout=45, exit_timeout=240)
        if change == "unchanged":
            assert binary.stat().st_ino != previous
            rollback, = root.glob("*/sweep")
            assert rollback.stat().st_ino == previous
        else:
            assert binary.stat().st_ino == previous


def verify_brew_relink(home):
    if not os.geteuid():
        return
    previous = os.umask(0o022)
    try:
        verify_brew_launchers(home)
    finally:
        os.umask(previous)


def verify_brew_launchers(home):
    prefix = home / "brew"
    env = dict(HOME=str(home), HOMEBREW_PREFIX=str(prefix), PATH="/usr/bin:/bin", TERM="dumb")
    current = prefix / "Cellar/sweep/2.0.0"
    binary = current / "bin/sweep"
    binary.parent.mkdir(parents=True)
    shutil.copy2(BIN, binary)
    binary.chmod(0o755)
    receipt = current / "INSTALL_RECEIPT.json"
    put(receipt, b'{"source":{"tap":"iarmankhan/tap"}}')
    brew = prefix / "bin/brew"
    put(brew, b"""#!/bin/sh
case "$1" in
--cellar) echo "$HOMEBREW_PREFIX/Cellar/sweep" ;;
upgrade) exit "${FAIL:-0}" ;;
*) exit 7 ;;
esac
""")
    brew.chmod(0o700)
    opt = prefix / "opt/sweep"
    opt.parent.mkdir()
    opt.symlink_to("../Cellar/sweep/2.0.0")
    alias = prefix / "bin/sweep"
    old = current.with_name("1.0.0")
    stale = "../Cellar/sweep/1.0.0/bin/sweep"
    for name in ("mo", "mole"):
        (alias.parent / name).symlink_to(stale)

    def update(fail=0, warning=False):
        prompts = [(b"Type yes", b"yes\n")]
        if warning:
            prompts.append((b"could not safely repair bin/sweep", b""))
        verify_quarantine.interact(home, dict(env, FAIL=str(fail)), ["update"],
                                   prompts, expected=fail, binary=binary)

    alias.symlink_to(stale)
    update(1)
    assert os.readlink(alias) == stale
    old.mkdir()
    update()
    assert os.readlink(alias) == stale  # missing executable, but the keg remains
    old.rmdir()
    # Other-execute does not grant the owner permission to run this keg.
    unusable = current.with_name("2.0.1")
    put(unusable / "INSTALL_RECEIPT.json", receipt.read_bytes())
    candidate = unusable / "bin/sweep"
    put(candidate, b"#!/bin/sh\nexit 0\n")
    candidate.chmod(0o001)
    opt.unlink()
    opt.symlink_to("../Cellar/sweep/2.0.1")
    update(warning=True)
    assert os.readlink(alias) == stale
    opt.unlink()
    opt.symlink_to("../Cellar/sweep/2.0.0")
    receipt.write_text('{"source":{"tap":"somebody/else"}}')
    update(warning=True)
    assert os.readlink(alias) == stale
    receipt.write_text('{"source":{"tap":"iarmankhan/tap"}}')
    update()
    assert alias.samefile(binary)
    previous = alias.lstat().st_ino
    update()
    assert alias.lstat().st_ino == previous
    assert all(os.readlink(alias.parent / name) == stale for name in ("mo", "mole"))
    alias.unlink()
    alias.symlink_to("../Cellar/other/1.0.0/bin/sweep")
    update()
    assert os.readlink(alias) == "../Cellar/other/1.0.0/bin/sweep"
    alias.unlink()
    alias.write_bytes(b"manual install")
    update()
    assert alias.read_bytes() == b"manual install"


def verify_optimization_whitelist(home):
    env = dict(HOME=str(home), TERM="dumb", PATH="/usr/bin:/bin")
    rules = home / ".config/mole/whitelist_optimize"
    imported = (f"dock_refresh\nmemory_pressure_relief\nlaunch_services_rebuild\n"
                f"~/Library/Protected\n{home}/Library/Protected\ncustom_task\nsystem_maintenance\n").encode()
    put(rules, imported)
    rules.chmod(0o600)
    cmd = [BIN, "optimize", "--whitelist"]
    preview = subprocess.check_output([*cmd, "-n"], env=env)
    assert b"[x] Network Cache Refresh  network_optimization" in preview
    assert b"[ ] Login Items Audit  login_items_audit" in preview
    assert json.loads(subprocess.check_output([*cmd, "--json"], env=env)) == [
        "~/Library/Protected", "custom_task", "system_maintenance"]
    assert rules.read_bytes() == imported and not (home / ".config/sweep").exists()


def verify(home):
    prefix = home / "brew"
    env = dict(HOME=str(home), HOMEBREW_PREFIX=str(prefix), PATH="/usr/bin:/bin")
    rules = home / ".config/mole/whitelist_optimize"
    put(rules, b"cache_refresh\n")
    rules.chmod(0o600)
    protections = rules.with_name("whitelist")
    put(protections, b"~/Library/Preferences/com.apple.frameworks.diskimages.plist\n")
    protections.chmod(0o600)
    plan = subprocess.check_output([BIN, "optimise", "-n"], env=env)
    preview = json.loads(subprocess.check_output([BIN, "history", "--json"], env=env))["sessions"]
    assert len(preview) == 1 and preview[0]["command"] == "optimize-dry-run", preview
    assert b"[protected] Reset Quick Look" in plan and b"[protected] Remove legacy override skip-verify" in plan
    verify_quarantine.interact(home, env, ("optimize", "--whitelist"), [
        (b"q to cancel", b"legacy_overrides_audit\n"), (b"q to cancel", b"s\n")])
    names = json.loads(subprocess.check_output([BIN, "optimize", "--whitelist", "--json"], env=env))
    assert set(names) == {"cache_refresh", "legacy_overrides_audit"} and rules.read_bytes() == b"cache_refresh\n"
    # Test scheduling without a live periodic utility or admin access.
    daily = home / "daily.out"
    isolated = dict(env, MOLE_TEST_MODE="1", MOLE_PERIODIC_LOG=str(daily))

    def schedule():
        output = subprocess.check_output([BIN, "optimize", "-n"], env=isolated)
        return next(line for line in output.splitlines() if b"daily, weekly" in line)

    assert b"[due, test mode]" in schedule()
    daily.touch()
    assert b"[unchanged]" in schedule()
    old = time.time() - 9 * 86400
    os.utime(daily, (old, old))
    assert b"[due, test mode]" in schedule()
    daily.unlink()
    daily.symlink_to(home / "missing")
    assert b"[unavailable" in schedule()

    rules.unlink()
    rules.symlink_to(protections)
    assert subprocess.run([BIN, "optimize", "-n"], env=env, capture_output=True).returncode

    # Only an executable inside the selected keg can request a package change.
    keg = prefix / "Cellar/sweep/0.0.1"
    binary = keg / "bin/sweep"
    binary.parent.mkdir(parents=True)
    shutil.copy2(BIN, binary)
    put(keg / "INSTALL_RECEIPT.json", b"{}")
    brew = prefix / "bin/brew"
    put(brew, b"""#!/bin/sh
if [ "$1" = --cellar ]; then
    echo "$HOMEBREW_PREFIX/Cellar/sweep"
elif [ -n "$UPGRADE_FAILURE" ]; then
    echo "Previous release already installed"
    echo "$UPGRADE_FAILURE" >&2
    exit 1
else
    echo "$@" >> "$HOME/changes"
fi
""")
    brew.chmod(0o700)
    changes = home / "changes"
    for command in ("update", "remove"):
        assert subprocess.run([binary, command], env=env, capture_output=True).returncode
        subprocess.check_output([binary, command, "-n"], env=env)
        subprocess.check_output([binary, command], env=dict(env, MOLE_DRY_RUN="1"))
    for flag in ("-f", "--force"):
        preview = subprocess.check_output([binary, "update", flag, "-n"], env=env)
        assert b"brew upgrade iarmankhan/tap/sweep" in preview
    nightly = subprocess.run([binary, "update", "--nightly", "--force"], env=env, capture_output=True)
    assert nightly.returncode == 1 and b"Homebrew installs follow stable releases" in nightly.stderr
    assert b"brew install --HEAD iarmankhan/tap/sweep" in nightly.stderr
    assert not changes.exists()
    dev = keg.with_name("HEAD-1a2b3c4")
    keg.rename(dev)
    try:
        version = subprocess.check_output([dev / "bin/sweep", "--version"], env=dict(HOME=str(home)))
        assert b"Install: Homebrew (HEAD 1a2b3c4)" in version
        assert b"upgrade --fetch-HEAD iarmankhan/tap/sweep" in subprocess.check_output(
            [dev / "bin/sweep", "update", "-n"], env=env)
        if os.geteuid() != 0:
            previous = verify_quarantine.BINARY
            try:
                verify_quarantine.BINARY = dev / "bin/sweep"
                verify_quarantine.interact(home, env, ("update",), [(b"Type yes", b"yes\n")])
                assert changes.read_text().splitlines() == ["upgrade --fetch-HEAD iarmankhan/tap/sweep"]
                changes.unlink()
            finally:
                verify_quarantine.BINARY = previous
    finally:
        dev.rename(keg)
    if os.geteuid() == 0:
        return
    for name, profile, hook in [
        ("zsh", ".zshrc", 'eval "$(mole completion zsh)"'),
        ("bash", ".bash_profile", 'if output="$(mo completion bash 2>/dev/null)"; then eval "$output"; fi'),
        ("bash", ".bashrc", 'source <(mole completion bash)'),
        ("fish", ".config/fish/config.fish", "mo completion fish | source"),
        ("fish", ".config/fish/completions/mole.fish", "complete -c mole -a clean"),
    ]:
        shell = dict(env, SHELL=f"/bin/{name}")
        rc = home / profile
        put(rc, f"  {hook}  ".encode())
        before = {item: item.lstat().st_mtime_ns for item in home.rglob("*")}
        for args in [("-n",), ()]:
            assert b"Existing Mole completion" in subprocess.check_output(
                [BIN, "completion", *args], env=shell, stdin=subprocess.DEVNULL)
        assert before == {item: item.lstat().st_mtime_ns for item in home.rglob("*")}
        rc.unlink()
    bash = dict(env, SHELL="/bin/bash")
    login = home / ".bash_profile"
    bashrc = home / ".bashrc"

    def add_login():
        login.write_text("export PREVIOUS=yes\n")
        return b"yes\n"

    verify_quarantine.interact(home, bash, ("completion",), [(b"~/.bashrc?", add_login)], expected=1)
    assert not bashrc.exists() and login.read_text() == "export PREVIOUS=yes\n"
    bashrc.write_text('eval "$(mo completion bash)"\n')
    assert b"Existing Mole completion" in subprocess.check_output([BIN, "completion", "-n"], env=bash)
    bashrc.unlink()
    assert b"~/.bash_profile" in subprocess.check_output([BIN, "completion", "-n"], env=bash)
    verify_quarantine.interact(home, bash, ("completion",), [(b"~/.bash_profile?", b"yes\n")])
    assert not bashrc.exists()
    (home / "volume").mkdir()
    (home / "volume.zip").touch()
    subprocess.run(["/bin/bash", "--noprofile", "--norc", "-ec", """
        source "$HOME/.bash_profile"
        [[ $PREVIOUS == yes ]]
        complete -p sweep >/dev/null
        COMP_CWORD=3
        COMP_WORDS=(mo clean --external vol)
        _mole_completions
        [[ ${#COMPREPLY[@]} == 1 && ${COMPREPLY[0]} == volume ]]
        COMP_WORDS=(mo completion -- zs)
        _mole_completions
        [[ ${COMPREPLY[0]} == zsh ]]
    """], env=bash, cwd=home, timeout=10, check=True)
    fish = dict(env, SHELL="/bin/fish")
    target = home / ".config/fish/conf.d/sweep.fish"
    for content in [b"set -gx OTHER 1\n", b"# Sweep shell completion\ncomplete -c sweep"]:
        put(target, content)
        for args in [("-n",), ()]:
            assert subprocess.run([BIN, "completion", *args], env=fish, stdin=subprocess.DEVNULL,
                                  capture_output=True).returncode
        assert target.read_bytes() == content
    target.unlink()
    target.parent.chmod(0o770)
    assert subprocess.run([BIN, "completion", "-n"], env=fish, capture_output=True).returncode
    assert not target.exists()
    target.parent.chmod(0o700)
    shell = dict(env, SHELL="/bin/zsh", ZDOTDIR=str(home))
    zshrc = home / ".zshrc"
    before = b'export PRESERVED="mo completion zsh"\n'
    zshrc.write_bytes(before)
    verify_quarantine.interact(home, shell, ("completion",), [(b"[y/N]", b"y\n")])
    assert b"Already configured" in subprocess.check_output(
        [BIN, "completion"], env=shell, stdin=subprocess.DEVNULL)
    assert zshrc.read_text().count("# Sweep shell completion") == 1
    if Path("/bin/zsh").exists():
        subprocess.run(["/bin/zsh", "-f", "-c",
                        'source "$HOME/.zshrc" && [[ $PRESERVED == "mo completion zsh" && ${_comps[mo]} == _mole ]]'],
                       cwd=home, env=shell, timeout=15, check=True)
    original = verify_quarantine.BINARY
    try:
        verify_quarantine.BINARY = binary
        reason = "Please update to Xcode 27.0"
        verify_quarantine.interact(home, dict(env, UPGRADE_FAILURE=reason), ("update",),
                                   [(b"Type yes", b"yes\n"), (reason.encode(), b"")], expected=1)
        for reply in (b"no\n", b"yes\n"):
            verify_quarantine.interact(home, env, ("update",), [(b"Type yes", reply)])
        verify_quarantine.interact(home, env, ("remove",), [(b"Type yes", b"no\n")])
        # Only a single matching block is eligible, never modified or duplicate blocks.
        verify_quarantine.interact(home, fish, ("completion",), [(b"[y/N]", b"y\n")])
        body = login.read_bytes()
        inode = login.stat().st_ino
        bashrc.symlink_to(login)
        original_rc = zshrc.read_bytes()
        for changed in (original_rc * 2, original_rc.replace(b"# End Sweep", b"export EXTRA=yes\n# End Sweep")):
            zshrc.write_bytes(changed)
            assert b"~/.zshrc" not in subprocess.check_output([binary, "remove", "-n"], env=env)
        after = b"# later user setting\nexport AFTER=yes"
        edited = original_rc + after
        zshrc.write_bytes(edited)
        zshrc.chmod(0o640)
        preview = subprocess.check_output([binary, "remove", "-n"], env=env)
        assert b"~/.bash_profile" in preview and b"sweep.fish" in preview and b"~/.zshrc" in preview
        assert b"~/.bashrc" not in preview and zshrc.read_bytes() == edited and login.read_bytes() == body

        def edit_fish():
            target.write_bytes(b"# changed while confirming\n")
            return b"yes\n"

        verify_quarantine.interact(home, env, ("remove",),
                                   [(b"Type yes", b"yes\n"), (b"blocks too?", edit_fish)], expected=1)
        assert target.read_bytes() == b"# changed while confirming\n"
        assert login.read_bytes() == b"export PREVIOUS=yes\n" and login.stat().st_ino == inode
        assert bashrc.is_symlink() and zshrc.stat().st_mode & 0o777 == 0o640
        assert zshrc.read_bytes() == before + after
    finally:
        verify_quarantine.BINARY = original
    assert changes.read_text().splitlines() == ["upgrade iarmankhan/tap/sweep", "uninstall iarmankhan/tap/sweep"]


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        verify_optimization_whitelist(Path(tmp).resolve() / "optimization")
        verify(Path(tmp).resolve())
        verify_brew_relink(Path(tmp).resolve() / "relink")
        verify_standalone(Path(tmp).resolve() / "standalone")
        if os.environ.get("SWEEP_VERIFY_STANDALONE_DOWNLOAD") == "1":
            verify_standalone_download(Path(tmp).resolve())
        verify_repairs(Path(tmp).resolve() / "repairs")
        verify_retention(Path(tmp).resolve() / "retention")
        verify_touchid(Path(tmp).resolve() / "pam")
        verify_databases(Path(tmp).resolve() / "databases")
    print("Maintenance protections, dry runs and confirmed Homebrew commands passed")
