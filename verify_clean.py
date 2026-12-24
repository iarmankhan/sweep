"""Check the default user inventory against an isolated, owner-only home."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from verify import BIN, put, snapshot
from verify_quarantine import interact


def check_agent_versions(home):
    # Mole dev_extended.bats: launchers may point at a file or inside
    # a directory. Newer pre-downloads do not replace the active pin.
    embedded = home / "Library/Application Support/Cursor/User/globalStorage/anysphere.cursor-agent-worker/agent-cli"
    profiles = [
        (home, "claude", ".local/share/claude/versions"),
        (home, "cursor-agent", ".local/share/cursor-agent/versions"),
        (embedded, "cursor-agent", ".local/share/cursor-agent/versions"),
        (home, "copilot", ".copilot/pkg/universal"),
    ]
    old = set()
    for prefix, agent, relative in profiles:
        root = prefix / relative
        for i, label in enumerate(["9-old", "1-active", "2-update"]):
            entry = root / label
            payload = entry if agent == "claude" else entry / agent
            put(payload, b"version")
            payload.chmod(0o600)
            if agent != "claude":
                entry.chmod(0o700)
            os.utime(entry, (1700000000 + i, 1700000000 + i))
        old.add(root / "9-old")
        put(root / "current", b"ignore")
        link = prefix / ".local/bin" / agent
        link.parent.mkdir(parents=True, exist_ok=True)
        target = root / "1-active"
        link.symlink_to(target if agent == "claude" else os.path.relpath(target / agent, link.parent))

    def preview(keep=None):
        env = dict(HOME=str(home))
        if keep is not None:
            env["MOLE_AI_AGENTS_KEEP"] = keep
        before = snapshot(home)
        data = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))
        assert not data["errors"] and snapshot(home) == before
        assert all(item["review_only"] for item in data["items"])
        assert data["files"] == len(data["items"])
        assert data["bytes"] == len(data["items"]) * 7
        return {Path(row["path"]) for row in data["items"]}

    claude = home / ".local/share/claude/versions"
    key = claude / "0-keypair.json"
    put(key, b"private")
    key.chmod(0o600)
    repo = home / ".local/share/cursor-agent/versions/0-branch"
    put(repo / "payload", b"before git")
    put(repo / "nested/.git/config", b"private")
    for path in [repo, *repo.rglob("*")]:
        path.chmod(0o700 if path.is_dir() else 0o600)
    os.utime(repo, (1600000000, 1600000000))
    assert preview() == old
    assert not preview("2")
    assert preview("0") == old | {path.with_name("2-update") for path in old}
    link = home / ".local/bin/claude"
    link.unlink()
    assert preview("2") == {claude / "9-old"}
    old.remove(claude / "9-old")
    for broken in ("missing", "1-active/."):
        link.symlink_to(f"{claude}/{broken}")
        assert preview("invalid") == old
        link.unlink()
    link.symlink_to(home / ".copilot/pkg/universal/1-active/copilot")
    put(home / ".config/mole/whitelist", b"~/.copilot/pkg/universal/9-old/copilot\n")
    (home / ".config/mole/whitelist").chmod(0o600)
    old.remove(home / ".copilot/pkg/universal/9-old")
    assert preview() == old
    if sys.platform != "darwin":
        return

    link.unlink()
    link.symlink_to(claude / "1-active")
    trash = home / ".Trash"
    trash.mkdir(mode=0o700)
    env = dict(HOME=str(home), TERM="dumb", PATH="/usr/bin:/bin", MO_NO_OPLOG="1")
    rows = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))["items"]
    index = next(i for i, row in enumerate(rows, 1) if row["path"] == str(claude / "9-old"))

    def switch_launcher():
        link.unlink()
        link.symlink_to(claude / "9-old")
        return b"yes\n"

    pick = (b"by number", f"{index}\n".encode())
    interact(home, env, ["clean"], [pick, (b"Move old agent version", switch_launcher)], expected=1)
    assert link.read_bytes() == b"version" and not list(trash.iterdir())
    link.unlink()
    link.symlink_to(claude / "1-active")
    interact(home, env, ["clean"], [pick, (b"Move old agent version", b"yes\n")])
    assert (trash / "Sweep - claude - 9-old").read_bytes() == b"version"
    assert not (claude / "9-old").exists() and link.exists() and (claude / "2-update").exists()


def check_desktop_versions(home):
    # The VM marker protects the active SDK across both bundled roots,
    # even when an update has already staged a newer version.
    support = home / "Library/Application Support/Claude"
    cli, vm = support / "claude-code", support / "claude-code-vm"
    marker = vm / ".sdk-version"
    for root in (cli, vm):
        for i in range(1, 4):
            path = root / f"2.1.{i}"
            payload = path / "tool" if root == vm else path
            put(payload, b"version")
            payload.chmod(0o600)
            if path != payload:
                path.chmod(0o700)
            os.utime(path, (1700000000 + i, 1700000000 + i))
    env = dict(HOME=str(home), TERM="dumb", PATH="/usr/bin:/bin", MO_NO_OPLOG="1")

    def preview():
        before = snapshot(home)
        report = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))
        assert not report["errors"] and snapshot(home) == before
        return [Path(row["path"]) for row in report["items"]]

    marker.write_text("../2.1.1\n")
    assert not preview()
    marker.write_text("2.1.1\n")
    assert set(preview()) == {cli / "2.1.2", vm / "2.1.2"}
    (cli / "2.1.1").rename(cli / "unavailable")
    assert not preview()
    (cli / "unavailable").rename(cli / "2.1.1")
    if sys.platform != "darwin":
        return

    trash = home / ".Trash"
    trash.mkdir(mode=0o700)
    index = preview().index(vm / "2.1.2") + 1

    def switch_sdk():
        marker.write_text("2.1.2\n")
        return b"yes\n"

    interact(home, env, ["clean"], [(b"by number", f"{index}\n".encode()),
                                    (b"Move old agent version", switch_sdk)], expected=1)
    assert (vm / "2.1.2/tool").exists() and not list(trash.iterdir())


def check_clean(home):
    caches = home / "Library/Caches"
    logs = home / "Library/Logs"
    support = home / "Library/Application Support"
    sandbox = home / "Library/Containers/com.example.generic/Data/Library/Caches"
    group = home / "Library/Group Containers/group.com.example.shared/Library/Caches"
    expected = {
        sandbox / "cache.bin": 32,
        group / "nested/payload": 33,
        caches / "Example": 1,
        caches / "Homebrew/downloads": 2,
        logs / "DiagnosticReports/Today.ips": 3,
        logs / "Example": 4,
        home / ".vagrant.d/tmp": 5,
        home / ".bun/install/cache": 6,
        home / "Library/Application Support/Code/Code Cache": 7,
        home / ".cache/pip": 8,
        home / "Library/Application Support/Google/Chrome/Profile 1/GPUCache": 9,
        caches / "Microsoft Edge/Default/Cache": 10,
        support / "Qoder/Cache": 11,
        support / "Claude/logs": 12,
        support / "Code/CachedExtensionVSIXs": 13,
        support / "Firefox/Profiles/alpha.default/cache2": 14,
        support / "Figma/DesktopProfile/1/DawnGraphiteCache": 15,
        support / "Arc/User Data/Profile 2/GPUCache": 16,
        support / "Slack/Cache": 17,
        support / "vesktop/sessionData/Code Cache": 28,
        support / "obsidian/Cache": 29,
        support / "Microsoft/Teams/GPUCache": 30,
        home / ".cpan/build": 18,
        home / ".kube/cache/http": 19,
        caches / "pdm/wheels": 20,
        home / ".turbo/cache": 21,
        home / ".expo/native-modules-cache": 22,
        home / ".android/build-cache": 23,
        caches / "Codex/Default/Cache": 24,
        caches / "Codex/Default/Partitions/demo/Code Cache": 25,
        support / "t3code-v2/Partitions/t3code-preview-demo/Cache": 26,
        caches / "ms-playwright-mcp/mcp-test/Default/GPUCache": 27,
        home / ".cache/chrome-devtools-mcp/chrome-profile/Default/DawnCache": 28,
        home / ".sonar/cache": 29,
        home / ".cache/zig": 30,
        home / ".cache/bazel": 31,
        home / ".opam/download-cache": 43,
        home / ".cache/prisma": 44,
        home / ".cache/opencode": 45,
        home / ".cache/pre-commit": 46,
        home / ".oh-my-zsh/cache/compiled": 47,
        caches / "Dew/fsCachedData": 35,
        caches / "com.ardia.browser/Chromium/Profile p-12/Cache": 36,
        support / "com.ardia.browser/Chromium/Default/GPUCache": 37,
        caches / "Dia/User Data/Profile 2/Code Cache": 38,
        support / "Dia/User Data/GPUPersistentCache": 39,
        support / "Dia/User Data/Profile 2/DawnWebGPUCache": 40,
        caches / "BrowserOS/Default/Cache": 41,
        support / "BrowserOS/Crashpad/completed": 42,
    }
    package_caches = {home / ".npm/_prebuilds", home / ".tnpm/_cacache", home / ".tnpm/_logs",
                      caches / "pnpm/metadata", caches / "pnpm/metadata-v1.3"}
    package_caches.update({caches / "composer", home / ".gem/specs", home / ".pytest_cache",
                           home / ".parcel-cache", home / ".android/cache", home / ".local/share/NuGet/http-cache"})
    partitions = support / "Postman/Partitions"
    guarded_caches = {support / "pyinstaller/bincache00py311", support / "pyinstaller/bincache11py31364bit",
                      home / ".local/share/NuGet/v3-cache", home / ".dartServer/.analysis-driver",
                      home / "Library/Arduino15/staging/packages", home / "Library/Arduino15/staging/libraries",
                      home / ".docker/buildx/cache", partitions / "dev/Cache", partitions / "test/Code Cache"}
    notion = support / "Notion/Partitions"
    zed = support / "Zed/node"
    guarded_caches.update({notion / "notion/Cache", notion / "second/Code Cache",
                           zed / "cache", zed / "node-v24.11.0-darwin-arm64/cache",
                           support / "CodeBuddy CN/GPUCache", support / "CodeBuddyExtension/logs"})
    profile = home / ".gemini/antigravity-browser-profile"
    guarded_caches.update(profile / leaf for leaf in (
        "Default/Cache", "Default/Code Cache", "Default/GPUCache", "Default/DawnGraphiteCache",
        "Default/DawnWebGPUCache", "GraphiteDawnCache", "component_crx_cache"))
    expected.update(dict.fromkeys(package_caches | guarded_caches, 34))
    for path, size in expected.items():
        put(path if path.suffix == ".ips" or path in (sandbox / "cache.bin", group / "nested/payload") else path / "sample", b"x" * size)
    put(home / ".sonar/cache/nested/empty")

    for path in [
        notion / "notion/IndexedDB/data", notion / "notion/Service Worker/CacheStorage/offline",
        notion / "locked/Cache/data", notion / "locked/SingletonLock",
        zed / "node-v24.11.0-darwin-arm64/bin/node", zed / "node-vbackup/cache/private",
        support / "CodeBuddyExtension/User/settings", support / "CodeBuddy CN/User/keybindings",
        partitions / "dev/IndexedDB/data", partitions / "test/Service Worker/CacheStorage/data",
        partitions / "keep/Cache/private", home / ".docker/buildx/instances/current",
        home / ".dartServer/plugins/code", home / "Library/Arduino15/packages/installed",
        profile / "Default/Service Worker/CacheStorage/offline", profile / "Default/Local Storage/data",
        profile / "extensions_crx_cache/kept", home / ".gemini/tmp/history", home / ".gemini/antigravity/settings",
        support / "pyinstaller/hooks/user.py", support / "pyinstaller/bincache00py311-backup/data",
        support / "pyinstaller/config.json", home / ".nuget/packages/installed", home / ".local/share/NuGet/plugin-cache/token",
        caches / "SiriEntityCache/entities.db", caches / "com.apple.mediaanalysisd/ocr.index",
        sandbox / "com.apple.e5rt.e5bundlecache/model", group / "session.db-wal",
        caches / "com.example.ocr/com.apple.e5rt.e5bundlecache/model.e5", caches / "com.example.ocr/other",
        home / ".cache/ruff/nested/com.apple.E5RT.e5bundlecache/model.e5",
        group / "Cookies/index", sandbox / "data.sqlite/store",
        group / "keep", home / "Library/Containers/com.apple.Safari/Data/Library/Caches/private",
        home / "Library/Group Containers/group.com.apple.Maps/Caches/state",
        caches / "Homebrew/api/formula_names.txt",
        caches / "com.apple.Spotlight.index/db",
        caches / "pypoetry/virtualenvs/env/bin/python",
        caches / "CloudKit/db", caches / "pnpm/dlx/app", caches / "foo/.git/index",
        caches / "wallet/secret-keypair.json", caches / "MovedRust/tools",
        caches / "Keep/private", logs / "mole/operations.log",
        caches / "KeepPrefix-v2/session", home / ".npm/_cacache/cache.db",
        home / ".gradle/caches/live", home / ".cache/huggingface/model",
        home / "Library/Application Support/Code/User/settings.json",
        home / "Library/Application Support/Google/Chrome/Profile 1/Cookies",
        home / "Library/Application Support/Google/Chrome/Other/GPUCache/private",
        caches / "Microsoft Edge/Default/Bookmarks",
        caches / "Dew/Accounts/identity", caches / "com.ardia.browser/org.sparkle-project.Sparkle/update",
        support / "com.ardia.browser/Chromium/Default/Service Worker/CacheStorage/offline",
        caches / "Dia/User Data/Profile 2/Cookies", support / "Dia/User Data/Profile 2/Extensions/app",
        support / "Dia/User Data/Profile 2/GPUCache/kept", caches / "company.thebrowser.dia/Sparkle/update",
        caches / "BrowserOS/Other/Cache/data", caches / "BrowserOS/Default/Local Storage/private",
        support / "BrowserOS/Default/Service Worker/ScriptCache/extension",
        support / "Firefox/Profiles/alpha.default/logins.json",
        support / "Figma/DesktopProfile/1/IndexedDB/db",
        support / "Arc/User Data/Profile 2/Service Worker/ScriptCache/extension",
        support / "Slack/Local Storage/db", home / ".cpan/sources/package",
        home / ".kube/config", home / ".kube/cache/oidc-login/token", caches / "pdm/packages/env/bin/python",
        home / ".cache/poetry/virtualenvs/env/bin/python",
        home / ".expo/state.json", home / ".android/debug.keystore",
        home / "Library/Logs/com.openai.codex/session.log",
        caches / "Codex/Default/Local Storage/db", caches / "Codex/Default/Cookies",
        support / "t3code-v2/Partitions/t3code-preview-demo/IndexedDB/db",
        support / "t3code-v2/Partitions/not-a-preview/Cache/db",
        caches / "ms-playwright-mcp/mcp-linked/Default/Cache/private",
        home / ".cache/chrome-devtools-mcp/chrome-profile/Default/Local Storage/db",
        home / ".sonar/ssl/keystore", home / ".github/cache/.git/config",
        home / ".oh-my-zsh/cache/completions/_gh", home / ".opam/default/bin/ocaml",
        home / ".local/share/opencode/snapshot/state", home / ".local/share/opencode/log/session.jsonl",
        caches / "pnpm/metadata-backup/state", caches / "pnpm/metadata-v1.3-copy/state",
        home / ".npm/_npx/tool", home / ".tnpm/_npx/tool",
        home / ".mix/archives/installed", home / ".hex/cache/keep",
    ]:
        put(path, b"private")
    (caches / "ms-playwright-mcp/mcp-linked/Default/GPUCache").symlink_to(home)
    put(home / "unrelated/GPUCache/entry", b"private")
    (support / "com.ardia.browser/Chromium/Profile p-13").symlink_to(home / "unrelated")
    (notion / "linked").symlink_to(notion / "notion")
    (caches / "shortcut").symlink_to(home)
    put(home / "unrelated/cache2/document", b"private")
    (support / "Firefox/Profiles/linked").symlink_to(home / "unrelated")
    whitelist = home / ".config/mole/whitelist"
    put(whitelist, b"# mole_whitelist_format=2\nDS_STORE\nFINDER_METADATA\n"
                   b"~/.gemini/antigravity-browser-profile/extensions_crx_cache/kept\n"
                   b"~/Library/Application Support/Postman/Partitions/keep/Cache/private\n"
                   b"~/Library/Caches/Keep/private\n$HOME/.npm/_cacache/*\n"
                   b"~/Library/Application Support/Dia/User Data/Profile 2/GPUCache/kept\n"
                   b"${HOME}/Library/Caches/KeepPrefix*\n~/.hex/cache/keep\n")
    (sandbox / "alias").symlink_to(group)
    with whitelist.open("ab") as rules:
        rules.write(b"~/Library/Group Containers/group.com.example.shared/Library/Caches/keep\n")
    whitelist.chmod(0o600)
    env = dict(HOME=str(home), CARGO_HOME=str(caches / "MovedRust/tools"))
    program = home / "Applications/Fixture.app/Contents/MacOS/Fixture"
    put(program, b"non-executable")
    program.chmod(0o600)
    agents = home / "Library/LaunchAgents"
    for label in ("com.apple.ignore", "com.example.fixture"):
        put(agents / f"{label}.plist", (f'<plist version="1.0"><dict><key>Label</key><string>{label}</string>'
                                       f'<key>Program</key><string>{program}</string></dict></plist>').encode())
    (home / ".cache").chmod(0o700)
    (home / ".cache/ruff").chmod(0o700)
    before = snapshot(home)
    preview = subprocess.check_output([BIN, "clean", "-n"], env=env)
    assert preview.count(b"Stale login item") == 1 and b"com.example.fixture.plist" in preview
    assert b"program not executable" in preview and snapshot(home) == before
    data = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))
    assert data["errors"] == 0 and data["bytes"] == sum(expected.values()), data
    assert data["files"] == len(expected) + 1, data
    assert {Path(item["path"]): item["bytes"] for item in data["items"]} == expected, data
    eligible = {Path(row["path"]) for row in data["items"] if not row["review_only"]}
    editors = {support / "Qoder/Cache", support / "Code/CachedExtensionVSIXs"}
    checked = {caches / "Homebrew/downloads", home / ".bun/install/cache", home / ".cache/pip",
               home / ".kube/cache/http", caches / "pdm/wheels", home / ".turbo/cache",
               home / ".expo/native-modules-cache", home / ".android/build-cache",
               home / ".sonar/cache", home / ".cache/zig"}
    checked.update(package_caches)
    if sys.platform == "darwin":
        checked.update(editors | guarded_caches)
        checked.update({caches / "Dew/fsCachedData", caches / "com.ardia.browser/Chromium/Profile p-12/Cache",
                        support / "com.ardia.browser/Chromium/Default/GPUCache", caches / "Dia/User Data/Profile 2/Code Cache",
                        support / "Dia/User Data/GPUPersistentCache", support / "Dia/User Data/Profile 2/DawnWebGPUCache",
                        caches / "BrowserOS/Default/Cache", support / "BrowserOS/Crashpad/completed"})
        checked.update({support / "Slack/Cache", support / "obsidian/Cache",
                        support / "vesktop/sessionData/Code Cache", support / "Microsoft/Teams/GPUCache"})
    assert eligible == checked, eligible
    for target in [notion / "notion/IndexedDB", notion / "notion/Service Worker/CacheStorage",
                   zed / "node-vbackup/cache", support / "CodeBuddyExtension/User",
                   profile / "Default/Service Worker/CacheStorage", profile / "Default/Local Storage",
                   profile / "extensions_crx_cache", home / ".gemini/tmp", partitions / "dev/IndexedDB", partitions / "test/Service Worker/CacheStorage",
                   partitions / "keep/Cache", home / ".docker/buildx/instances", home / ".dartServer/plugins",
                   home / "Library/Arduino15/packages", home / ".nuget/packages", home / ".local/share/NuGet/plugin-cache",
                   support / "Slack/Local Storage", caches / "BrowserOS/Other/Cache", caches / "Dew/Accounts",
                   support / "pyinstaller", support / "pyinstaller/bincache00py311-backup",
                   caches / "pnpm/dlx", caches / "pnpm/metadata-v1.3-copy", home / ".tnpm/_npx",
                   home / ".sonar", home / ".sonar/ssl", home / ".github/cache", home / ".hex/cache",
                   home / ".cache/opencode", home / ".oh-my-zsh/cache/compiled",
                   caches / "Codex/Default/Cache", support / "t3code-v2/Partitions/t3code-preview-demo/Cache",
                   home / ".kube/cache", home / ".kube/cache/oidc-login", caches / "pdm/packages",
                   home / ".cache/poetry/virtualenvs", home / ".expo", caches / "Example", support / "Code/Code Cache", support / "Claude/logs",
                   support / "Google/Chrome/Profile 1/GPUCache", caches / "Microsoft Edge/Default/Cache"]:
        refused = subprocess.run([BIN, "quarantine", target, "--apply"], env=env, capture_output=True)
        assert refused.returncode != 0 and snapshot(home) == before, refused
    # An otherwise eligible tool cache must also be refused by direct quarantine.
    result = subprocess.run([BIN, "quarantine", home / ".cache/ruff", "--apply"], env=env, capture_output=True)
    assert result.returncode and b"protected, unreadable or unverified artifact" in result.stderr, result
    assert snapshot(home) == before
    # A direct quarantine must honor relocated tool homes as well as clean.
    pip = home / ".cache/pip"
    refused = subprocess.run([BIN, "quarantine", pip, "--apply"], env=dict(env, DENO_DIR=str(pip / "private")),
                             capture_output=True)
    assert refused.returncode != 0 and b"protected" in refused.stderr and snapshot(home) == before, refused
    alias = home / "deno-alias"
    alias.symlink_to(pip)
    for target in (alias, alias / "new"):
        guarded = dict(env, DENO_DIR=str(target))
        preview = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=guarded))
        assert not any(row["path"] == str(pip) for row in preview["items"])
        refused = subprocess.run([BIN, "quarantine", pip, "--apply"], env=guarded, capture_output=True)
        assert refused.returncode and b"protected" in refused.stderr and pip.is_dir()
    if sys.platform == "darwin" and str(home).startswith(("/private/var/", "/private/tmp/")):
        short_home = str(home)[len("/private"):]
        guarded = dict(env, HOME=short_home, DENO_DIR=str(alias))
        preview = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=guarded))
        assert not any(Path(row["path"]).resolve() == pip for row in preview["items"])
    alias.unlink()
    alias.symlink_to(pip / "missing")
    guarded = dict(env, DENO_DIR=str(alias))
    refused = subprocess.run([BIN, "quarantine", pip, "--apply"], env=guarded, capture_output=True)
    assert refused.returncode and b"developer tool home" in refused.stderr and pip.is_dir()
    alias.unlink()
    profile_lock = profile / "SingletonLock"
    profile_lock.symlink_to("missing")
    lock = support / "BrowserOS/SingletonLock"
    lock.symlink_to("missing")
    protected = snapshot(home)
    locked = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))
    assert not locked["errors"] and not any("BrowserOS/" in row["path"] for row in locked["items"])
    assert not any("antigravity-browser-profile/" in row["path"] for row in locked["items"])
    assert snapshot(home) == protected
    for blocked in (support / "Notion/SingletonLock", support / "Zed/SingletonLock",
                    support / "CodeBuddyExtension/SingletonLock", caches / "Dew/SingletonLock", caches / "Dia/User Data/Profile 2/SingletonLock"):
        blocked.symlink_to("missing")
        rows = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))["items"]
        assert not any(blocked.parent in Path(row["path"]).parents for row in rows)
        if blocked.parent.name == "Profile 2":
            assert not any("Dia/User Data/Profile 2/" in row["path"] for row in rows)
        blocked.unlink()
    profile_lock.unlink()
    lock.unlink()
    browser = support / "Chromium"
    browser.symlink_to(home)
    partial = subprocess.run([BIN, "clean", "-n", "--json"], env=env, capture_output=True)
    assert partial.returncode == 1 and json.loads(partial.stdout)["errors"] > 0, partial
    browser.unlink()
    if sys.platform == "darwin":
        subprocess.run(["git", "init", "-q", home], env=env, check=True)
        lock = support / "Postman/SingletonLock"
        lock.symlink_to("missing")
        refused = subprocess.run([BIN, "quarantine", partitions / "dev/Cache", "--apply"], env=env, capture_output=True)
        assert refused.returncode and b"profile lock" in refused.stderr
        lock.unlink()
        # A dangling parent lock also protects a nested Electron session cache.
        lock = support / "vesktop/SingletonLock"
        lock.symlink_to("missing")
        refused = subprocess.run([BIN, "quarantine", support / "vesktop/sessionData/Code Cache", "--apply"],
                                 env=env, capture_output=True)
        assert refused.returncode and b"profile lock" in refused.stderr
        lock.unlink()
        # A helper with no cache descriptors must still block its parent app's move.
        worker = home / "Qoder.app/Contents/MacOS/worker"
        worker.parent.mkdir(parents=True)
        # macOS can kill a relocated copy of a platform binary at launch.
        subprocess.run(["cc", "-x", "c", "-", "-o", worker], check=True,
                       input=b"#include <unistd.h>\nint main(void) { sleep(60); return 0; }\n")
        before = snapshot(home)
        with subprocess.Popen([worker], env=env, cwd=home) as proc:
            try:
                refused = subprocess.run([BIN, "quarantine", support / "Qoder/Cache", "--apply"],
                                         env=env, capture_output=True)
                assert proc.poll() is None and refused.returncode != 0 and b"editor" in refused.stderr, refused
                assert snapshot(home) == before
            finally:
                proc.terminate()
    # Debug summaries must not append through a link into an unrelated file.
    debug = logs / "mole/mole_debug_session.log"
    debug.symlink_to(whitelist)
    before = snapshot(home)
    result = subprocess.run([BIN, "clean", "-n", "--json", "--debug"], env=env, capture_output=True, check=True)
    assert json.loads(result.stdout) == data and snapshot(home) == before
    whitelist.write_text("~/Library/*/Keep\n")
    unsupported = subprocess.run([BIN, "clean", "-n", "--json"], env=env, capture_output=True)
    assert unsupported.returncode != 0 and not unsupported.stdout, unsupported


def check_replaced_cache(home):
    cache = home / ".sonar/cache"
    put(cache / "original", b"sample")
    cache.chmod(0o700)

    def replace_before_selection():
        cache.rename(home / "reviewed")
        put(cache / "replacement", b"sample")
        cache.chmod(0o700)
        # Decline any unexpected second prompt on builds that accept the swap.
        return b"1\nno\n"

    interact(home, dict(HOME=str(home)), ["clean"], [(b"by number", replace_before_selection)], expected=1)
    assert (home / "reviewed/original").read_bytes() == (cache / "replacement").read_bytes() == b"sample"
    assert not (home / ".sweep-quarantine").exists()


def check_device_support(home):
    xcode = home / "Library/Developer/Xcode"
    ios = xcode / "iOS DeviceSupport"
    cache = Path("Symbols/System/Library/Caches")
    for timestamp, name in enumerate(("protected", "model", "old", "second", "latest"), 100000):
        put(ios / name / cache / "cache", b"x")
        put(ios / name / "payload", b"data")
        if name == "model":
            put(ios / name / "com.apple.e5rt.e5bundlecache/model", b"weights")
        os.utime(ios / name, (timestamp, timestamp))
    put(ios / "build.log", b"log")
    put(ios / "private.plist", b"private")
    put(xcode / "watchOS DeviceSupport/only/payload", b"watch")
    put(xcode / "Products/build", b"build")
    put(xcode / "Archives/private", b"archive")
    (ios / "alias").symlink_to(xcode / "Archives")
    whitelist = home / ".config/mole/whitelist"
    put(whitelist, b"~/Library/Developer/Xcode/iOS DeviceSupport/protected\n")
    whitelist.chmod(0o600)
    before = snapshot(home)
    for count in ("2", "0", "invalid"):
        env = dict(HOME=str(home), MOLE_XCODE_DEVICE_SUPPORT_KEEP=count)
        preview = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))
        expected = {ios / "old": 5, ios / "build.log": 3, xcode / "Products": 5}
        if count == "0":
            expected.update({ios / "latest": 5, ios / "second": 5, xcode / "watchOS DeviceSupport/only": 5})
        else:
            expected.update({ios / "latest" / cache: 1, ios / "second" / cache: 1})
        assert {Path(row["path"]): row["bytes"] for row in preview["items"]} == expected, preview
        assert {Path(row["path"]) for row in preview["items"] if row["review_only"]} == {ios / "build.log", xcode / "Products"}
        assert preview["bytes"] == sum(expected.values())
    assert snapshot(home) == before

    # Changing a sibling mtime must invalidate the selection even when
    # the selected directory itself is unchanged.
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", MO_NO_OPLOG="1")
    subprocess.run(["git", "init", "-q", home], check=True, env=env)
    for folder in (ios, ios / "old"):
        folder.chmod(0o700)
    rows = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))["items"]
    index = next(i for i, row in enumerate(rows, 1) if row["path"] == str(ios / "old"))

    def change_rank():
        os.utime(ios / "second", (1, 1))
        return b"yes\n"

    interact(home, env, ["clean"], [(b"by number", f"{index}\n".encode()), (b"Type yes", change_rank)], expected=1)
    assert (ios / "old/payload").exists()
    os.utime(ios / "second", (100003, 100003))
    interact(home, env, ["clean"], [(b"by number", f"{index}\n".encode()), (b"Type yes", b"yes\n")])
    assert not (ios / "old").exists() and (ios / "latest/payload").exists()
    [receipt] = json.loads(subprocess.check_output([BIN, "history", "--receipts", "--json"], env=env))
    subprocess.run([BIN, "restore", receipt["receipt"], "--apply"], env=env, check=True, capture_output=True)
    assert (ios / "old/payload").read_bytes() == b"data"

    # Mole #2199 narrows only the imported Playwright preset and extends
    # the old iOS symbol-cache preset to every DeviceSupport platform.
    mcp = home / "Library/Caches/ms-playwright-mcp/mcp-abc/Default/Cache"
    put(mcp / "data", b"sample")
    put(home / "Library/Caches/ms-playwright/chromium-1200/data", b"kept")
    whitelist.write_text("~/Library/Caches/ms-playwright*\n"
                         "~/Library/Developer/Xcode/iOS DeviceSupport/*/Symbols/System/Library/Caches/*\n")
    env = dict(HOME=str(home), MOLE_XCODE_DEVICE_SUPPORT_KEEP="0")
    rules = json.loads(subprocess.check_output([BIN, "clean", "--whitelist", "--json"], env=env))
    assert str(home / "Library/Caches/ms-playwright*") in rules and str(xcode) in rules, rules
    for local in (False, True):
        if local:
            extra = home / ".config/sweep/whitelist"
            put(extra, b"~/Library/Caches/ms-playwright*\n")
            extra.chmod(0o600)
        before = snapshot(home)
        preview = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))
        expected = {xcode / "Products"} if local else {xcode / "Products", mcp}
        assert {Path(row["path"]) for row in preview["items"]} == expected, preview
        assert snapshot(home) == before


def check_compat_report(home):
    command = [BIN.parent / ".blood/compat/mo", "clean", "-n"]
    env = dict(HOME=str(home), MO_NO_OPLOG="1")
    report = home / ".config/mole/clean-list.txt"
    cache = home / ".cache/pip"
    put(cache / "sample", b"fixture")
    trash = home / ".Trash"
    put(trash / "old/data", b"123")
    put(trash / "file", b"x")
    (trash / "link").symlink_to(cache)
    put(home / "Library/Caches/unsafe\n/entry", b"private")
    before = snapshot(home)
    subprocess.check_output(command, env=dict(env, SWEEP_NO_PREVIEW_FILE="1"))
    preview = json.loads(subprocess.check_output([*command, "--json"], env=env))
    rows = {Path(row["path"]): row for row in preview["items"] if Path(row["path"]).parent == trash}
    assert {path.name: row["bytes"] for path, row in rows.items()} == {"old": 3, "file": 1}
    assert all(row["review_only"] for row in rows.values())
    assert snapshot(home) == before
    subprocess.check_output(command, env=env)
    assert ".Trash/" not in report.read_text()
    lines = report.read_text().splitlines()
    assert [line.split("  #")[0] for line in lines if not line.startswith("#")] == [str(cache)]
    assert report.stat().st_mode & 0o777 == 0o600
    target = home / "other"
    report.rename(target)
    report.symlink_to(target)
    before = snapshot(home)
    blocked = subprocess.run(command, env=env, capture_output=True, check=True)
    assert b"could not be written safely" in blocked.stderr and snapshot(home) == before


def check_system_preview(home):
    root = home / ".sweep-system-fixture"
    background = "private/var/db/powerlog/Library/PerfPowerTelemetry/BackgroundProcessing"
    active = root / background / "CurrentBackgroundProcessingDB.BGSQL"
    memory = "private/var/db/reportmemoryexception/MemoryLimitViolations"
    wallpaper = "private/var/folders/zz/owner/T/com.apple.idleassetsd"
    expected = {
        "Library/Caches/a/b/c/d/bundle.cache", "Library/Caches/a/report.log",
        "Library/Caches/a/report.tmp", "Library/Logs/DiagnosticReports/crash.ips",
        "Library/Logs/Adobe/sub/report.txt", "Library/Logs/CreativeCloud/report",
        "Library/Logs/adobegc.log", "private/var/log/a/b/crash.asl",
        "private/var/log/archive/log.gz", "private/var/log/old.log",
        "private/var/db/diagnostics/Persist/old.tracev3", "private/var/db/DiagnosticPipeline/item",
        f"{background}/Archive.BGSQL", f"{memory}/old.report",
        f"{wallpaper}/CFNetworkDownload_stale.tmp",
    }
    old = time.time() - 9 * 86400
    for name in expected | {
        "Library/Caches/a/b/c/d/e/deep.cache", "Library/Caches/a/preferences.db",
        "Library/Caches/a/kept.tmp", "Library/Caches/com.apple.homed/state.cache",
        "Library/Logs/DiagnosticReports/sub/crash.ips", "Library/Logs/other.log",
        "private/var/log/a/b/c/deep.log", "private/var/log/shared.log",
        "private/tmp/old.tmp", "Library/Updates/staged.cache",
        f"{background}/cURRENT.BGSQL-wal", f"{memory}/recent.report",
        f"{wallpaper}/ordinary.tmp", "private/var/folders/zz/owner/C/com.apple.idleassetsd/CFNetworkDownload_1.tmp",
        "private/var/folders/ab/user/T/com.apple.idleassetsd/CFNetworkDownload_2.tmp",
    }:
        put(root / name, b"log")
        os.utime(root / name, (old, old))
    for name, age in [(f"{memory}/old.report", 32 * 86400), (f"{wallpaper}/CFNetworkDownload_stale.tmp", 7200)]:
        when = time.time() - age
        os.utime(root / name, (when, when))
    put(root / wallpaper / "CFNetworkDownload_live.tmp", b"active")
    put(root / "private/var/log/current.log", b"active")
    (root / "Library/Caches/redirect").symlink_to(root / "Library/Updates")
    (root / "Library/Caches/alias.tmp").symlink_to(root / "Library/Updates/staged.cache")
    os.link(root / "private/var/log/shared.log", root / "shared")
    config = home / ".config/mole/whitelist"
    put(config, b"~/.sweep-system-fixture/Library/Caches/a/kept.tmp\n")
    config.chmod(0o600)
    env = dict(HOME=str(home))
    before = snapshot(home)
    args = [BIN, "clean", "-n", "--json"]
    assert not json.loads(subprocess.check_output(args, env=env))["items"]
    preview = json.loads(subprocess.check_output(args, env=dict(env, MOLE_TEST_MODE="1")))
    assert {str(Path(row["path"]).relative_to(root)) for row in preview["items"]} == expected, preview
    assert all(row["review_only"] and not row["is_dir"] for row in preview["items"])
    assert preview["bytes"] == len(expected) * 3 and not preview["errors"] and snapshot(home) == before
    # Sparse fixtures must stay outside snapshot(), which reads all bytes.
    for size in (10 * 1024**3 - 1, 10 * 1024**3):
        with active.open("wb") as stream:
            stream.truncate(size)
        os.utime(active, (old, old))
        run = subprocess.run(args, env=dict(env, MOLE_TEST_MODE="1"), capture_output=True, check=True)
        assert json.loads(run.stdout) == preview and active.stat().st_size == size
        assert (b"Power telemetry database" in run.stderr) == (size == 10 * 1024**3)


def check_project_hint(home):
    env = dict(HOME=str(home), TERM="dumb")
    config = home / ".config/mole/purge_paths"
    config.parent.mkdir(parents=True, mode=0o700)
    config.write_text("~/custom\n")
    config.chmod(0o600)
    project = home / "custom/work"
    for name in ("bin", "vendor", "target"):
        put(project / name / "file", b"tiny")
    command = [BIN, "clean", "-n"]
    assert b"Build artifacts" not in subprocess.check_output(command, env=env)
    for name in (".next", "dist", "nested/node_modules"):
        put(project / name / "file", b"tiny")
    before = snapshot(home)
    assert "Build artifacts · 4 dirs" in subprocess.check_output(command, env=env, text=True)
    assert b"scan skipped" in subprocess.check_output(command, env=dict(env, MOLE_TIMEOUT_HINT_SCAN_SEC="0"))
    assert not json.loads(subprocess.check_output([*command, "--json"], env=env))["items"]
    assert snapshot(home) == before


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check_agent_versions(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        check_desktop_versions(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        check_project_hint(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        check_clean(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        check_replaced_cache(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        check_system_preview(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        check_compat_report(Path(tmp).resolve())
    # A real Xcode/Simulator process on macOS deliberately suppresses this inventory.
    if sys.platform == "linux":
        with tempfile.TemporaryDirectory() as tmp:
            check_device_support(Path(tmp).resolve())
    print("Default clean inventory, protection boundaries and read-only previews passed")
