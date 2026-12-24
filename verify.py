"""Integration checks with real directories. Only create data in a temporary tree."""
import json
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

BIN = Path(__file__).resolve().with_name("sweep")


def report(root, command="scan"):
    data = json.loads(subprocess.check_output([BIN, command, root, "--json"]))
    assert data["errors"] == 0, data
    items = {Path(item["path"]): item["bytes"] for item in data["items"]}
    assert len(items) == len(data["items"]) and sum(items.values()) == data["bytes"]
    return items


def put(path, data=b""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def snapshot(root):
    return {p: (p.lstat().st_mode, p.lstat().st_mtime_ns,
                os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None)
            for p in root.rglob("*")}


def check(root):
    dev = root / "dev"
    expected = {}
    for project, marker, folder in [
        ('app "one"', "package.json", ".next"),
        ("Rust project", "Cargo.toml", "target"),
        ("tools", "pyproject.toml", ".pytest_cache"),
        ("maven", "pom.xml", "target"),
    ]:
        put(dev / project / marker)
        artifact = dev / project / folder
        put(artifact / "nested" / "data", b"1234567")
        expected[artifact] = 7

    put(dev / "web/package.json")
    put(dev / "web/package-lock.json")
    put(dev / "web/node_modules/lib/index.js", b"123")
    put(dev / "web/node_modules/.package-lock.json", b"{}")
    expected[dev / "web/node_modules"] = 5
    put(dev / "service/App.csproj")
    for folder, marker in [("service/bin", "Release/app.dll"), ("service/obj", "project.assets.json"),
                           ("ui/coverage", "lcov.info"), ("ios/DerivedData", "Build/cache")]:
        put(dev / folder / marker, b"output")
        expected[dev / folder] = 6
    put(dev / "tools/bin/Release/tool")
    put(dev / "manual/coverage/research")
    put(dev / "Library/Developer/Xcode/DerivedData/Build/cache")
    put(dev / "unknown/target/custom", b"important")
    put(dev / "manual/package.json")
    put(dev / "manual/node_modules/tool/script.js", b"keep")
    for project, protected in [("nested", "src/.git/config"), ("wallet", "deploy/app-keypair.json"),
                               ("source", "Cargo.toml")]:
        put(dev / project / "Cargo.toml")
        put(dev / project / "target" / protected, b"preserve")
    put(root / "outside/file", b"external data")
    (dev / "link").symlink_to(root / "outside")
    (dev / "loop").symlink_to(dev)
    (dev / "Rust project/target/link").symlink_to(root / "outside/file")
    put(dev / "note", b"hello")
    os.link(dev / "note", dev / "copy")

    before = snapshot(root)
    assert report(dev) == expected
    assert report(dev, "purge") == expected
    sizes = {}
    for p in dev.rglob("*"):
        if p.is_symlink():
            continue
        top = dev / p.relative_to(dev).parts[0]
        sizes[top] = sizes.get(top, 0) + (p.stat().st_size if p.is_file() else 0)
    assert report(dev, "analyze") == sizes
    output = subprocess.check_output([BIN, "analyse", "--json", dev, dev / "web"])
    parent, child = map(json.loads, output.splitlines())
    # Mole charges a hardlinked file once. Existing Sweep totals count both names.
    assert parent["bytes"] == sum(sizes.values())
    links = [dev / "link", dev / "loop", dev / "Rust project/target/link"]
    link_bytes = sum(min(p.lstat().st_size, p.lstat().st_blocks * 512) for p in links)
    assert parent["total_size"] == parent["bytes"] - sizes[dev / "copy"] + link_bytes
    aliases = [e for e in parent["entries"] if e["name"].endswith(" →")]
    assert {e["path"] for e in aliases} == {str(dev / "link"), str(dev / "loop")}
    assert not any(e["is_dir"] or e["cleanable"] for e in aliases)
    assert child["total_size"] == sizes[dev / "web"]
    assert next(e for e in child["entries"] if e["name"] == "node_modules")["cleanable"]
    chosen = json.loads(subprocess.check_output([BIN, "analyze", "--json", "missing", "."], cwd=dev,
                                                env=dict(HOME=str(root), MO_ANALYZE_PATH="web")))
    assert chosen["path"] == str(dev / "web") and not chosen["overview"]
    mixed = subprocess.run([BIN, "analyze", "--json", "missing", "note", "web"], cwd=dev,
                           env=dict(HOME=str(root)), capture_output=True)
    error, regular, valid = map(json.loads, mixed.stdout.splitlines())
    assert mixed.returncode == 1 and not mixed.stderr and valid["path"] == str(dev / "web")
    assert error == {"path": str(dev / "missing"), "error": f"stat {dev / 'missing'}: no such file or directory"}
    assert regular == {"path": str(dev / "note"), "error": f"open {dev / 'note'}: not a directory"}
    single = subprocess.run([BIN, "analyze", "--json", dev / "missing"], capture_output=True)
    assert single.returncode == 1 and not single.stdout and single.stderr.startswith(b"failed to scan directory:")
    assert child["path"] == str(dev / "web") and child["total_files"] > 0
    assert any(e["name"] == "web" and e["is_dir"] for e in parent["entries"])
    for args in (["clean", dev, "--apply"], ["scan", dev, "--delete"], ["scan", dev / "link"],
                 ["analyze", dev / "loop/web"], ["scan", dev / "missing"]):
        assert subprocess.run([BIN, *args], capture_output=True).returncode != 0, args
    assert snapshot(root) == before

    # Same fixture shape as Mole's JSON analyzer metadata and large-file cases.
    archive = root / "analysis/old.bin"
    put(archive, b"x" * (2 << 20))
    os.utime(archive, (1700000000, 1700000100))
    put(archive.parent / "code.JS", b"x" * (1 << 20))
    put(archive.parent / "nested/second.bin", b"y" * (1 << 20))
    put(archive.parent / "node_modules/nested.bin", b"z" * (2 << 20))
    single_output = subprocess.check_output([BIN, "analyze", archive.parent, "--json"])
    assert b'\n  "path":' in single_output
    result = json.loads(single_output)
    assert result["total_files"] == 4
    assert [f["name"] for f in result["large_files"]] == ["old.bin", "second.bin"]
    assert next(e for e in result["entries"] if e["name"] == "old.bin")["last_access"] == "2023-11-14T22:13:20Z"

    # Scanning the cache directly still folds custom subdirectories into
    # their totals. A loose archive remains an individual suggestion.
    npm = root / ".npm"
    put(npm / "registry/data.bin", b"a" * (1 << 20))
    put(npm / "loose.bin", b"b" * (1 << 20))
    cache = json.loads(subprocess.check_output([BIN, "analyze", "--json", "missing/../.npm"], cwd=root))
    assert cache["path"] == str(npm) and cache["total_files"] == 2
    assert [f["name"] for f in cache["large_files"]] == ["loose.bin"]

    # A lossy argv conversion would silently scan the wrong directory.
    replacement = root / "\ufffd"
    replacement.mkdir()
    invalid = os.fsencode(root) + b"/\xff"
    result = subprocess.run([BIN, "scan", invalid, "--json"], capture_output=True)
    assert result.returncode == 2 and not result.stdout, result

    marker = dev / "web/package.json"
    marker.chmod(0)
    if not os.access(marker, os.R_OK):
        result = subprocess.run([BIN, "scan", dev, "--json"], capture_output=True)
        assert result.returncode == 1, result
        partial = json.loads(result.stdout)
        assert partial["errors"] and str(dev / "web/node_modules") not in [
            item["path"] for item in partial["items"]
        ]


def node_edits(home):
    home.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(home), GIT_CONFIG_GLOBAL=os.devnull)
    project = home / "dev"
    deps = project / "node_modules"
    marker = deps / ".modules.yaml"
    put(project / "package.json")
    put(project / "pnpm-lock.yaml")
    put(deps / "lib/index.js", b"installed")
    put(marker, b"record")
    project.chmod(0o700)
    deps.chmod(0o700)
    subprocess.run(["git", "init", "-q", project], env=env, check=True)
    # Force a same-second difference even when the host clock is coarse.
    stamp = 1_600_000_000_000_000_000
    os.utime(deps / "lib/index.js", ns=(stamp, stamp))
    os.utime(marker, ns=(stamp, stamp))
    for name in [".cache", ".vite", ".vite-temp", ".vitest-cache"]:
        put(deps / name / "tool", b"cache")
    put(deps / "lib/.DS_Store", b"metadata")

    def candidates():
        data = json.loads(subprocess.check_output([BIN, "purge", "-n", "--json"], env=env))
        assert not data["errors"], data
        return [row["path"] for row in data["items"]]

    assert candidates() == [str(deps)]
    assert b"Would quarantine" in subprocess.check_output([BIN, "quarantine", deps], env=env)
    for name in ["lib/.vite/edit", ".vite-extra/edit", ".cache/hidden/.git/config"]:
        changed = deps / name
        put(changed, b"keep")
        assert candidates() == [], name
        if ".git" in changed.parts:
            changed.unlink()
            changed.parent.rmdir()
        else:
            changed.unlink()
    os.utime(deps / "lib/index.js", ns=(stamp, stamp + 100_000))
    assert candidates() == []
    refused = subprocess.run([BIN, "quarantine", deps], env=env, capture_output=True)
    assert refused.returncode and b"protected" in refused.stderr, refused


def purge_discovery(home):
    # The first-run project probe is shallow and never opts extra roots into --yes.
    projects = ["dev/a/b/c/d/e", ".claude/worktrees/app", "Client Work/Music", "Solo"]
    ignored = ["dev/a/b/c/d/e/f", "Deep/a/b", "Library/app", "node_modules/pkg",
               ".hidden/app", "OneDrive - Work/app", "Nextcloud/app"]
    put(home / "Monorepo/pnpm-workspace.yaml")
    ignored.append("Monorepo/packages/web")
    for path in projects + ignored:
        put(home / path / "package.json", b"{}")
        put(home / path / ".next/data", b"x")
    for folder in ["Library", "Applications", ".Trash"]:
        nested = home / "dev" / folder / "tool"
        put(nested / "Cargo.toml")
        put(nested / "target/private", b"keep")
    (home / "linked").symlink_to(home / "Solo")
    env = dict(os.environ, HOME=str(home))
    before = snapshot(home)
    data = subprocess.check_output([BIN, "purge", "-n", "--json"], env=env)
    actual = {Path(item["path"]).relative_to(home).as_posix() for item in json.loads(data)["items"]}
    assert actual == {path + "/.next" for path in projects}, actual
    unattended = subprocess.check_output([BIN, "purge", "-n", "--yes"], env=env, text=True)
    assert "dev/a/b/c/d/e/.next" in unattended and "Client Work" not in unattended and "Solo" not in unattended
    assert snapshot(home) == before

    # An existing Mole template requests only the defaults, even when empty.
    config = home / ".config/mole/purge_paths"
    for template in (b"", b"  # edit paths here\n\t\n"):
        put(config, template)
        config.chmod(0o600)
        before = snapshot(home)
        preview = json.loads(subprocess.check_output([BIN, "purge", "-n", "--json"], env=env))
        assert {Path(row["path"]) for row in preview["items"]} == {
            home / "dev/a/b/c/d/e/.next", home / ".claude/worktrees/app/.next"}
        assert snapshot(home) == before

    config.write_text("~/Client Work//\n~/Client Work\n")
    paths = subprocess.check_output([BIN, "purge", "--paths", "--json"], env=env)
    assert json.loads(paths) == [str(home / "Client Work")]
    # Text editing through an alias can launch the user's editor. Neither
    # previews nor machine-readable path queries may start that process.
    alias = BIN.parent / ".blood/compat/mo"
    for flags in (["-n"], ["--json"]):
        subprocess.check_output([alias, "purge", "--paths", *flags], env=dict(env, EDITOR="/usr/bin/false"))
    draft_home = home / "editor-test"
    draft_home.mkdir(mode=0o700)
    draft = draft_home / ".config/mole/purge_paths"
    editor = draft_home / "fake editor"
    put(editor, b'#!/bin/sh\ntest -f "$1" || exit 12\nprintf "relative/root\\n" > "$1"\n')
    editor.chmod(0o700)
    isolated = dict(HOME=str(draft_home), PATH="/usr/bin:/bin", EDITOR=str(editor))
    subprocess.check_output([alias, "purge", "--paths", "-n"], env=isolated)
    assert not draft.exists()
    invalid = subprocess.run([alias, "purge", "--paths"], env=isolated, capture_output=True)
    assert invalid.returncode and b"edited paths cannot be used" in invalid.stderr, invalid
    assert draft.read_text() == "relative/root\n" and draft.stat().st_mode & 0o777 == 0o600
    config.write_text("~/dev/../Solo/\n")
    bad = subprocess.run([BIN, "purge", "-n", "--json"], env=env, capture_output=True)
    assert bad.returncode != 0 and not bad.stdout


def purge_build_outputs(home):
    home.mkdir(mode=0o700)
    # SwiftPM packages and index builds retain their own source repositories.
    swift = home / "dev/client"
    put(swift / "Package.swift")
    put(swift / ".build/checkouts/lib/.git/HEAD", b"checkout")
    put(swift / ".build/index-build/repositories/dep/ref", b"keep")
    put(swift / ".build/index-build/arm64-apple-macosx/obj", b"123")
    put(swift / ".build/out/bin", b"4567")
    tag = b"Signature: 8a477f597d28d172789f06886806bc55\n# "
    # A custom scratch path can also look like a movable Rust target.
    put(swift / "Cargo.toml")
    put(swift / "target/CACHEDIR.TAG", tag + b"Swift Package Manager")
    put(swift / "target/repositories/dep/ref", b"keep")
    put(swift / "target/out/bin", b"abc")
    swift.chmod(0o700)
    (swift / "target").chmod(0o700)
    put(swift / "scratch/CACHEDIR.TAG", tag + b"Swift Package Manager")
    put(swift / "scratch/repositories/dep/ref", b"keep")
    put(swift / "scratch/out/bin", b"89")
    cargo = tag + b"created by cargo"
    put(swift / "custom/CACHEDIR.TAG", cargo)
    put(swift / "backup/CACHEDIR.TAG", tag + b"exclude from backups")
    put(swift / "late/CACHEDIR.TAG", tag + b"x" * 1024 + b"created by cargo")
    (swift / "linked").mkdir()
    (swift / "linked/CACHEDIR.TAG").symlink_to(swift / "custom/CACHEDIR.TAG")
    env = dict(os.environ, HOME=str(home))
    before = snapshot(home)
    data = json.loads(subprocess.check_output([BIN, "purge", "-n", "--json"], env=env))
    assert data["errors"] == 0 and data["bytes"] == len(cargo) + 12
    assert {Path(row["path"]).relative_to(swift).as_posix() for row in data["items"]} == {
        ".build/index-build/arm64-apple-macosx", ".build/out", "scratch/out", "target/out", "custom"}
    assert all(row["review_only"] for row in data["items"])
    refused = subprocess.run([BIN, "quarantine", swift / "target"], env=env, capture_output=True)
    assert refused.returncode and b"protected" in refused.stderr, refused
    subprocess.run([BIN, "purge", "--yes"], env=env, stdin=subprocess.DEVNULL, check=True, capture_output=True)
    assert snapshot(home) == before

    # Recover generated directories whose project manifest is elsewhere.
    # These signatures are sufficient for review but never authorize a move.
    hints = home / "dev/generated"
    model = hints / "com.apple.e5rt.E5bundlecache/project"
    put(model / "Cargo.toml")
    put(model / "target/data", b"keep")
    assert report(model, "purge") == {}
    refused = subprocess.run([BIN, "quarantine", model / "target", "--apply"], env=env, capture_output=True)
    assert refused.returncode and b"protected" in refused.stderr and (model / "target/data").exists()

    for artifact, marker in [
        ("rust/target", ".rustc_info.json"), ("swift/.build", "build.db"),
        ("cmake/build", "CMakeCache.txt"), ("web/.next", "build-manifest.json"),
        ("python/__pycache__", "app.cpython-313.pyc"),
    ]:
        put(hints / artifact / marker, b"output")
    for folder, marker in [("legacy/.tox", "tox.ini"), ("standalone/.tox", "tox.toml"), ("sessions/.nox", "noxfile.py")]:
        put(hints / folder / "py311/pyvenv.cfg", b"home=/fixture")
        put((hints / folder).parent / marker)
    put(hints / "linked/.tox/personal", b"keep")
    (hints / "linked/tox.ini").symlink_to(hints / "legacy/tox.ini")
    put(hints / "manual/.nox/personal", b"keep")
    put(hints / "python/.pytest_cache/CACHEDIR.TAG", tag)
    put(hints / "python/.mypy_cache/CACHEDIR.TAG", b"personal")
    put(hints / "go/go.mod")
    put(hints / "go/vendor/code.go", b"keep")
    put(hints / "rust/Makefile")
    roots = home / ".config/mole/purge_paths"
    put(roots, b"~/dev/generated/rust\n")
    roots.chmod(0o600)
    direct = json.loads(subprocess.check_output([BIN, "purge", "-n", "--json"], env=env))
    assert [(row["path"], row["review_only"]) for row in direct["items"]] == [(str(hints / "rust/target"), True)]
    roots.unlink()
    put(hints / "manual/build/CMakeCache.txt", b"output")
    put(hints / "manual/build/.git/config", b"keep")
    data = json.loads(subprocess.check_output([BIN, "purge", "-n", "--json"], env=env))
    rows = [row for row in data["items"] if Path(row["path"]).is_relative_to(hints)]
    assert {Path(row["path"]).relative_to(hints).as_posix() for row in rows} == {
        "legacy/.tox", "standalone/.tox", "sessions/.nox",
        "rust/target", "swift/.build", "cmake/build", "web/.next", "python/__pycache__", "python/.pytest_cache"}
    assert all(row["review_only"] for row in rows)
    before = snapshot(hints)
    subprocess.run([BIN, "purge", "--yes"], env=env, stdin=subprocess.DEVNULL, check=True, capture_output=True)
    assert snapshot(hints) == before

    # Mole's Lake fixture includes both shallow builds and packages beyond
    # discovery depth. Only manifest names may extend the ordinary walk.
    lean = home / "dev/github.com/org/lean"
    put(lean / "lakefile.toml")
    put(lean / ".lake/build/lib/App.olean", b"app")
    packages = lean / ".lake/packages"
    for package in ("mathlib", "stray", "nested-only"):
        put(packages / package / ".lake/build/lib/pkg.olean", b"code")
    (packages / "linked").symlink_to(packages / "stray", target_is_directory=True)
    manifest = lean / "lake-manifest.json"
    put(manifest, b'{"packagesDir":".lake/packages","packages":[{"name":"mathlib","subDir":null,'
                  b'"meta":{"name":"nested-only"}},{"name":"linked"},{"name":"mathlib"}]}')
    def lake_rows():
        data = json.loads(subprocess.check_output([BIN, "purge", "-n", "--json"], env=env))
        return sorted((Path(row["path"]).relative_to(lean).as_posix(), row["bytes"], row["review_only"])
                      for row in data["items"] if Path(row["path"]).is_relative_to(lean))

    assert lake_rows() == [(".lake/build", 3, True), (".lake/packages/mathlib/.lake/build", 4, True)]
    before = snapshot(lean)
    subprocess.run([BIN, "purge", "--yes"], env=env, stdin=subprocess.DEVNULL, check=True, capture_output=True)
    assert snapshot(lean) == before
    manifest.write_bytes(b'{"packagesDir":".lake/packages","packages":{"0":{"name":"mathlib"}}}')
    assert lake_rows() == [(".lake/build", 3, True)]

    # A configured search root can overlap a normally movable user cache.
    roots = home / ".config/mole/purge_paths"
    put(roots, b"~/.cache\n")
    roots.chmod(0o600)
    cache = home / ".cache/uv"
    put(cache / "CACHEDIR.TAG", cargo)
    cache.parent.chmod(0o700)
    cache.chmod(0o700)
    [row] = json.loads(subprocess.check_output([BIN, "purge", "-n", "--json"], env=env))["items"]
    assert row["review_only"] and row["path"] == str(cache)
    refused = subprocess.run([BIN, "quarantine", cache, "--apply"], env=env, capture_output=True)
    assert refused.returncode and b"protected" in refused.stderr and cache.is_dir(), refused


def clean_terminal_reports(home):
    home.mkdir()
    env = dict(HOME=str(home), TERM="xterm", MOLE_TEST_MODE="1", MOLE_TEST_NO_AUTH="1")
    cmd = [BIN.parent / ".blood/compat/mo", "clean", "-n"]
    master, slave = pty.openpty()
    try:
        run = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=slave, timeout=15, check=True)
        assert b"7501;" not in run.stdout
        reports = b""
        while select.select([master], [], [], 0)[0]:
            reports += os.read(master, 8192)
        assert re.findall(rb"\x1b\]7501;([^\x1b]*)\x1b\\", reports) == [
            b"state=working:app=mole", b"state=done:app=mole"
        ], reports
        piped = subprocess.check_output(cmd, env=env, stderr=subprocess.STDOUT, stdin=slave, timeout=15)
        assert b"7501;" not in piped
    finally:
        os.close(slave)
        os.close(master)


def interactive_analyzer(root):
    put(root / "Alpha/inside", b"data")
    old = time.time() - 100 * 86400
    os.utime(root / "Alpha/inside", (old, time.time()))
    put(root / "Alpha/node_modules/file", b"x")
    put(root / "Beta/other", b"b" * 10)
    put(root / ".hidden/item", b"x")
    (root / "alias").symlink_to(root / "Alpha")
    master, slave = pty.openpty()
    initial = termios.tcgetattr(slave)
    env = dict(HOME=str(root), TERM="xterm", NO_COLOR="1")
    proc = subprocess.Popen([BIN, "analyze", root], env=env, stdin=slave, stdout=slave, stderr=slave)

    def frame(key=b"", end=b"q quit"):
        if key:
            os.write(master, key)
        output = b""
        while end not in output:
            assert select.select([master], [], [], 5)[0], output
            output += os.read(master, 8192)
        return output

    try:
        assert b'"Beta"/' in frame()
        # A paste in navigation mode must never trigger shortcuts.
        assert b'"Beta"/' in frame(b"\x1b[200~q\x1b[201~")
        assert b'> 2.' in frame(b"\x1b[B")
        child = frame(b"\x1b[C")
        assert b'"inside"  >3mo' in child and b'"node_modules"/  cleanable' in child
        assert b'> 2.' in frame(b"\x1b[D")
        assert b'".hidden"' not in frame(b".")
        assert b'> 1.' in frame(b"s")  # keep Alpha highlighted in name order
        assert b"1 selected, 5 B" in frame(b" ")
        frame(b"j")
        assert b"2 selected, 15 B" in frame(b" ")
        assert b"Quick Look needs a file" in frame(b"p")
        frame(b"/", b"Esc clear")
        frame(b"\x1b[200~Beta\x1b[201~", b"Esc clear")
        filtered = frame(b"\r")
        assert b'"Alpha"' not in filtered and b"selected," not in filtered and b"(1 match)" in filtered
        assert b"1 selected, 10 B" in frame(b" ")
        assert b"selected," not in frame(b"\x1b")
        assert b'"other"' in frame(b"\r")
        assert b'"Alpha"' in frame(b"b")
        put(root / "Fresh/added", b"new")
        put(root / "Fresh/archive.bin", os.urandom(1048576))
        assert b'"Fresh"' in frame(b"r")
        assert b'"~/Fresh/archive.bin"' in frame(b"t")
        frame(b"/", b"Esc clear")
        for key in (b"~", b"/", b"F", b"x"):
            frame(key, b"Esc clear")
        assert b"No matches" in frame(b"\r")
        frame(b"/", b"Esc clear")
        assert b"(1 match)" in frame(b"\x1b[3~", b"Esc clear")
        frame(b"\r")
        assert b"1 selected" in frame(b" ")
        for key in (b"o", b"f", b"p", b"c"):
            if sys.platform == "darwin":
                frame(key, b"any other key cancels")
                assert b"Cancelled" in frame(b"n")
            else:
                assert b"File actions require macOS" in frame(key)
        # Refresh the top-file view after the selected file disappears.
        # Keep the query, discard marks and never act on the old selection.
        (root / "Fresh/archive.bin").rename(root / "Beta/archive.bin")
        refreshed = frame(b"r")
        assert b"Top files" in refreshed and b"No matches" in refreshed and b"selected," not in refreshed
        assert b'"~/Beta/archive.bin"' in frame(b"\x1b")
        (root / "Beta/archive.bin").rename(root / "Fresh/archive.bin")
        assert b'"Fresh"/' in frame(b"t")
        frame(b"3", b"Enter open")
        assert b'"added"' in frame(b"\r")
        if sys.platform == "linux":
            # Use only the synthetic HOME, without macOS system overview roots.
            frame(b"b")
            assert b"Disk overview" in frame(b"b")
            assert b"Filter:" not in frame(b"/")
            # Library is counted separately on the overview. Entering Home
            # must still show its local contents, including top files.
            put(root / "Library/local.bin", os.urandom(1048576))
            put(root / "Library/CloudStorage/remote.bin", os.urandom(1048576))
            assert b'"Library"/' in frame(b"\r")
            files = frame(b"t")
            assert b'"~/Library/local.bin"' in files and b"remote.bin" not in files
            # The shortcut estimates old downloads but opens the complete
            # directory for inspection, even under a non-preview invocation.
            frame(b"t")
            archive = root / "Downloads/old.zip"
            put(archive, b"old")
            age = time.time() - 100 * 86400
            os.utime(archive, (age, age))
            put(root / "Downloads/new.zip", b"new")
            put(root / "Library/Logs/entry", b"log")
            screen = frame(b"b")
            assert b"System Logs" in screen
            line, = [line for line in screen.splitlines() if b"Old Downloads" in line]
            frame(line.strip(b"> ").split(b".", 1)[0], b"Enter open")
            opened = frame(b"\r")
            assert b"Read-only preview" in opened and b"old.zip" in opened and b"new.zip" in opened
            assert b"Read-only preview" in frame(b"r")
            assert b"Old Downloads" in frame(b"b")
            archive.unlink()
            assert b"Old Downloads" not in frame(b"r")
        # Queue quit with refresh. A cancelled recursive scan must unwind
        # without publishing partial rows or waiting for the browser again.
        for i in range(256):
            put(root / "Fresh/nested" / str(i))
        cancelled = frame(b"rq", b"Scan cancelled")
        assert b"q quit" not in cancelled
        assert proc.wait(timeout=5) == 0
        restored = termios.tcgetattr(slave)
        if sys.platform == "darwin":
            # Darwin marks pending input for reprocessing when ICANON is
            # restored. The kernel sets PENDIN even on an empty pseudo-tty.
            pending = getattr(termios, "PENDIN", 0x20000000)
            restored[3] &= ~pending
            initial[3] &= ~pending
        assert restored == initial
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(slave)
        os.close(master)


def inventory(root):
    # Recognize only exact cache roots, leaving nearby user data alone.
    home = root / "profile"
    put(home / "Library/Caches/Homebrew/bottle", b"01234")
    put(home / "Library/Caches/Homebrew Personal/notes", b"private")
    put(home / ".cache/pip/pool/archive", b"123")
    put(home / "Downloads/Setup.DMG", b"download")
    put(home / "Downloads/payload.pkg/nested.pkg", b"payload")
    put(home / "Downloads/unrelated.zip", b"unrelated")
    put(home / "Applications/Examples.app/Contents/Helper.app/bin", b"abc")
    with (home / "big").open("wb") as stream:
        stream.truncate(1048576)
    (home / "nested-link").symlink_to(home)
    before = snapshot(home)
    assert report(home, "clean") == {home / "Library/Caches/Homebrew": 5, home / ".cache/pip": 3}
    assert report(home, "apps") == {home / "Applications/Examples.app": 3}
    assert report(home, "installer") == {home / "Downloads/Setup.DMG": 8, home / "Downloads/payload.pkg": 7}
    for size, expected in [(1, [str(home / "big")]), (2, [])]:
        data = json.loads(subprocess.check_output([BIN, "large", home, str(size), "--json"]))
        assert [row["path"] for row in data["items"]] == expected
    space = json.loads(subprocess.check_output([BIN, "status", home, "--json"]))
    assert 0 <= space["available"] <= space["capacity"] and space["capacity"] > 0
    root_browser = home / "Applications"
    listing = subprocess.check_output([BIN, "browse", root_browser], input=b"1\nb\nq\n")
    assert b"Examples.app/Contents" in listing and listing.count(b"Directory number") == 3
    assert subprocess.run([BIN, "browse", home / "missing"], input=b"", capture_output=True).returncode == 1
    assert snapshot(home) == before

    for manifest, name in [("Package.swift", ".build"), ("build.gradle.kts", ".gradle"),
                           ("build.zig", "zig-out"), ("pubspec.yaml", ".dart_tool")]:
        project = root / manifest
        put(project / manifest)
        put(project / name / "unit", b"unit")
        assert report(project) == {project / name: 4}


def overview(home):
    # Linux has no machine-wide macOS roots. Scan the isolated fixture only.
    put(home / "Documents/DropboxNotes/note", b"one")
    put(home / "Library/Logs/a", b"two")
    put(home / "Library/CloudStorage/skip", b"cloud")
    put(home / "Library/Mobile Documents/skip", b"icloud")
    (home / "shortcut").symlink_to(home / "Documents")
    data = json.loads(subprocess.check_output([BIN, "analyze", "--json"], cwd=home, env=dict(HOME=str(home))))
    assert data["overview"] and data["path"] == "/" and data["total_size"] == 6 and data["total_files"] == 2
    assert {e["name"]: e["size"] for e in data["entries"]} == {"Home": 3, "User Library": 3, "System Logs": 3}

    # Mole's hidden-space rows live inside the already measured parents.
    downloads = home / "Downloads"
    old = time.time() - 100 * 86400
    put(downloads / ".hidden", b"hidden")
    put(downloads / "recent/old-child", b"old")
    put(downloads / "fresh", b"new")
    for item in [downloads / ".hidden", downloads / "recent/old-child"]:
        os.utime(item, (old, old))
    cmd = [BIN, "analyze", "--json"]
    recent = json.loads(subprocess.check_output(cmd, cwd=home, env=dict(HOME=str(home))))
    assert not any(row["path"] == str(downloads) for row in recent["entries"])

    loose = downloads / "loose"
    put(loose, b"x" * 4096)
    os.link(loose, downloads / "alias")
    os.link(loose, downloads / ".hidden-alias")
    os.utime(loose, (old, old))
    first, second = downloads / "first", downloads / "second"
    shared = first / "child"
    put(shared, b"x" * 8192)
    second.mkdir()
    os.link(shared, second / "alias")
    for folder in (first, second):
        os.utime(folder, (old, old))
    groups = home / "Library/Group Containers"
    for label in ("Z.dev.orbstack", "A.dev.orbstack", "invalid.dev.orbstack.more"):
        put(groups / label / "data/disk", b"vm")
    put(home / "Library/Developer/Xcode/DerivedData/artifact", b"x")
    before = snapshot(home)
    result = json.loads(subprocess.check_output(cmd, cwd=home, env=dict(HOME=str(home))))
    insights = [row for row in result["entries"] if row["insight"]]
    aged, = [row for row in insights if row["path"] == str(downloads)]
    folder_bytes = sum(p.stat().st_blocks * 512 for p in (first, second, shared))
    assert aged["name"] == "Old Downloads (90d+)" and not aged["cleanable"]
    assert aged["size"] == min(loose.stat().st_blocks * 512, 4096) + (folder_bytes + 1023) // 1024 * 1024
    orb, = [row for row in insights if row["name"] == "OrbStack Data"]
    assert orb["path"] == str(groups / "A.dev.orbstack/data") and not orb["cleanable"]
    assert any(row["name"] == "Xcode DerivedData" and row["cleanable"] for row in insights)
    assert result["total_size"] == sum(row["size"] for row in result["entries"] if not row["insight"])
    assert sum(row["bytes"] for row in result["items"]) == result["total_size"]
    assert snapshot(home) == before


def slim(root):
    # A universal Mach-O with a 1 KiB Intel slice next to a 4 KiB arm64 slice.
    data = bytearray(9216)
    struct.pack_into(">II", data, 0, 0xcafebabe, 2)
    for i, (cpu, subtype, offset, size) in enumerate([(0x100000c, 0, 4096, 4096),
                                                      (0x1000007, 3, 8192, 1024)]):
        struct.pack_into(">IIIII", data, 8 + 20*i, cpu, subtype, offset, size, 12)
        struct.pack_into("<IIIIIIII", data, offset, 0xfeedfacf, cpu, subtype, 2, 1, 16, 0, 0)
    folder = root / "Universal.app/Contents/MacOS"
    put(folder / "app", data)
    put(folder / "truncated", data[:-500])
    (folder / "alias").symlink_to(folder / "app")
    before = snapshot(folder)
    result = json.loads(subprocess.check_output([BIN, "slim", "-n", root, "--json"]))
    assert result["bytes"] == 1024 and [Path(row["path"]) for row in result["items"]] == [folder / "app"]
    assert snapshot(folder) == before


def compare_analyzer(reference, home):
    """Run the pinned Darwin analyzer and Sweep on the same JSONL targets."""
    root = home / "project with spaces"
    put(root / "notes", b"sample")
    put(root / "sources/data", os.urandom(2 << 20))
    (root / "alias").symlink_to("notes")
    (root / "sources/broken").symlink_to("absent")
    # Compare the containing directory's charge. Enumeration order can change
    # which clone gets the shared bytes. Files remain distinct in total_files.
    # Exercise multiple native directory batches with nested descent, a
    # repeated hard link and a final non-ASCII name in a partial batch.
    batch = root / "sources/batch"
    for i in range(750):
        put(batch / f"part-{i:04d}", b"x" * (i + 1))
    os.link(batch / "part-0001", batch / "another name")
    put(batch / "nested/雪", b"data")
    original = root / "sources/clones/original"
    put(original, os.urandom(64 << 10))
    if sys.platform == "darwin":
        forked = batch / "forked"
        put(forked, b"")
        with open(str(forked) + "/..namedfork/rsrc", "wb") as resource:
            resource.write(os.urandom(8192))
        subprocess.run(["/bin/cp", "-c", original, original.with_name("copy")], check=True)
        changed = original.with_name("changed")
        subprocess.run(["/bin/cp", "-c", original, changed], check=True)
        with changed.open("r+b") as output:
            output.write(bytes([original.read_bytes()[0] ^ 1]))
    missing = home / "missing"
    before = snapshot(root)

    def scan(command, bulk=None):
        env = dict(HOME=str(home), PATH="/usr/bin:/bin")
        if bulk is not None:
            env["SWEEP_ANALYZE_BULK"] = str(bulk)
        proc = subprocess.run([*command, "--json", root, missing, root / "absent/../sources"],
                              env=env,
                              capture_output=True, timeout=30)
        assert proc.returncode == 1, (command, proc.stderr)
        if bulk is not None and sys.platform == "darwin":
            assert (b"read directory metadata in batches" in proc.stderr) == bool(bulk), proc.stderr
        first, error, last = map(json.loads, proc.stdout.splitlines())
        assert error["path"] == str(missing) and error["error"], error
        assert snapshot(root) == before and not missing.exists()
        if bulk is not None:
            for row in (first, last):
                logical = sum(p.stat().st_size for p in Path(row["path"]).rglob("*")
                              if not p.is_symlink() and p.is_file())
                assert row["bytes"] == logical, (row["bytes"], logical)
        # Ignore timings, optional fields and enumeration order.
        return [(row["path"], row["overview"], row["scan_status"], row["total_size"],
                 row["total_files"], sorted((e["path"], e["name"], e["is_dir"], e["size"], e["scan_status"])
                                            for e in row["entries"]),
                 sorted((f["path"], f["size"]) for f in row["large_files"]))
                for row in (first, last)]

    expected = scan([reference])
    for bulk in (0, 1):
        actual = scan([BIN, "analyze", "--debug"], bulk)
        assert actual == expected, (actual, expected)
    print("Mole and Sweep agree on analyzer paths, sizes, counts, large files and mixed errors")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        physical = Path(tmp).resolve()
        if len(sys.argv) > 1:
            compare_analyzer(Path(sys.argv[1]).resolve(), physical)
            sys.exit(0)
        if str(physical).startswith(("/private/var/", "/private/tmp/")):
            alias = Path(str(physical)[len("/private"):])
            assert report(alias) == {}
            (physical / "link").symlink_to(physical)
            assert subprocess.run([BIN, "scan", alias / "link", "--json"], capture_output=True).returncode
            (physical / "link").unlink()
        check(physical)
        node_edits(physical / "node")
        purge_discovery(physical / "discovery")
        purge_build_outputs(physical / "outputs")
        if sys.platform.startswith("linux"):
            overview(physical / "overview")
        clean_terminal_reports(physical / "terminal")
        interactive_analyzer(physical / "browser")
        inventory(Path(tmp).resolve())
        slim(Path(tmp).resolve())
    print("Artifact selection, sizes, symlink boundaries and unchanged files passed")
