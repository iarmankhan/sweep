"""Test moves and explicit permanent removal only in a private synthetic HOME on the local filesystem."""
import json
import os
from pathlib import Path
import plistlib
import pty
import select
import subprocess
import sys
import tempfile
import time
import zipfile
from unittest.mock import patch

BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).with_name("sweep")).resolve()


def select_in_trash(home, env, *args, confirm=True):
    interact(home, env, args, [(b"by number", b"1\n"), (b"Type yes", b"yes\n" if confirm else b"no\n")])


def interact(home, env, args, prompts, expected=0, binary=None, *, prompt_timeout=20, exit_timeout=30):
    # Isolated terminal and fixture HOME. Never send input to a user's TTY.
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen([binary or BINARY, *args], env=env, cwd=home, stdin=slave, stdout=slave, stderr=slave)
        try:
            for marker, response in prompts:
                output = b""
                while marker not in output:
                    assert select.select([master], [], [], prompt_timeout)[0], output
                    output += os.read(master, 8192)
                os.write(master, response() if callable(response) else response)
            # A picker can repaint several times after the last key. Drain
            # those frames so a full PTY cannot block the child on exit.
            deadline = time.monotonic() + exit_timeout
            while proc.poll() is None:
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(proc.args, exit_timeout)
                if select.select([master], [], [], 0.02)[0]:
                    os.read(master, 8192)
            assert proc.returncode == expected, (args, proc.returncode)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    finally:
        os.close(slave)
        os.close(master)


def verify_project_picker(home):
    env = dict(HOME=str(home), TERM="xterm", NO_COLOR="1", PATH="/usr/bin:/bin")
    for project in ("frontend", "other", "protected"):
        folder = home / "dev" / project
        folder.mkdir(parents=True)
        (folder / "Cargo.toml").touch()
        (folder / "target").mkdir()
        (folder / "target/data").write_bytes(b"fixture")
        stamp = time.time() - 61 * 86400
        if project == "frontend":
            os.utime(folder / "target/data", (stamp, stamp))
            (folder / "target/.DS_Store").touch()
        os.utime(folder / "target", (stamp, stamp))
    rules = home / ".config/mole/whitelist"
    rules.parent.mkdir(parents=True)
    rules.write_text("~/dev/protected/target/data\n")
    items = json.loads(subprocess.check_output([BINARY, "purge", "-n", "--json"], env=env))["items"]
    assert [Path(row["path"]).parent.name for row in items if row["review_only"]] == ["protected"]
    interact(home, env, ["purge"], [
        (b" | 2mo", b"a"), (b"2 selected", b"/"),
        (b"Find project/artifact", b"missing-target-42\n"), (b"No match", b"x/"),
        (b"Find project/artifact", b"frontend\n"), (b" | <7d", b"x"),
        (b"1 selected", b"\n"), (b'other/target" to private quarantine?', b"no\n"),
    ])
    assert len(list(home.glob("dev/*/target/data"))) == 3 and not (home / ".sweep-quarantine").exists()


def verify_simulator_labels(home):
    devices = home / "Library/Developer/CoreSimulator/Devices"
    uuid = "12345678-1234-1234-1234-123456789ABC"
    folder = devices / uuid
    folder.mkdir(parents=True)
    plist = folder / "device.plist"
    fields = dict(UDID=uuid, name="iPhone Test", runtime="com.apple.CoreSimulator.SimRuntime.iOS-26-5",
                  nested={"name": "Wrong nested name"})
    env = dict(HOME=str(home), TERM="xterm", NO_COLOR="1")
    view = ("analyze", str(devices))
    plist.write_bytes(plistlib.dumps(fields))

    def refresh_binary():
        plist.write_bytes(plistlib.dumps(dict(fields, name="Renamed", runtime="com.apple.CoreSimulator.SimRuntime.xrOS-2"),
                                       fmt=plistlib.FMT_BINARY))
        return b"r"

    def replace_by_link():
        plist.rename(home / "other.plist")
        plist.symlink_to(home / "other.plist")
        return b"r"

    # Search by the display label, enter the actual UUID directory, then
    # refresh. Unsafe metadata must discard even a previously valid label.
    interact(home, env, view, [
        ("iPhone Test · iOS 26.5 · 12345678".encode(), b"/"),
        (b"Esc clear", b"\x1b[200~ios 26.5\x1b[201~"), (b"(1 match)", b"\r"),
        (b"q quit", b"\r"), (uuid.encode(), b"b"), (b"iPhone Test", refresh_binary),
        ("Renamed · visionOS 2 · 12345678".encode(), replace_by_link), (uuid.encode(), b"q"),
    ])


def verify_analyzer_trash(home):
    downloads = home / "Downloads"
    downloads.mkdir(mode=0o700)
    trash = home / ".Trash"
    trash.mkdir(mode=0o700)
    env = dict(HOME=str(home), TERM="xterm", NO_COLOR="1", PATH="/usr/bin:/bin:/usr/sbin:/sbin")
    movie = downloads / "clip.mov"
    movie.write_bytes(b"fixture")
    movie.chmod(0o600)
    view = ("analyze", str(downloads) + "/")
    delete = (b"q quit", b"\x1b[3~")
    interact(home, env, (*view, "-n"), [delete, (b"Read-only preview", b"q")])
    assert movie.exists() and not list(trash.iterdir())
    if sys.platform != "darwin":
        interact(home, env, view, [delete, (b"Finder Trash requires macOS", b"q")])
        return

    def review(*prompts, expected=1):
        interact(home, env, view, [delete, *prompts, (b"Press Enter to rescan", b"\n"), (b"q quit", b"q")], expected=expected)

    def replace_before_confirm():
        movie.rename(home / "original")
        movie.write_bytes(b"changed")
        movie.chmod(0o600)
        return b"yes\n"

    def protect_before_confirm():
        rules = home / ".config/mole/whitelist"
        rules.parent.mkdir(parents=True)
        rules.write_text(str(movie) + "\n")
        return b"yes\n"

    review((b"Type yes", b"\n"), expected=0)
    review((b"Type yes", replace_before_confirm))
    review((b"Type yes", protect_before_confirm))
    assert movie.read_bytes() == b"changed" and not list(trash.iterdir())
    (home / ".config/mole/whitelist").unlink()
    os.link(movie, home / "shared")
    review()
    (home / "shared").unlink()
    (trash / movie.name).write_bytes(b"keep")
    review()
    assert movie.exists() and (trash / movie.name).read_bytes() == b"keep"
    (trash / movie.name).unlink()
    review((b"Type yes", b"yes\n"), expected=0)
    assert not movie.exists() and (trash / movie.name).read_bytes() == b"changed"
    moves = json.loads(subprocess.check_output([BINARY, "history", "--json"], env=env))["sessions"]
    assert len(moves) == 1 and moves[0]["command"] == "analyze" and moves[0]["actions"]["trashed"] == 1

    # Mole's Unicode PDF and mixed-case photos are eligible for individual
    # review. A matching extension never overrides the executable guard.
    photo = downloads / "Photo.JpG"
    photo.write_bytes(b"photo")
    photo.chmod(0o700)
    review()
    assert photo.exists()
    photo.chmod(0o600)
    pdf = downloads / "报告2024.pdf"
    pdf.write_bytes(b"fixture document")
    pdf.chmod(0o600)
    interact(home, env, view, [
        (b"q quit", b" "), (b"1 selected", b"j"), (b"> 2.", b" "),
        (b"2 selected", delete[1]), (b"Type yes", b"yes\n"), (b"Type yes", b"no\n"),
        (b"Press Enter to rescan", b"\n"), (b"q quit", b"q"),
    ])
    assert not pdf.exists() and (trash / pdf.name).read_bytes() == b"fixture document"
    assert photo.exists() and not (trash / photo.name).exists()
    review((b"Type yes", b"yes\n"), expected=0)
    assert not photo.exists() and (trash / photo.name).read_bytes() == b"photo"

    desktop = home / "Desktop"
    desktop.mkdir(mode=0o700)
    audio = desktop / "mix.flac"
    audio.write_bytes(os.urandom(1048576))
    audio.chmod(0o600)
    view = ("analyze", str(desktop))
    top = [(b"q quit", b"t"), (b"Top files", delete[1])]
    interact(home, env, view, [*top, (b"Type yes", b"yes\n"), (b"Press Enter to rescan", b"\n"), (b"q quit", b"q")])
    assert not audio.exists() and (trash / audio.name).stat().st_size == 1048576

    nested = desktop / "project"
    nested.mkdir(mode=0o700)
    source = nested / audio.name
    (trash / audio.name).rename(source)
    interact(home, env, view, [*top, (b"Press Enter to rescan", b"\n"), (b"q quit", b"q")], expected=1)
    assert source.exists() and not (trash / audio.name).exists()


def verify_installer_index(home):
    downloads = home / "Downloads"
    nested = downloads / "nested"
    nested.mkdir(parents=True)
    env = dict(os.environ, HOME=str(home), MOLE_INSTALLER_SCAN_MAX_DEPTH="2", TERM="xterm")
    for name, count in (("app [1].zip", 49), ("late.zip", 50)):
        with zipfile.ZipFile(downloads / name, "w") as archive:
            for i in range(count):
                archive.writestr(str(i), b"")
            archive.writestr("Bundle.app/Contents/Info.plist", b"fixture")
    (nested / "disk.ISO").write_bytes(b"fixture")
    (downloads / "alias.zip").symlink_to(downloads / "app [1].zip")
    forged = downloads / "forged.zip"
    with zipfile.ZipFile(forged, "w") as archive:
        archive.writestr("Notes.txt", b"private")
    raw = bytearray(forged.read_bytes())
    offset = raw.rindex(b"Notes.txt")
    raw[offset:offset+9] = b"Notes.app"
    forged.write_bytes(raw)

    def candidates():
        out = subprocess.check_output([BINARY, "installer", "-n", "--json"], env=env)
        return {Path(row["path"]).name for row in json.loads(out)["items"]}

    # An installer among the first 50 names of a large index still requires
    # a complete, well-formed directory, including entries after the match.
    wide = downloads / "resources.zip"
    with zipfile.ZipFile(wide, "w") as archive:
        for i in range(128):
            entry = zipfile.ZipInfo("Demo.app/Contents/Info.plist" if i == 49 else f"resource-{i}")
            entry.comment = b"x" * 65535
            archive.writestr(entry, b"")
    rows = json.loads(subprocess.check_output([BINARY, "installer", "-n", "--json"], env=env))["items"]
    assert any(row["path"] == str(wide) and not row["review_only"] for row in rows)
    raw = bytearray(wide.read_bytes())
    raw[raw.rindex(b"PK\x01\x02")] = 0
    wide.write_bytes(raw)
    assert wide.name not in candidates()
    wide.unlink()

    # Force real ZIP64 sizes and offsets without writing a multi-GB archive.
    large = downloads / "large.zip"
    with patch.object(zipfile, "ZIP64_LIMIT", 10), zipfile.ZipFile(large, "w") as archive:
        archive.writestr("readme", b"hi")
        archive.writestr("Setup.app/Contents/Info.plist", b"x" * 30)
    assert candidates() == {"app [1].zip", "disk.ISO", "large.zip"}
    invalid = bytearray(large.read_bytes())
    invalid[invalid.rindex(b"PK\x06\x07") + 8] ^= 1
    large.write_bytes(invalid)
    assert candidates() == {"app [1].zip", "disk.ISO"}
    # Legacy CP437 names can identify an installer for review. The byte
    # sequence must match the local header and cannot claim to be UTF-8.
    legacy = downloads / "legacy.zip"
    with zipfile.ZipFile(legacy, "w") as archive:
        archive.writestr("D_mo.app/Contents/Info.plist", b"fixture")
    raw = legacy.read_bytes().replace(b"D_mo", b"D\x82mo")
    legacy.write_bytes(raw)
    legacy.chmod(0o600)
    rows = json.loads(subprocess.check_output([BINARY, "installer", "-n", "--json"], env=env))["items"]
    assert any(row["path"] == str(legacy) and row["review_only"] for row in rows)
    legacy.write_bytes(raw.replace(b"D\x82mo", b"D\x83mo", 1))
    assert legacy.name not in candidates()
    bad_flags = bytearray(raw)
    bad_flags[7] |= 8
    bad_flags[raw.rindex(b"PK\x01\x02") + 9] |= 8
    legacy.write_bytes(bad_flags)
    assert legacy.name not in candidates()
    legacy.unlink()
    # Nested downloads may be selected, but a package or project must
    # never become a source of installer moves just because it has a disk image.
    for folder in ("Tool.app", "Project"):
        (downloads / folder).mkdir()
        (downloads / folder / "embedded.dmg").touch()
    (downloads / "Project/pom.xml").touch()
    preview = json.loads(subprocess.check_output([BINARY, "installer", "-n", "--json"], env=env))
    assert {row["path"] for row in preview["items"] if not row["review_only"]} == {
        str(nested / "disk.ISO"), str(downloads / "app [1].zip")}
    for folder in ("Tool.app", "Project"):
        (downloads / folder / "embedded.dmg").unlink()
    if os.geteuid() != 0:
        # A privacy-protected default location cannot suppress accessible
        # siblings. Explicit paths still report unreadable descendants.
        desktop = home / "Desktop"
        desktop.mkdir()
        desktop.chmod(0)
        nested.chmod(0)
        try:
            assert candidates() == {"app [1].zip"}
            result = subprocess.run([BINARY, "installer", str(downloads), "--json"], env=env, capture_output=True)
            assert result.returncode == 1 and json.loads(result.stdout)["errors"] > 0
        finally:
            desktop.chmod(0o700)
            nested.chmod(0o700)
    bundle = downloads / "package.pkg"
    bundle.mkdir()
    explicit = json.loads(subprocess.check_output([BINARY, "installer", str(downloads), "--json"], env=env))
    assert any(Path(row["path"]) == bundle for row in explicit["items"])
    assert all(row["review_only"] for row in explicit["items"])
    env["MOLE_INSTALLER_SCAN_MAX_DEPTH"] = "1"
    assert candidates() == {"app [1].zip"}

    # Marking all must exclude protected, shared-inode and metadata-only
    # entries even in a dry run. The picker starts with nothing marked.
    cloud = home / "Library/Mobile Documents/com~apple~CloudDocs/Downloads"
    cloud.parent.mkdir(parents=True)
    cloud.write_bytes(b"not a directory")
    result = subprocess.run([BINARY, "installer", "-n", "--json"], env=env, capture_output=True)
    partial = json.loads(result.stdout)
    assert result.returncode == 1 and partial["errors"] > 0 and not partial["items"] and partial["bytes"] == 0
    assert b"Installer scan incomplete" in result.stderr
    cloud.unlink()
    expired = subprocess.run([BINARY, "installer", "-n"], env=dict(env, MOLE_TIMEOUT_DISK_VERIFY_SEC="0"),
                             capture_output=True, timeout=5)
    assert expired.returncode == 124 and b"Installer scan timed out" in expired.stderr
    assert b"app [1].zip" not in expired.stdout and b"No installer files" not in expired.stdout
    cloud.mkdir()
    (cloud / "cloud.iso").write_bytes(b"cloud")
    (cloud / "archive.zip").write_bytes((downloads / "app [1].zip").read_bytes())
    (downloads / "plain.deb").write_bytes(b"other platform")
    (downloads / "shared.dmg").write_bytes(b"link")
    os.link(downloads / "shared.dmg", home / "other-name")
    keep = home / ".config/mole/whitelist"
    keep.parent.mkdir(parents=True)
    keep.write_text("~/Downloads/keep.pkg\n")
    (downloads / "keep.pkg").write_bytes(b"protected")
    sparse = downloads / "sparse.iso"
    with sparse.open("wb") as stream:
        stream.truncate(10485760)
    data = json.loads(subprocess.check_output([BINARY, "installer", "-n", "--json"], env=env))
    assert {Path(row["path"]).name: row["review_only"] for row in data["items"]} == {
        "cloud.iso": True, "shared.dmg": True, "keep.pkg": True,
        "app [1].zip": False, "sparse.iso": False,
    }
    interact(home, dict(env, TERM="dumb"), ("installer", "-n"), [])
    interact(home, env, ("installer", "-n"),
             [(b"by number", b" "), (b"1 selected", b"i"), (b"1 selected", b"a"),
              (b"2 selected", b"\n")])
    assert sparse.stat().st_size == 10485760 and (downloads / "keep.pkg").read_bytes() == b"protected"

    # Only the picker abbreviates a Homebrew download. The scan still identifies the original file.
    brew = home / "Library/Caches/Homebrew/downloads"
    brew.mkdir(parents=True)
    hashed = brew / ("a" * 64 + "--Setup.dmg")
    hashed.write_bytes(b"fixture")
    env["MOLE_INSTALLER_SCAN_MAX_DEPTH"] = "2"
    interact(home, env, ("installer", "-n"), [(b'"Setup.dmg"', b" "), (b"| Homebrew", b"q")])
    data = json.loads(subprocess.check_output([BINARY, "installer", "-n", "--json"], env=env))
    assert any(row["path"] == str(hashed) for row in data["items"])


def verify_installers(home, env, trash):
    env = dict(env, TERM="xterm")
    installer = home / "Downloads/Fixture.dmg"
    installer.parent.mkdir()
    installer.write_text("demo")
    select_in_trash(home, env, "installer", confirm=False)
    assert installer.read_text() == "demo"
    second = home / "Library/Downloads/Another.pkg"
    second.parent.mkdir(parents=True)
    second.write_text("pkg")
    yes = (b"Type yes", b"yes\n")
    interact(home, env, ("installer",), [(b"by number", b"A\n"), yes, (b"Type yes", b"\n")])
    assert installer.read_text() == "demo" and second.read_text() == "pkg"

    def replace_before_confirm():
        installer.rename(installer.with_suffix(".old"))
        installer.write_text("swap")
        return b"yes\n"

    def replace_before_selection():
        installer.rename(installer.with_suffix(".before"))
        installer.write_text("demo")
        return b"1\n"

    interact(home, env, ("installer",), [(b"by number", replace_before_selection)], expected=1)
    assert installer.read_text() == "demo" and not (trash / installer.name).exists()
    interact(home, env, ("installer",), [(b"by number", b"1,2\n"),
             (b"Type yes", replace_before_confirm), yes], expected=1)
    assert installer.read_text() == "swap" and not (trash / installer.name).exists()
    assert not second.exists() and (trash / second.name).read_text() == "pkg"
    (trash / second.name).rename(second)
    interact(home, env, ("installer",), [(b"by number", b"1,2,1\n"), yes, yes])
    assert not installer.exists() and (trash / installer.name).read_text() == "swap"
    assert not second.exists() and (trash / second.name).read_text() == "pkg"

    for source in ("Desktop", "Documents", "Downloads/Telegram Desktop", "Library/Application Support/Telegram Desktop"):
        local = home / source / "Local.pkg"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(b"fixture")
        select_in_trash(home, env, "installer")
        assert not local.exists() and (trash / local.name).read_bytes() == b"fixture"
        (trash / local.name).unlink()


def verify(home):
    env = dict(os.environ, HOME=str(home), GIT_CONFIG_GLOBAL=os.devnull)
    subprocess.run(["git", "init", "-q", home], check=True, env=env)

    def cli(*args, ok=True):
        result = subprocess.run([BINARY, *args], env=env, cwd=home, capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=45, text=True)
        assert (result.returncode == 0 if ok else result.returncode in (1, 2)), (args, result)
        return result.stdout

    def history():
        return json.loads(cli("history", "--receipts", "--json"))

    store = home / ".sweep-quarantine"
    nested_target = home / "bin/app/target"
    nested_target.mkdir(parents=True)
    (nested_target.parent / "Cargo.toml").touch()
    (nested_target / "binary").write_bytes(b"test")
    assert json.loads(cli("scan", home, "--json"))["bytes"] == 4
    cli("quarantine", nested_target, "--apply")
    [active] = json.loads(cli("history", "--receipts", "--json"))
    cli("restore", active["receipt"], "--apply")
    assert (nested_target / "binary").read_bytes() == b"test"
    moves = json.loads(cli("history", "--json"))["sessions"]
    assert [row["command"] for row in moves] == ["restore", "quarantine"]
    assert all(row["items"] == 1 and row["actions"]["removed"] == 0 for row in moves)
    audit = home / "Library/Logs/sweep/operations.log"
    assert b"target" not in audit.read_bytes() and b"bin/app" not in audit.read_bytes()
    for parent in [".claude/skills", ".Codex/Sessions", ".gemini/tmp", ".grok/sessions",
                   "Library/Application Support/Codex", "Library/Logs/com.openai.codex", ".claude/worktrees"]:
        output = home / "dev" / parent / "tool/.astro"
        output.mkdir(parents=True)
        (output.parent / "package.json").touch()
        (output / "unit").write_bytes(b"fixture")
        if parent != ".claude/worktrees":
            cli("quarantine", output, "--apply", ok=False)
            assert (output / "unit").exists()
    assert [row["path"] for row in json.loads(cli("purge", "-n", "--json"))["items"]] == [str(output)]
    for folder, marker in [(".zig-cache", "build.zig"), ("zig-out", "build.zig"),
                           (".svelte-kit", "package.json"), (".astro", "package.json"),
                           (".output", "package.json")]:
        generated = home / "dev" / ("project-" + folder.strip(".")) / folder
        generated.mkdir(parents=True)
        payload = generated / "unit"
        payload.write_bytes(b"fixture")
        cli("quarantine", generated, "--apply", ok=False)
        (generated.parent / marker).touch()
        if folder == ".output":
            cli("quarantine", generated, "--apply", ok=False)
            (generated / "nitro.json").write_text("{}")
        cli("quarantine", generated, "--apply")
        assert not generated.exists()
        [receipt] = history()
        cli("restore", receipt["receipt"], "--apply")
        assert payload.read_bytes() == b"fixture"
    store.rename(home / "previous-receipts")
    project = home / 'Rust "one"'
    target = project / "target"
    target.mkdir(parents=True)
    data = target / "release.bin"
    data.write_bytes(b"fixture")
    before = target.stat().st_ino
    assert history() == [] and not store.exists()

    def blocked(path):
        cli("quarantine", path, "--apply", ok=False)
        assert data.read_bytes() == b"fixture" and target.stat().st_ino == before

    blocked(target)  # No project marker
    (project / "Cargo.toml").touch()
    alias = home / "alias"
    alias.symlink_to(project)
    blocked(alias / "target")
    blocked(project)
    blocked("target")
    for guard in (".git", "wallet-keypair.json", "PACKAGE.JSON"):
        (target / guard).touch()
        blocked(target)
        (target / guard).unlink()
    for ancestor in (".Git", ".SWEEP-QUARANTINE", "dist", "BUILD"):
        nested = project / ancestor / "nested" / ".next"
        nested.mkdir(parents=True)
        (nested.parent / "package.json").touch()
        blocked(nested)
        assert nested.is_dir()
    with data.open("rb"):
        blocked(target)
    assert "Would quarantine" in cli("quarantine", target)
    assert not store.exists() and data.read_bytes() == b"fixture"
    store.symlink_to(home)
    blocked(target)
    store.unlink()

    cli("quarantine", target, "--apply")
    assert not target.exists() and (store.stat().st_mode & 0o777) == 0o700
    [entry] = history()
    receipt = Path(entry["receipt"])
    assert receipt.parent == store and entry["path"] == str(target)
    payload = receipt / "data"
    assert payload.stat().st_ino == before and (payload / data.name).read_bytes() == b"fixture"
    assert "Would move" in cli("restore", receipt)
    assert not target.exists()

    metadata = receipt / "origin.json"
    original = metadata.read_bytes()
    altered = json.loads(original)
    altered["path"] = str(project / ".next")
    metadata.write_text(json.dumps(altered))
    cli("history", "--receipts", "--json", ok=False)
    cli("restore", receipt, "--apply", ok=False)
    assert payload.is_dir() and not (project / ".next").exists()
    metadata.write_bytes(original)

    # Even an empty directory may be a fresh build. Never replace it.
    target.mkdir()
    cli("restore", receipt, "--apply", ok=False)
    assert target.is_dir() and payload.is_dir()
    target.rmdir()
    target.symlink_to(home)
    cli("restore", receipt, "--apply", ok=False)
    assert target.is_symlink() and payload.is_dir()
    target.unlink()
    moved = home / "moved"
    project.rename(moved)
    project.mkdir()
    cli("restore", receipt, "--apply", ok=False)
    assert payload.is_dir() and not target.exists()
    project.rmdir()
    moved.rename(project)

    substitute = receipt / "other"
    payload.rename(substitute)
    payload.mkdir()
    cli("restore", receipt, "--apply", ok=False)
    assert not target.exists()
    payload.rmdir()
    substitute.rename(payload)
    cli("restore", receipt, "--apply")
    assert target.stat().st_ino == before and data.read_bytes() == b"fixture"
    assert history() == []
    cli("restore", receipt, "--apply", ok=False)

    # The Mole-compatible path must never widen a broken configuration or
    # let --yes override a preview, a protected descendant or an open file.
    config = home / ".config/mole"
    config.mkdir(parents=True)
    paths = config / "purge_paths"
    paths.write_text(f"# custom scope\n~/{project.name}\n")
    assert json.loads(cli("purge", "--paths", "--json")) == [str(project)]
    for args in (["-n", "--yes"], ["--yes", "--dry-run", "--debug"]):
        cli("purge", *args)
        assert target.stat().st_ino == before and not history()
    cli("quarantine", target, "-n", "--apply", ok=False)
    assert "No items selected" in cli("purge", "--yes")
    old = time.time() - 8 * 86400
    (target / ".DS_Store").write_bytes(b"view")
    os.utime(target, (old, old))
    assert "1 recent" in cli("purge", "--yes")  # recent descendant
    os.utime(data, (old, old))
    env["MOLE_DRY_RUN"] = "1"
    cli("purge", "--yes")
    del env["MOLE_DRY_RUN"]
    assert target.exists() and not history()
    agents = home / "Library/LaunchAgents"
    agents.mkdir(parents=True)
    agent = agents / "fixture.plist"
    unrelated = {"Label": "org.fixture", "ProgramArguments": ["/usr/bin/true"], "RunAtLoad": True}
    for contents in (b"malformed", plistlib.dumps(dict(unrelated, WorkingDirectory=str(project))),
                     plistlib.dumps(dict(unrelated, ProgramArguments=[str(data)]))):
        agent.write_bytes(contents)
        cli("purge", "--yes", ok=False)
        assert target.exists() and not history()
    agent.unlink()
    agent.symlink_to(data)
    cli("purge", "--yes", ok=False)
    assert target.exists() and not history()
    agent.unlink()
    if sys.platform == "darwin":
        agent.write_bytes(plistlib.dumps(dict(unrelated, WorkingDirectory=str(project)), fmt=plistlib.FMT_BINARY))
        cli("purge", "--yes", ok=False)
        assert target.exists() and not history()
    agent.write_bytes(plistlib.dumps(unrelated, fmt=plistlib.FMT_BINARY if sys.platform == "darwin" else plistlib.FMT_XML))
    whitelist = config / "whitelist"
    whitelist.write_text(f"{data}\n")
    assert "1 protected" in cli("purge", "--yes")
    assert target.exists() and not history()
    blocked(target)
    whitelist.unlink()
    paths.rename(config / "saved")
    paths.symlink_to(config / "saved")
    cli("purge", "--yes", ok=False)
    assert target.exists() and not history()
    paths.unlink()
    (config / "saved").rename(paths)
    imported = paths.read_bytes()
    prompt = b"q to cancel"
    interact(home, env, ("purge", "--paths"), [(prompt, b"~/bin\n"), (prompt, b"s\n")])
    assert json.loads(cli("purge", "--paths", "--json")) == [str(home / "bin")]
    interact(home, env, ("purge", "--paths"), [(prompt, b"-1\n"), (prompt, b"q\n")])
    assert json.loads(cli("purge", "--paths", "--json")) == [str(home / "bin")]
    assert paths.read_bytes() == imported
    (home / ".config/sweep/purge_paths").unlink()
    with data.open("rb"):
        assert "Purge incomplete" in cli("purge", "--yes", ok=False)
        assert target.exists() and not history()
    # A recent sibling should not make a successful batch fail. Finder
    # metadata alone should not block an otherwise inactive artifact.
    sibling = project / "other/target"
    sibling.mkdir(parents=True)
    (sibling.parent / "Cargo.toml").touch()
    assert str(sibling) not in {row["path"] for row in json.loads(cli("purge", "-n", "--json"))["items"]}
    env["MOLE_PURGE_INCLUDE_EMPTY"] = "1"
    assert str(sibling) in {row["path"] for row in json.loads(cli("purge", "-n", "--json"))["items"]}
    del env["MOLE_PURGE_INCLUDE_EMPTY"]
    (sibling / "fresh").write_bytes(b"recent")
    summary = cli("purge", "--yes")
    assert "Purge complete" in summary and "Quarantined: 1" in summary and "1 recent" in summary
    assert (sibling / "fresh").read_bytes() == b"recent"
    [entry] = json.loads(cli("history", "--receipts", "--json", "--limit", "1"))
    assert not target.exists() and entry["path"] == str(target)
    cli("restore", entry["receipt"], "--apply")
    assert target.stat().st_ino == before and data.read_bytes() == b"fixture"

    subprocess.run(["git", "-C", home, "add", "-f", "--", data], env=env, check=True)
    blocked(target)
    cache = home / ".cache/pip"
    cache.mkdir(parents=True)
    (cache / "index").write_text("cached")
    second = home / ".cache/ruff"
    second.mkdir()
    (second / "index").write_text("second")
    interact(home, dict(env, TERM="xterm-256color"), (), [
        (b"Q Quit", b"1\n"), (b"comma-separated", b"1,2\n"), (b"Type yes", b"no\n")])
    assert cache.is_dir() and second.is_dir() and not history()
    cli("quarantine", cache, "--apply")
    [entry] = history()
    cli("restore", entry["receipt"], "--apply")
    assert (cache / "index").read_text() == "cached" and history() == []

    # kubectl caches share their parent with credential plugins.
    http = home / ".kube/cache/http"
    http.mkdir(parents=True)
    (http / "index").write_bytes(b"cache")
    token = http.parent / "oidc-login/token"
    token.parent.mkdir()
    token.write_bytes(b"keep")
    cli("quarantine", http, "--apply")
    [entry] = history()
    assert not http.exists() and token.read_bytes() == b"keep"
    cli("restore", entry["receipt"], "--apply")
    assert (http / "index").read_bytes() == b"cache" and token.read_bytes() == b"keep"

    # Keep certificate stores in place through a real cache quarantine and restore.
    sonar = home / ".sonar"
    (sonar / "cache").mkdir(parents=True)
    (sonar / "cache/download").write_bytes(b"fixture")
    (sonar / "ssl").mkdir()
    store = sonar / "ssl/keystore"
    store.write_bytes(b"private")
    cli("quarantine", sonar / "cache", "--apply")
    [entry] = history()
    assert not (sonar / "cache").exists() and store.read_bytes() == b"private"
    cli("restore", entry["receipt"], "--apply")
    assert (sonar / "cache/download").read_bytes() == b"fixture" and store.read_bytes() == b"private"

    # Only hand off to a private fixture Trash, never a user's system Trash.
    trash = home / ".Trash"
    trash.mkdir(mode=0o700)
    cli("quarantine", cache, "--apply")
    [entry] = history()
    receipt = Path(entry["receipt"])
    if sys.platform == "darwin":
        assert "Would move" in cli("trash", receipt)
        assert not list(trash.iterdir())
        dest = trash / f"Sweep-{receipt.name}-pip"
        dest.mkdir()
        cli("trash", receipt, "--apply", ok=False)
        dest.rmdir()
        cli("trash", receipt, "--apply")
        assert (dest / "index").read_text() == "cached" and history() == []
        verify_installers(home, env, trash)
        app = home / "Applications/Fixture.app"
        (app / "Contents").mkdir(parents=True)
        (app / "Contents/Info.plist").write_text("<plist><dict><key>CFBundleIdentifier</key><string>org.sweep.fixture</string></dict></plist>")
        select_in_trash(home, env, "uninstall", app)
        assert not app.exists() and (trash / app.name / "Contents/Info.plist").is_file()
    else:
        cli("trash", receipt, "--apply", ok=False)
        assert not list(trash.iterdir()) and history() == [entry]


def verify_permanent_purge(home, binary, reversible=False):
    env = dict(HOME=str(home), PATH=os.environ["PATH"], GIT_CONFIG_GLOBAL=os.devnull)
    project = home / "dev/client"
    target = project / "target"
    target.mkdir(parents=True)
    (project / "Cargo.toml").touch()
    trash = home / ".Trash"
    trash.mkdir()
    subprocess.run(["git", "init", "-q", project], env=env, check=True)
    data = target / "build" / "artifact"
    data.parent.mkdir()
    data.write_bytes(b"fixture")
    old = time.time() - 9 * 86400
    for entry in (data, data.parent, target):
        os.utime(entry, (old, old))

    def run(*args, expected=0):
        flags = ["--permanent"] if binary == BINARY else []
        result = subprocess.run([binary, "purge", *flags, *args], env=env, cwd=home,
                                stdin=subprocess.DEVNULL, timeout=45, capture_output=True)
        assert result.returncode == expected, result
        return result.stdout

    if not reversible and binary == BINARY:
        run(expected=2)
    elif not reversible:
        run("--yes", "--json", expected=2)
        run("--yes", str(project), expected=2)
        run("--yes", "--paths", expected=2)
        assert data.read_bytes() == b"fixture"
    if not reversible:
        run("--yes", expected=1)  # Not ignored by Git.
    (project / ".gitignore").write_text("/target/\n")
    if (reversible and binary == BINARY) or (not reversible and binary != BINARY):
        # --yes still offers selection on a terminal. Refuse an invisible
        # prompt even when the candidate would pass unattended removal.
        args = ["purge", "--yes"]
        interact(home, dict(env, TERM="xterm"), args, [(b"X skip project", b"q")], binary=binary)
        action = b"to private quarantine?" if reversible else b"without a restore copy?"
        interact(home, dict(env, TERM="dumb"), args, [(b"by number", b"1\n"), (action, b"no\n")],
                 binary=binary)
        master, slave = pty.openpty()
        try:
            result = subprocess.run([binary, *args], env=env, cwd=home, stdin=slave,
                                    capture_output=True, timeout=10)
            assert result.returncode == 1 and b"cannot safely prompt" in result.stderr, result
        finally:
            os.close(slave)
            os.close(master)
        assert data.read_bytes() == b"fixture" and not list(trash.iterdir())
        assert not (home / ".sweep-quarantine").exists()
    if binary != BINARY and not reversible:
        # A server can close its source and still need lazily loaded assets.
        # This process names the path without opening it or entering the tree.
        proc = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.buffer.read(1)",
                                 "--entry=" + str(data)], stdin=subprocess.PIPE, cwd=home, env=env)
        try:
            run("--yes", expected=1)
            assert proc.poll() is None and data.read_bytes() == b"fixture" and not list(trash.iterdir())
        finally:
            proc.communicate(input=b"q", timeout=5)
    if binary == BINARY:
        # A relative entry point leaves no project path in argv. A sibling
        # cwd still belongs to the project even outside the build output.
        source = project / "src"
        source.mkdir()
        with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.buffer.read(1)"],
                              stdin=subprocess.PIPE, cwd=source, env=env) as worker:
            try:
                run("--yes", expected=1)
                interact(home, dict(env, TERM="dumb"), ["purge"],
                         [(b"by number", b"1\n"), (b"Type yes", b"yes\n"),
                          (b"project runtime active", b"")], expected=1, binary=binary)
                assert worker.poll() is None and data.read_bytes() == b"fixture" and not list(trash.iterdir())
            finally:
                worker.communicate(input=b"q", timeout=5)
    if reversible:
        # Even a wrapper overriding argv[0] must not turn a direct invocation
        # of sweep into a permanent purge.
        result = subprocess.check_output([binary, "purge", "--yes"], executable=BINARY, env=env, cwd=home,
                                         stdin=subprocess.DEVNULL)
        assert b"Quarantined: 1" in result and not target.exists(), result
        receipt, = json.loads(subprocess.check_output([BINARY, "history", "--receipts", "--json"], env=env))
        subprocess.check_output([BINARY, "restore", receipt["receipt"], "--apply"], env=env, cwd=home)
        assert data.read_bytes() == b"fixture"
        return
    run("--yes", "-n")
    if binary != BINARY:
        rules = home / ".config/mole/whitelist"
        rules.parent.mkdir(parents=True, exist_ok=True)
        rules.write_text("~/dev/client/target/build/artifact\n")
        preview = json.loads(run("-n", "--json"))
        assert preview["items"] == [] and preview["bytes"] == 0
        assert b"1 protected" in run("--yes")
        rules.write_text("~/dev/client/target\n")
        target.chmod(0)
        try:
            assert json.loads(run("-n", "--json"))["items"] == []
        finally:
            target.chmod(0o700)
        rules.unlink()
        os.utime(data, None)
        assert b"1 recent" in run("--yes")
        os.utime(data, (old, old))
        run("--yes", "--json", expected=2)
        assert data.read_bytes() == b"fixture" and not list(trash.iterdir())
    env["MOLE_DRY_RUN"] = "1"
    run("--yes")
    del env["MOLE_DRY_RUN"]
    sibling = home / "sibling"
    os.link(data, sibling)
    run("--yes", expected=1)
    assert data.read_bytes() == sibling.read_bytes() and not list(trash.iterdir())
    sibling.unlink()
    assert b"Permanently removed" in run("--yes")
    assert not target.exists() and not list(trash.iterdir())
    audit = json.loads(subprocess.check_output([BINARY, "history", "--json"], env=env))
    assert Path(audit["logs"]["operations"]).is_file()
    entry, = audit["sessions"]
    assert entry["command"] == "purge" and entry["actions"]["removed"] == 1
    assert entry["size"] == "7B" and entry["items"] == 1
    assert not (home / ".sweep-quarantine").exists() and (project / "Cargo.toml").exists()

    if binary != BINARY and binary.name == "mo":
        # Identical ignored output in agent storage must survive the alias.
        (project / ".gitignore").write_text(".output/\n")
        private = project / ".claude/skills/tool"
        for root in (project, private):
            out = root / ".output"
            out.mkdir(parents=True)
            (root / "package.json").write_text("{}")
            (out / "nitro.json").write_text("{}")
            for item in (out / "nitro.json", out):
                os.utime(item, (old, old))
        assert b"Permanently removed" in run("--yes")
        assert not (project / ".output").exists()
        assert (private / ".output/nitro.json").read_text() == "{}"


def verify_home_trash(home):
    binary = BINARY.parent / ".blood/compat/mo"
    env = dict(HOME=str(home), TERM="dumb", PATH="/usr/bin:/bin", MOLE_TEST_NO_AUTH="1")
    trash = home / ".Trash"
    trash.mkdir(mode=0o700)
    folder = trash / "old"
    folder.mkdir()
    data = folder / "data"
    data.write_bytes(b"fixture")
    keep = trash / ("a" * 32)
    keep.mkdir()
    outside = home / "outside"
    outside.write_bytes(b"keep")
    (trash / "link").symlink_to(outside)
    model = "com.apple.e5rt.e5bundlecache"
    (trash / model).mkdir()
    (trash / "protected" / model).mkdir(parents=True)
    prompts = [(b"Type review", b"review\n")]
    def run(reply, expected=0):
        interact(home, env, ["clean"], prompts + [(b"Type empty 1", reply)], expected, binary)

    subprocess.run([binary, "clean"], env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True)
    subprocess.run([binary, "clean", "-n"], env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True)
    preview = json.loads(subprocess.check_output([binary, "clean", "-n", "--json"], env=env))
    assert [row["path"] for row in preview["items"]] == [str(folder)]
    run(b"yes\n")
    assert data.read_bytes() == b"fixture"
    rules = home / ".config/mole/whitelist"

    def protect():
        rules.write_text("~/.Trash/old/data\n")
        return b"empty 1\n"

    run(protect, 1)
    assert data.read_bytes() == b"fixture"
    rules.unlink()
    with data.open("rb"):
        run(b"empty 1\n", 1)
    assert data.read_bytes() == b"fixture"
    def replace():
        folder.rename(home / "original")
        folder.mkdir()
        data.write_bytes(b"replacement")
        return b"empty 1\n"

    run(replace, 1)
    assert data.read_bytes() == b"replacement" and (home / "original/data").read_bytes() == b"fixture"
    run(b"empty 1\n")
    assert (trash / model).is_dir() and (trash / "protected" / model).is_dir()
    assert not folder.exists() and keep.is_dir() and (trash / "link").is_symlink()
    assert outside.read_bytes() == b"keep"


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        verify_home_trash(Path(tmp).resolve())
    for name in (BINARY, "mo"):
        with tempfile.TemporaryDirectory() as tmp:
            verify_permanent_purge(Path(tmp).resolve(), name, reversible=True)
    for executable in (BINARY, BINARY.parent / ".blood/compat/mo", BINARY.parent / ".blood/compat/mole"):
        with tempfile.TemporaryDirectory() as tmp:
            verify_permanent_purge(Path(tmp).resolve(), executable)
    with tempfile.TemporaryDirectory() as tmp:
        verify_simulator_labels(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        verify_analyzer_trash(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        verify_project_picker(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        verify_installer_index(Path(tmp).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
    print("Preview, safeguards, private quarantine, history, atomic restore and cache round-trip passed")
