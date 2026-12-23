"""Slim is opt-in. Never use an installed app as a fixture."""
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

from verify import BIN, slim, snapshot
from verify_quarantine import interact


def verify_seals(home, env, app):
    # Plain resources must stay intact even if their own nested bundle
    # designates the same file as its main executable.
    clone = home / "Seals.app"
    shutil.copytree(app, clone, symlinks=True)
    contents = clone / "Contents"
    main = contents / "MacOS/app"
    nested = contents / "PlugIns/Test.bundle/Contents"
    (nested / "MacOS").mkdir(parents=True)
    (nested / "_CodeSignature").mkdir()
    (nested / "_CodeSignature/CodeResources").write_bytes(plistlib.dumps({"files2": {}}))
    (nested / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "nested"}))
    (contents / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "app"}))
    helper = contents / "MacOS/A & B"
    for target in (helper, contents / "MacOS/plain", contents / "MacOS/unlisted", nested / "MacOS/nested"):
        shutil.copyfile(main, target)
    # Cross the seal cache limit. A refreshed outer seal must still
    # exclude the original nested executable while admitting its siblings.
    siblings = set()
    for i in range(5):
        sibling = nested.parent.parent / f"Tool{i}.bundle/Contents"
        shutil.copytree(nested, sibling)
        siblings.add(sibling / "MacOS/nested")
    resources = contents / "_CodeSignature/CodeResources"
    resources.parent.mkdir()
    files = {"MacOS/A & B": {"cdhash": bytes(20)}, "MacOS/plain": {"hash2": bytes(32)},
             "PlugIns/Test.bundle/Contents/MacOS/nested": {"hash2": bytes(32)}}
    for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
        resources.write_bytes(plistlib.dumps({"files2": files}, fmt=fmt))
        before = snapshot(clone)
        result = json.loads(subprocess.check_output([BIN, "slim", "-n", clone, "--json"], env=env))
        expected = {main, helper, *siblings} if sys.platform == "darwin" else set()
        assert {Path(row["path"]) for row in result["items"]} == expected, result
        assert result["bytes"] == len(expected) * 1024 and snapshot(clone) == before
    resources.write_bytes(b"malformed")
    result = json.loads(subprocess.check_output([BIN, "slim", "-n", clone, "--json"], env=env))
    assert not result["items"] and result["bytes"] == 0


def verify_selection(home, env, app):
    subprocess.run(["git", "init", "-q", home], env=env, check=True)
    apps = app.parent
    other = apps / "Other.app"
    shutil.copytree(app, other, symlinks=True)
    (other / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "org.fixture.other"}))
    before = snapshot(apps)
    plain = dict(env, TERM="dumb")
    # Reject the entire list before confirmation if any number is invalid.
    interact(home, plain, ["slim", apps], [(b"by number", b"1,3\n")], expected=2, binary=BIN)
    interact(home, plain, ["slim", apps], [
        (b"by number", b"1,2,1\n"), (b"Type yes", b"no\n")
    ], binary=BIN)
    def protect_second():
        rules = home / ".config/sweep/whitelist"
        rules.write_text("~/Applications/Universal.app/*\n")
        return b"1,2\n"

    interact(home, plain, ["slim", apps], [
        (b"by number", protect_second), (b"Nothing changed", b"")
    ], expected=1, binary=BIN)
    (home / ".config/sweep/whitelist").unlink()
    # A same-name, same-identifier replacement must invalidate the review.
    replacement = home / "replacement"
    shutil.copytree(app, replacement, symlinks=True)

    def replace_before_consent():
        app.rename(home / "reviewed")
        replacement.rename(app)
        return b"yes\n"

    interact(home, plain, ["slim", app], [
        (b"by number", b"1\n"), (b"Type yes", replace_before_consent),
        (b"app protected or changed", b"")
    ], expected=1, binary=BIN)
    app.rename(replacement)
    (home / "reviewed").rename(app)
    # Even explicit consent cannot authorize swapping an unsigned bundle.
    interact(home, dict(env, TERM="xterm"), ["slim", apps], [
        (b"Select apps to slim", b"a"), (b"2 selected", b"\r"),
        (b"Type yes", b"yes\n"), (b"stopped after 0 of 2", b"")
    ], expected=1, binary=BIN)
    assert snapshot(apps) == before and not list((home / ".Trash").iterdir())


def verify(home):
    env = dict(os.environ, HOME=str(home), MOLE_DRY_RUN="0")
    apps = home / "Applications"
    app = apps / "Universal.app"
    (home / ".Trash").mkdir(mode=0o700)
    with patch.dict(os.environ, HOME=str(home)):
        slim(apps)
    verify_seals(home, env, app)
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "org.fixture.slim"}))
    before = snapshot(apps)
    command = [BIN, "slim", app]
    result = subprocess.check_output(command, input=b"1\nyes\n", env=env)
    assert b"Preview only" in result and snapshot(apps) == before
    for scope in ("mole", "sweep"):
        rules = home / ".config" / scope / "whitelist"
        rules.parent.mkdir(parents=True)
        rules.write_text("~/Applications/Universal.app/*\n")
        rules.chmod(0o600)
        for path in (apps, app):
            info = json.loads(subprocess.check_output([BIN, "slim", "-n", path, "--json"], env=env))
            assert not info["items"] and info["bytes"] == 0
        rules.unlink()
        rules.symlink_to(app / "Contents/Info.plist")
        assert subprocess.run(command + ["-n"], env=env, capture_output=True).returncode
        rules.unlink()
    assert snapshot(apps) == before and not list((home / ".Trash").iterdir())
    if sys.platform == "darwin":
        verify_selection(home, env, app)


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
    print("Slim protection rules, noninteractive preview and application integrity passed")
