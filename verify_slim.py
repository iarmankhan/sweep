"""Slim is opt-in. Never use an installed app as a fixture."""
import json
import os
from pathlib import Path
import plistlib
import pty
import select
import subprocess
import sys
import tempfile
from unittest.mock import patch

from verify import BIN, slim, snapshot


def reject_unsigned(home, env, app):
    # This application has only synthetic Mach-O headers. Full verification
    # must refuse it, even when the operator explicitly requests a swap.
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([BIN, "slim", app], env=env, cwd=home, stdin=slave, stdout=slave,
                              stderr=slave) as proc:
            try:
                output = b""
                for prompt, response in [(b"by number", b"1\n"), (b"Type yes", b"yes\n")]:
                    while prompt not in output:
                        assert select.select([master], [], [], 30)[0], output
                        output += os.read(master, 8192)
                    os.write(master, response)
                assert proc.wait(timeout=45) == 1, output
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(slave)
        os.close(master)


def verify(home):
    env = dict(os.environ, HOME=str(home), MOLE_DRY_RUN="0")
    apps = home / "Applications"
    app = apps / "Universal.app"
    (home / ".Trash").mkdir(mode=0o700)
    with patch.dict(os.environ, HOME=str(home)):
        slim(apps)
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
    if sys.platform == "darwin":
        reject_unsigned(home, env, app)
    assert snapshot(apps) == before and not list((home / ".Trash").iterdir())


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
    print("Slim protection rules, noninteractive preview and application integrity passed")
