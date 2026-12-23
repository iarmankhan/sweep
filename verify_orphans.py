"""Saved state is a review hint only, including when a bundle appears absent."""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import time

from verify import BIN, put, snapshot


def check(home):
    states = home / "Library/Saved Application State"
    old = time.time() - 31 * 86400
    for ident in ["org.sweepfixture.absent", "org.present.app", "org.present.helper",
                  "com.apple.dock", "com.credentials.1password", "net.active.editor",
                  "io.agent.helper", "io.protected.editor", "org.link.app"]:
        folder = states / f"{ident}.savedState"
        leaf = folder / "nested/state"
        put(leaf, b"unsaved")
        if ident == "org.link.app":
            (folder / "link").symlink_to(home)
        for path in [leaf, leaf.parent, folder]:
            os.utime(path, (old, old))
    recent = time.time() - 15 * 86400
    os.utime(states / "net.active.editor.savedState/nested/state", (recent, recent))
    put(home / "Applications/Tools/Installed.app/Contents/Info.plist",
        plistlib.dumps({"CFBundleIdentifier": "org.Present.app"}))
    put(home / "Library/LaunchAgents/io.agent.helper.plist")
    put(home / ".config/mole/whitelist",
        b"~/Library/Saved Application State/io.protected.editor.savedState\n")
    (home / ".config/mole/whitelist").chmod(0o600)
    env = {"HOME": str(home), "MO_NO_OPLOG": "1"}
    before = snapshot(home)
    args = [BIN, "clean", "-n", "--json"]
    report = json.loads(subprocess.check_output(args, env=env))
    assert report["review_only"] == [str(states / "org.sweepfixture.absent.savedState")], report
    assert not report["items"] and report["bytes"] == 0 and snapshot(home) == before
    preview = subprocess.check_output([BIN, "optimize", "-n"], env=env)
    assert b"org.sweepfixture.absent.savedState" in preview and b"org.present.app" not in preview
    assert b"unsaved work" in preview and snapshot(home) == before
    put(home / ".config/mole/whitelist_optimize", b"saved_state_cleanup\n")
    (home / ".config/mole/whitelist_optimize").chmod(0o600)
    assert b"org.sweepfixture.absent.savedState" not in subprocess.check_output([BIN, "optimize", "-n"], env=env)
    put(home / "Applications/Unreadable.app/Contents/Info.plist", b"broken")
    assert not json.loads(subprocess.check_output(args, env=env))["review_only"]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp).resolve())
    print("Saved-state age, ownership, exclusions and read-only review passed")
