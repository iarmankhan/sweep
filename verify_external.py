"""Read-only external cleanup on a synthetic mount tree."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from verify import BIN, put, snapshot
from verify_quarantine import interact


def check_external(home):
    root = home / "Volumes"
    disk = root / "USB Drive"
    link = home / "ext-link"
    root.mkdir()
    link.symlink_to(root)
    env = dict(HOME=str(home), MOLE_TEST_NO_AUTH="1", MOLE_EXTERNAL_VOLUMES_ROOT=str(link))
    target = link / disk.name
    stage = ".TemporaryItems"
    ds = "docs/.DS_Store"
    apple = "docs/._photo"
    put(disk / stage / "folder/staged", b"123")
    put(disk / ds, b"abcd")
    put(disk / apple, b"xy")
    for folder in [".Trashes", ".Spotlight-V100", ".fseventsd",
                   ".DocumentRevisions-V100", ".AppInstallationStaging"]:
        put(disk / folder / ds, b"keep")
        put(disk / folder / apple, b"keep")
    (disk / "docs/link").symlink_to(home)
    (root / "alias").symlink_to(disk)

    def preview(expected):
        before = snapshot(home)
        report = json.loads(subprocess.check_output(
            [BIN, "clean", "--external", target, "--dry-run", "--json"], env=env))
        assert not report["errors"] and report["bytes"] == sum(expected.values()), report
        assert report["files"] == len(expected), report  # One staged file plus selected metadata.
        assert {Path(i["path"]).relative_to(target).as_posix(): i["bytes"]
                for i in report["items"]} == expected, report
        assert snapshot(home) == before

    preview({stage: 3})
    blocked = disk / stage / "folder"
    blocked.chmod(0)
    try:
        if not os.access(blocked, os.R_OK):
            partial = subprocess.run([BIN, "clean", "--external", target, "-n", "--json"],
                                     env=env, capture_output=True)
            data = json.loads(partial.stdout)
            assert partial.returncode and data["errors"] and not data["items"]
    finally:
        blocked.chmod(0o700)
    rules = home / ".config/mole/whitelist"
    put(rules, b"# mole_whitelist_format=2\nFINDER_METADATA\n")
    rules.chmod(0o600)
    preview({stage: 3, ds: 4})
    rules.write_text("# mole_whitelist_format=2\nDS_STORE\n")
    preview({stage: 3, apple: 2})
    # Finder can leave zero-byte metadata. Keep it selectable, and never
    # inventory previously quarantined data as another cleanup candidate.
    put(disk / "docs/._empty")
    put(disk / ".sweep-quarantine/old/data/._keep", b"private")
    preview({stage: 3, apple: 2, "docs/._empty": 0})
    before = snapshot(home)
    # A fixture override cannot authorize writes, even in a terminal.
    interact(home, env, ("clean", "--external", target), [])
    for args in [[home], [link], [link / "alias"], [target / "docs"], [target, "--yes"],
                 [target, "--apply"]]:
        result = subprocess.run([BIN, "clean", "--external", *args], env=env, capture_output=True)
        assert result.returncode != 0, args
    assert snapshot(home) == before


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check_external(Path(tmp).resolve())
    print("External volume preview, metadata policy and volume boundaries passed")
