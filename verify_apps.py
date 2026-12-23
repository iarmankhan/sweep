"""Read-only app inventory and data preview in a synthetic HOME."""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile

BIN = Path(__file__).resolve().with_name("sweep")


def verify(home):
    env = dict(os.environ, HOME=str(home), HOMEBREW_PREFIX=str(home / "brew"))
    apps = home / "Applications"
    app = apps / "Fixture.app"
    sibling = apps / "Fixture Beta.app"
    data = home / "Library"
    for folder, name, ident, fmt in [
        (app, "Fixture & Co", "org.demo.fixture", plistlib.FMT_XML),
        (sibling, "Fíxture Beta", "org.demo.fixture.beta", plistlib.FMT_BINARY),
    ]:
        contents = folder / "Contents"
        contents.mkdir(parents=True)
        (contents / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": ident,
            "CFBundleDisplayName": name,
            "CFBundleName": "Ignored",
            "Helper": {"CFBundleIdentifier": "org.invalid.nested"},
        }, fmt=fmt))

    link = home / "brew/Caskroom/fixture-stable/1.1/Fixture.app"
    link.parent.mkdir(parents=True)
    link.symlink_to(app)
    cache = data / "Caches/org.demo.fixture"
    prefs = data / "Preferences/org.demo.fixture.plist"
    support = data / "Application Support/Fixture & Co"
    for folder in (cache, prefs.parent, support, data / "Containers", data / "Caches/org.demo.fixture.beta"):
        folder.mkdir(parents=True)
    prefs.write_bytes(b"fixture")
    (data / "Containers/org.demo.fixture").symlink_to(support)
    (apps / "Alias.app").symlink_to(app)

    def invoke(*args):
        return json.loads(subprocess.check_output([BIN, "uninstall", *args], env=env, timeout=10))

    # Explicit fixture paths keep discovery away from the system Applications folder.
    before = {p: p.lstat().st_mtime_ns for p in home.rglob("*")}
    [row] = invoke("--list", app)
    assert row["name"] == "Fixture & Co" and row["bundle_id"] == "org.demo.fixture", row
    assert row["source"] == "Homebrew" and row["uninstall_name"] == "fixture-stable", row
    [other] = invoke("--list", sibling)
    assert other["name"] == "Fíxture Beta" and other["bundle_id"] == "org.demo.fixture.beta", other
    [kept] = invoke("-n", app, "--json", "--keep-data")
    assert kept["disposable"] == [str(cache)] and not kept["personal"], kept
    [full] = invoke(app, "--with-data", "--dry-run", "--json")
    assert full["disposable"] == [str(cache)] and set(full["personal"]) == {str(prefs), str(support)}, full
    assert before == {p: p.lstat().st_mtime_ns for p in home.rglob("*")}
    assert prefs.read_bytes() == b"fixture" and (data / "Containers/org.demo.fixture").is_symlink()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
    print("XML and binary app metadata, cask identity, protected data and preview checks passed")
