"""App inventory, preview and Finder Trash checks in a synthetic HOME."""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

from verify_quarantine import interact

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
            "CFBundleExecutable": "Electron" if folder == app else "BetaRuntime",
            "CFBundleName": "Ignored",
            "Helper": {"CFBundleIdentifier": "org.invalid.nested"},
        }, fmt=fmt))

    link = home / "brew/Caskroom/fixture-stable/1.1/Fixture.app"
    link.parent.mkdir(parents=True)
    link.symlink_to(app)
    invalid = home / "brew/Caskroom/--unsafe/1.1" / sibling.name
    invalid.parent.mkdir(parents=True)
    invalid.symlink_to(sibling)
    cache = data / "Caches/org.demo.fixture"
    prefs = data / "Preferences/org.demo.fixture.plist"
    support = data / "Application Support/Fixture & Co"
    for folder in (cache, prefs.parent, support, data / "Containers", data / "Caches/org.demo.fixture.beta"):
        folder.mkdir(parents=True)
    prefs.write_bytes(b"fixture")
    review = [
        data / "Preferences/ByHost/org.demo.fixture.08AB.plist",
        data / "Preferences/Fixture&Co",
        data / "Preferences/Fixture_&_Co",
        data / "HTTPStorages/org.demo.fixture.binarycookies",
        data / "Application Support/org.demo.fixture.stable",
        data / "Group Containers/group.org.demo.fixture",
        data / "Containers/org.demo.fixture.share",
        data / "Caches/org.demo.fixture.ShipIt",
        data / "Caches/com.crashlytics.data/org.demo.fixture",
        data / "Services/Fixture & Co.workflow",
        data / "QuickLook/Fixture & Co.qlgenerator",
        data / "Audio/Plug-Ins/VST3/Fixture & Co.vst3",
        data / "Frameworks/Fixture & Co.framework",
        data / "Caches/SentryCrash/Fixture & Co",
        data / "Caches/fixture-&-co-updater",
        data / "Application Support/Caches/Fixture&Co-updater",
        data / "Logs/DiagnosticReports/Fixture&Co-2026.ips",
        data / "Logs/DiagnosticReports/Fixture&Co Helper_13.crash",
    ]
    for item in review:
        if item.suffix in (".plist", ".binarycookies", ".ips", ".crash"):
            item.parent.mkdir(parents=True, exist_ok=True)
            item.touch()
        else:
            item.mkdir(parents=True)
    (data / "Group Containers/group.org.demo.fixture2").mkdir()
    (data / "Group Containers/group.org.demo.fixture.beta").mkdir()
    (data / "Preferences/ByHost/org.demo.fixture.beta.08AB.plist").touch()
    (data / "Caches/fixture_&_co").mkdir()
    (data / "Group Containers/group.org.demo.fixture.link").symlink_to(support)
    (data / "Preferences/ByHost/org.demo.fixturehelper.plist").touch()
    (data / "Application Support/org.demo.fixture.other").mkdir()
    (data / "Preferences/Fixture-&-Co").symlink_to(support)
    (data / "Preferences/Fixture&CoPlus").mkdir()
    (data / "Services/Fixture & Co Plus.workflow").mkdir()
    (data / "QuickLook/Fixture & Co Extra.qlgenerator").mkdir()
    (data / "Spotlight").mkdir()
    (data / "Spotlight/Fixture & Co.mdimporter").symlink_to(support)
    reports = data / "Logs/DiagnosticReports"
    for leaf in ("Fixture&CoSibling-1.crash", "Fixture&Co-2026.txt", "Electron-2026.ips",
                 "BetaRuntime-2026.spin"):
        (reports / leaf).touch()
    (reports / "Fixture&Co-linked.ips").symlink_to(prefs)
    (data / "Containers/org.demo.fixture").symlink_to(support)
    (apps / "Alias.app").symlink_to(app)

    def invoke(*args):
        return json.loads(subprocess.check_output([BIN, "uninstall", *args], env=env, timeout=10))

    # Embedded XPC and preferences apps may use unrelated identifiers. Shared
    # updaters, arbitrary nested apps and separately installed siblings stay out.
    for directory, ident in [
        ("XPCServices/Index.xpc", "org.helper.index"),
        ("Preferences/Configure.app", "org.demo.fixture-settings"),
        ("PlugIns/Share.appex", "org.helper.share"),
        ("Library/LoginItems/Start.app", "org.helper.start"),
        ("Library/LoginItems/Other/Deep.app", "org.helper.share"),
        ("Library/LoginItems/Bad.app", "org.invalid_id"),
        ("Frameworks/Updater.xpc", "org.sparkle-project.shared"),
        ("Other/Nested.app", "org.helper.unrelated"),
        ("PlugIns/Sibling.appex", "org.demo.fixture.beta"),
    ]:
        contents = app / "Contents" / directory / "Contents"
        contents.mkdir(parents=True)
        (contents / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": ident}))
        (data / "Caches" / ident).mkdir(exist_ok=True)
    login_items = app / "Contents/Library/LoginItems"
    (login_items / "Linked.app").symlink_to(app / "Contents/Preferences/Configure.app")
    launch = data / "LaunchAgents/org.helper.start.plist"
    launch.parent.mkdir()
    launch.write_bytes(plistlib.dumps({"Label": "org.helper.start"}))
    (launch.parent / "org.helper.index.plist").touch()
    review.append(launch)
    by_host = data / "Preferences/ByHost/org.helper.index.08AB.plist"
    by_host.touch()
    review += [by_host] + [data / "Caches" / ident for ident in (
        "org.helper.index", "org.demo.fixture-settings", "org.helper.share", "org.helper.start",
    )]
    metadata = ".com.apple.containermanagerd.metadata.plist"
    for index, content in enumerate((
        plistlib.dumps({"MCMMetadataIdentifier": "org.demo.fixture"}, fmt=plistlib.FMT_BINARY),
        b'{"MCMMetadataIdentifier":"org.demo.fixture"}',
        plistlib.dumps({"MCMMetadataIdentifier": "org.demo.fixture.beta"}),
        plistlib.dumps({"Other": {"MCMMetadataIdentifier": "org.demo.fixture"}}),
    )):
        container = data / f"Containers/ABCDEFAB-1234-1234-1234-{index:012d}"
        container.mkdir()
        (container / metadata).write_bytes(content)
        if index < 2:
            review.append(container)
    linked = data / "Containers/ABCDEFAB-1234-1234-1234-123456789ABC"
    linked.mkdir()
    (linked / metadata).symlink_to(review[-1] / metadata)

    # Explicit fixture paths keep discovery away from the system Applications folder.
    before = {p: p.lstat().st_mtime_ns for p in home.rglob("*")}
    [row] = invoke("--list", app)
    assert row["name"] == "Fixture & Co" and row["bundle_id"] == "org.demo.fixture", row
    assert row["source"] == "Homebrew" and row["uninstall_name"] == "fixture-stable", row
    [other] = invoke("--list", sibling)
    assert other["name"] == "Fíxture Beta" and other["bundle_id"] == "org.demo.fixture.beta", other
    assert other["source"] == "Unknown" and other["uninstall_name"] == other["name"], other
    assert invoke("--list", app, "~/Applications/Fixture Beta.app/", app) == [row, other]
    assert invoke("--list", apps / "Missing.app", "Fixture Beta") == [other]
    [kept] = invoke("-n", app, "--json", "--keep-data")
    assert "brew uninstall --cask fixture-stable" in kept["blocked_reason"], kept
    assert kept["disposable"] == [str(cache)] and not kept["personal"] and kept["review_only"] == [str(data / "Caches/fixture_&_co")], kept
    [full] = invoke(app, "--with-data", "--dry-run", "--json")
    assert full["login_helpers"] == ["org.helper.start"] and not kept["login_helpers"], full
    assert full["disposable"] == [str(cache)] and full["personal"] == [str(prefs)], full
    assert set(full["review_only"]) == set(map(str, review + [support, data / "Caches/fixture_&_co"])), full
    [beta] = invoke(sibling, "--with-data", "--dry-run", "--json")
    assert str(reports / "BetaRuntime-2026.spin") in beta["review_only"], beta
    assert str(reports / "Electron-2026.ips") not in beta["review_only"], beta
    [preview] = invoke(app, "--permanent", "-n", "--json")
    assert not preview["disposable"] and not preview["personal"]
    [blocked] = invoke(app, "--permanent", "--with-data", "-n", "--json")
    assert blocked["blocked_reason"] and not blocked["personal"] and not blocked["disposable"]
    assert before == {p: p.lstat().st_mtime_ns for p in home.rglob("*")}
    assert prefs.read_bytes() == b"fixture" and (data / "Containers/org.demo.fixture").is_symlink()

    # The receipt directory, never the caller's working directory, anchors
    # a relative target. Mixed absolute and relative owners stay ambiguous.
    relative = home / "brew/Caskroom/fixture@beta/2.0" / app.name
    relative.parent.mkdir(parents=True)
    target = os.path.relpath(app, relative.parent)
    relative.symlink_to(target)
    assert invoke("--list", app)[0]["source"] == "Unknown"
    [uncertain] = invoke("-n", app, "--json")
    assert "Cannot verify Homebrew ownership" in uncertain["blocked_reason"]
    assert "brew uninstall" not in uncertain["blocked_reason"]
    if os.getuid() != 0:
        relative.parent.chmod(0)
        try:
            assert invoke("--list", app)[0]["source"] == "Unknown"
        finally:
            relative.parent.chmod(0o700)
    link.unlink()
    [managed] = invoke("-n", app, "--json", "--keep-data")
    assert managed["app"] == dict(row, uninstall_name="fixture@beta")
    # Keep discovery inside the fixture. The explicit sibling path selects
    # one unrelated app even when the subsequent query is ambiguous.
    companion = apps / "fixture@beta companion.app"
    companion.mkdir()
    (companion / "payload").write_bytes(b"fixture")
    assert invoke("--list", sibling, "fixture@beta") == [other, managed["app"]]
    collision = apps / "fixture@beta.app"
    companion.rename(collision)
    assert invoke("--list", sibling, "fixture@beta") == [other]
    collision.rename(companion)
    duplicate = relative.parent / companion.name
    duplicate.symlink_to(companion)
    assert invoke("--list", sibling, "fixture@beta") == [other]
    duplicate.unlink()
    (companion / "payload").unlink()
    companion.rmdir()
    relative.unlink()
    [permanent] = invoke(app, "--permanent", "--with-data", "-n", "--json")
    assert permanent["disposable"] == [str(cache)] and permanent["personal"] == [str(prefs)], permanent
    assert not permanent["review_only"]
    for malformed in (target.replace("Applications/", "Missing/../Applications/"),
                      f"{apps}/./{app.name}", f"{apps}//{app.name}"):
        relative.symlink_to(malformed)
        [blocked] = invoke("-n", app, "--json")
        assert blocked["app"]["source"] == "Unknown" and blocked["blocked_reason"]
        relative.unlink()
    link.symlink_to(app)

    # Match the bundle ID, filename and display label independently. Broader
    # local safeguards must not claim a vendor match for an unrelated product.
    vendor_cases = {}
    for filename, ident, label, vendor in [
        ("Renamed", "com.TeamViewer.demo", "Helper", "TeamViewer"),
        ("Cisco AnyConnect", "org.demo.client", "Client", "Cisco"),
        ("Agent", "org.demo.agent", "Jamf Protect", "Jamf"),
        ("Other", "com.bitdefender.iosvpn", "VPN", None),
    ]:
        target = apps / f"{filename}.app"
        (target / "Contents").mkdir(parents=True)
        (target / "Contents/Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": ident, "CFBundleDisplayName": label,
        }))
        (data / "Caches" / ident).mkdir()
        (data / "Preferences" / f"{ident}.plist").touch()
        vendor_cases[target] = vendor
    before = {p: p.lstat().st_mtime_ns for p in home.rglob("*")}
    batch = invoke("--with-data", "-n", "--json", *vendor_cases, app)
    assert len(batch) == len(vendor_cases) + 1 and full in batch
    for result in batch:
        if result == full:
            continue
        vendor = vendor_cases[Path(result["app"]["path"])]
        reason = result["blocked_reason"]
        if vendor:
            assert f"official {vendor} uninstaller" in reason, result
        else:
            assert reason and "official" not in reason, result
        assert not any(result[key] for key in ("disposable", "personal", "review_only")), result
    text = subprocess.check_output([BIN, "uninstall", apps / "Renamed.app", "--permanent", "-n"],
                                   env=env, text=True, timeout=10)
    assert "official TeamViewer uninstaller" in text
    assert before == {p: p.lstat().st_mtime_ns for p in home.rglob("*")}

    # Renamed IDEs share versioned settings by selector, not display name.
    ide = apps / "Custom IDE.app"
    other_ide = apps / "Other IDE.app"
    settings = [data / folder / "IdeaIC2026.2" for folder in (
        "Application Support/JetBrains", "Logs/JetBrains", "Caches/JetBrains", "Preferences",
    )]
    for folder in settings:
        folder.mkdir(parents=True, exist_ok=True)
    (settings[0].parent / "IdeaIC2026.20").mkdir()
    (settings[1].parent / "PyCharm2026.2").symlink_to(support)
    (settings[2].parent / "PyCharm2026.2").touch()

    def ide_info(bundle, ident, selector, fmt):
        contents = bundle / "Contents"
        contents.mkdir(parents=True, exist_ok=True)
        (contents / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": ident,
            "JVMOptions": {"Properties": {"idea.paths.selector": selector}},
            "Helper": {"idea.paths.selector": "IdeaIC2026.20"},
        }, fmt=fmt))

    for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
        ide_info(ide, "COM.JETBRAINS.custom", "IdeaIC2026.2", fmt)
        [result] = invoke(ide, "-n", "--with-data", "--json")
        assert set(result["review_only"]) == set(map(str, settings)), result
        assert not result["disposable"] and not result["personal"], result
    info = ide / "Contents/Info.plist"
    ide_info(ide, "COM.JETBRAINS.custom", "IdeaIC2026.2", plistlib.FMT_XML)
    xml = info.read_bytes()
    for malformed in (xml.replace(b"</plist>", b""), xml.replace(b"</dict>", b"</array>", 1),
                      xml.replace(b"<key>JVMOptions</key>", b"<key>JVMOptions</key><false/><key>JVMOptions</key>")):
        info.write_bytes(malformed)
        assert not invoke(ide, "-n", "--with-data", "--json")[0]["review_only"]
    info.write_bytes(xml)
    for selector in ("IdeaIC2026.2", "../IdeaIC2026.2"):
        ide_info(other_ide, "com.jetbrains.other", selector, plistlib.FMT_XML)
        assert not invoke(ide, "-n", "--with-data", "--json")[0]["review_only"]
    ide_info(other_ide, "com.jetbrains.other", "PyCharm2026.2", plistlib.FMT_XML)
    assert not invoke(other_ide, "-n", "--with-data", "--json")[0]["review_only"]
    assert not invoke(ide, "-n", "--keep-data", "--json")[0]["review_only"]

    if sys.platform != "darwin":
        return
    (apps / "Alias.app").unlink()
    (login_items / "Linked.app").unlink()
    subprocess.run(["git", "init", "-q", home], check=True, env=env)
    trash = home / ".Trash"
    trash.mkdir(mode=0o700)
    interact(home, env, ("uninstall", app, "--keep-data"), [(b"by number", b"1\n")], expected=1)
    assert app.is_dir() and link.is_symlink() and not list(trash.iterdir())
    link.unlink()
    invalid.unlink()
    # All choices must be reviewed before the first Trash move. A late
    # cancellation or a changed identity must preserve the whole batch.
    pair = [apps / "First.app", apps / "Second.app"]
    for item in pair:
        (item / "Contents").mkdir(parents=True)
        (item / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": f"org.demo.{item.stem}"}))
    batch = ("uninstall", *pair, "--keep-data")
    begin = [(b"by number", b"1,2,1\n"), (b"Type yes", b"yes\n")]
    picker = dict(env, TERM="xterm", NO_COLOR="1")
    # Numbers target the visible order. Filtering must not silently submit
    # a marked bundle outside the visible set.
    interact(home, picker, batch, [(b"by number", b"so1\n"),
                                   (b"App  " + json.dumps(str(pair[1])).encode(), b"\n")])
    interact(home, picker, batch, [(b"by number", b" /sec\nA\n"),
                                   (b"[1/2]  2 selected", b"q")])
    assert all(item.is_dir() for item in pair) and not list(trash.iterdir())
    blocked = apps / "Renamed.app"
    interact(home, env, ("uninstall", pair[0], blocked, "--keep-data"), begin[:1], expected=1)
    assert pair[0].is_dir() and blocked.is_dir() and not list(trash.iterdir())
    interact(home, env, batch, begin + [(b"Type yes", b"\n")])
    assert all(item.is_dir() for item in pair) and not list(trash.iterdir())
    first_id = pair[0] / "Contents/Info.plist"
    saved_id = first_id.read_bytes()

    def change_first_id():
        first_id.write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.apple.replaced"}))
        return b"yes\n"

    interact(home, env, batch, begin + [(b"Type yes", change_first_id)], expected=1)
    assert all(item.is_dir() for item in pair) and not list(trash.iterdir())
    first_id.write_bytes(saved_id)
    interact(home, env, ("uninstall", *pair, "--permanent"), begin[:1], expected=2)
    assert all(item.is_dir() for item in pair) and not list(trash.iterdir())
    interact(home, env, batch, begin + [(b"Type yes", b"yes\n")])
    for item in pair:
        assert not item.exists() and (trash / item.name / "Contents/Info.plist").is_file()
        (trash / item.name).rename(item)

    prompts = [(b"by number", b"1\n"), (b"Type yes", b"yes\n")]
    protected = data / "Logs/org.demo.fixture"
    protected.mkdir(parents=True)
    rules = home / ".config/mole/whitelist"
    rules.parent.mkdir(parents=True)
    rules.write_text("~/Library/Logs/org.demo.fixture\n")
    rules.chmod(0o600)
    interact(home, env, ("uninstall", app, "--with-data"), prompts[:-1] + [(b"Type yes", b"\n")])
    assert app.is_dir() and cache.is_dir() and prefs.is_file() and not list(trash.iterdir())
    duplicate = apps / "Archive/Other.app"
    (duplicate / "Contents").mkdir(parents=True)
    (duplicate / "Contents/Info.plist").write_bytes((app / "Contents/Info.plist").read_bytes())
    interact(home, env, ("uninstall", app, "--with-data"), prompts)
    assert not app.exists() and cache.is_dir() and prefs.is_file() and duplicate.is_dir()
    (trash / app.name).rename(app)
    duplicate.rename(home / "retired-fixture")
    interact(home, env, ("uninstall", app, "--with-data"), prompts)
    assert not app.exists() and (trash / app.name / "Contents/Info.plist").is_file()
    assert not cache.exists() and (trash / f"Sweep - Caches - {cache.name}").is_dir()
    assert not prefs.exists() and (trash / f"Sweep - Preferences - {prefs.name}").read_bytes() == b"fixture"
    assert protected.is_dir() and support.is_dir() and sibling.is_dir()
    assert all(item.exists() for item in review)
    (trash / app.name).rename(app)
    keep_cache = data / "Caches/org.demo.fixture"
    keep_cache.mkdir()  # Existing destination in Trash must not be overwritten.
    prefs.write_bytes(b"keep")
    (trash / f"Sweep - Preferences - {prefs.name}").rename(trash / "older")
    interact(home, env, ("uninstall", app, "--keep-data"), prompts)
    assert not app.exists() and keep_cache.is_dir() and prefs.read_bytes() == b"keep"

    # Permanent removal gets an independent, irreversible approval. Only
    # newly staged roots are eligible. Prior Trash contents stay untouched.
    permanent = ("uninstall", sibling, "--permanent")
    phrase = b"DELETE org.demo.fixture.beta"
    saved = set(trash.iterdir())
    beta = data / "Caches/org.demo.fixture.beta"
    payload = sibling / "Contents/metadata"
    payload.write_bytes(b"sample")
    interact(home, env, permanent, prompts + [(phrase, b"yes\n")])
    assert payload.exists() and beta.is_dir() and set(trash.iterdir()) == saved
    link = sibling / "Contents/outside"
    link.symlink_to(support)
    interact(home, env, permanent, prompts, expected=1)
    assert link.is_symlink() and support.is_dir() and set(trash.iterdir()) == saved
    link.unlink()

    plist = sibling / "Contents/Info.plist"
    original = plist.read_bytes()

    def replace_identity():
        plist.write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.apple.changed"}))
        return b"yes\n"

    interact(home, env, permanent, prompts[:-1] + [(b"Type yes", replace_identity),
             (phrase, phrase + b"\n")], expected=1)
    assert sibling.exists() and set(trash.iterdir()) == saved
    plist.write_bytes(original)

    # A cask receipt can appear after the picker, even at the last prompt.
    late = home / "brew/Caskroom/late/1.0" / sibling.name
    late.parent.mkdir(parents=True)

    def register_cask():
        late.symlink_to(sibling)
        return phrase + b"\n"

    interact(home, env, permanent, prompts + [(phrase, register_cask)], expected=1)
    assert payload.exists() and late.is_symlink() and set(trash.iterdir()) == saved
    late.unlink()

    def change_child():
        payload.write_bytes(b"changed")
        return phrase + b"\n"

    interact(home, env, permanent, prompts + [(phrase, change_child)], expected=1)
    [stage] = set(trash.iterdir()) - saved
    assert (stage / sibling.name / "Contents/metadata").read_bytes() == b"changed"
    (stage / sibling.name).rename(sibling)
    assert beta.is_dir()
    stage.rmdir()
    interact(home, env, permanent, prompts + [(phrase, phrase + b"\n")])
    assert not sibling.exists() and beta.is_dir() and set(trash.iterdir()) == saved
    # Final confirmation covers Trash and bundle deletion. A changed data
    # file or bundle child must stop both before either action starts.
    selected = (*permanent, "--with-data")
    plist.parent.mkdir(parents=True)
    plist.write_bytes(original)
    payload.write_bytes(b"second bundle")
    personal = data / "Preferences/org.demo.fixture.beta.plist"
    personal.write_bytes(b"initial")
    # A pasted response to data review cannot approve permanent deletion.
    queued = prompts[:1] + [(b"Type yes", b"yes\n" + phrase + b"\n")]
    interact(home, env, selected, queued + [(b"Type " + phrase, b"\n")])
    assert personal.is_file() and beta.is_dir() and sibling.exists() and set(trash.iterdir()) == saved

    def change_data():
        personal.write_bytes(b"edited")
        return phrase + b"\n"

    for change in (change_data, change_child):
        interact(home, env, selected, prompts + [(phrase, change)], expected=1)
        assert personal.read_bytes() == b"edited" and beta.is_dir() and sibling.exists() and set(trash.iterdir()) == saved
    # Toggle off the first (cache) row. Only the preference goes to Trash.
    interact(home, env, selected, prompts[:1] + [(b"Type yes", b"1\n"), prompts[1], (phrase, phrase + b"\n")])
    moved = trash / f"Sweep - Preferences - {personal.name}"
    assert not sibling.exists() and beta.is_dir() and not personal.exists()
    assert moved.read_bytes() == b"edited" and set(trash.iterdir()) == saved | {moved}
    sessions = json.loads(subprocess.check_output([BIN, "history", "--json"], env=env))["sessions"]
    assert sessions[0]["command"] == "uninstall" and sessions[0]["actions"]["removed"] == 1
    assert sum(row["actions"]["trashed"] for row in sessions) >= 2
    assert prefs.read_bytes() == b"keep" and protected.is_dir()


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
    print("XML and binary app metadata, cask identity, protected data and preview checks passed")
