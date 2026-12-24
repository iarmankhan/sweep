#!/usr/bin/env python3
"""Exercise uninstall in a private build with synthetic services and app inventory."""
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from verify_quarantine import interact


def build(stage, home):
    for pattern in ("*.blood", "*.c"):
        for path in ROOT.glob(pattern):
            if path.is_file() and not path.is_symlink():
                shutil.copyfile(path, stage / path.name)

    def substitute(file, before, after):
        path = stage / file
        source = path.read_text()
        if before not in source:
            raise RuntimeError(f"Update fixture for {file}: missing {before}")
        path.write_text(source.replace(before, after))

    # Only the staged build recognizes this exact home. Never scan system apps
    # or ask Launch Services for registered copies. Test duplicate ownership
    # through the ordinary filesystem rescan after the confirmation.
    quoted = json.dumps(str(home))
    substitute("roots.blood", 'paths.push("/Applications")', '')
    substitute("apps.blood", 'state_owners("/Applications",', 'state_owners(join(base, "Elsewhere"),')
    substitute("app_agents.blood", "Directory.login_home(base) != 1", f"base != {quoted}")
    substitute("apps.c", "!sweep_login_home(base, len)",
               f"len != sizeof({quoted})-1 || memcmp(base, {quoted}, len)")
    substitute("apps.c", "int32_t sweep_app_unique(", """int32_t sweep_app_unique(
    const uint8_t *p, size_t n, const uint8_t *id, size_t len) {
    (void)p; (void)n; (void)id; (void)len; return 1;
}
int32_t unused_app_unique(""")
    if sys.platform == "linux":
        substitute("cli.blood", "std.os.macos() && !json && Directory.terminal()", "!json && Directory.terminal()")
        # No CoreFoundation on Linux. Keep the actual Blood XML parser.
        substitute("maintenance.c", "(void)dir; (void)name; (void)n;\n    return -1;",
                   "(void)dir; (void)name; (void)n;\n    return 0;")

    inspector = stage / "inspect"
    inspector.write_text('#!/bin/sh\nprintf "%s\\n" "$PPID"\n')
    inspector.chmod(0o700)
    for tool in ("/usr/bin/lsof", "/usr/sbin/lsof"):
        substitute("quarantine.c", json.dumps(tool), json.dumps(str(inspector)))

    query = stage / "query"
    query.write_text(r"""#!/bin/sh
root=$(dirname "$0")
state=$(cat "$root/state")
job="gui/$(id -u)/org.demo.fixture"
if [ "$1" = bootout ]; then
    echo "$2" >> "$root/attempt"
    [ "$2" = "$job" ] && [ "$#" -eq 2 ] || exit 1
    case "$state" in
      registered) echo absent > "$root/state"; exit 0 ;;
      stuck) exit 0 ;;
      user-race) echo loaded > "$root/state"; exit 0 ;;
      *) exit 5 ;;
    esac
fi
[ "$1" = print ] || exit 1
case $state:$2 in
  loaded:user/*) exit 0 ;;
  denied:*) echo 'Not permitted'; exit 113 ;;
  unknown:*) exit 112 ;;
  registered:gui/*|wrongpath:gui/*|wrongexe:gui/*|running:gui/*|failed:gui/*|stuck:gui/*|user-race:gui/*)
    agent="$root/home/Library/LaunchAgents/org.demo.fixture.plist"
    exe="$root/home/Applications/Fixture.app/Contents/MacOS/Fixture"
    status='not running'
    [ "$state" = wrongpath ] && agent="$agent.other"
    [ "$state" = wrongexe ] && exe="$exe.other"
    [ "$state" = running ] && status=running
    printf '%s = {\n\tactive count = 0\n\tpath = %s\n\ttype = LaunchAgent\n\tstate = %s\n\n\tprogram = %s\n}\n' "$job" "$agent" "$status" "$exe"
    exit 0 ;;
esac
case $2 in gui/*) domain="user gui";; user/*) domain="uid";; *) exit 1;; esac
echo 'Bad request.'
printf 'Could not find service "org.demo.fixture" in domain for %s: %s\n' "$domain" "$(id -u)"
exit 113
""")
    query.chmod(0o700)
    substitute("apps.c", '"/bin/launchctl"', json.dumps(str(query)))
    subprocess.run(["blood", "build", "-o", "sweep"], cwd=stage, check=True)


def check(stage, home, case):
    env = dict(HOME=str(home), TERM="dumb", PATH="/usr/bin:/bin", HOMEBREW_PREFIX=str(home / "brew"))
    trash = home / ".Trash"
    trash.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", home], env=env, check=True)
    app = home / "Applications/Fixture.app"
    exe = app / "Contents/MacOS/Fixture"
    exe.parent.mkdir(parents=True)
    exe.write_text("fixture")
    exe.chmod(0o600 if case == "nonexec" else 0o700)
    ident = "org.demo.fixture"
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps(dict(
        CFBundleIdentifier=ident, CFBundleExecutable=exe.name)))
    agent = home / f"Library/LaunchAgents/{ident}.plist"
    agent.parent.mkdir(parents=True)
    original = plistlib.dumps(dict(Label="other" if case == "label" else ident,
                                   Program=str(exe.with_name("Other") if case == "program" else exe)))
    agent.write_bytes(original)
    if case == "link":
        agent.rename(home / "other")
        agent.symlink_to(home / "other")
    state = stage / "state"
    attempt = stage / "attempt"
    attempt.unlink(missing_ok=True)
    state.write_text("registered" if case.endswith("-job") else case)

    def confirm():
        if case == "race":
            state.write_text("loaded")
        if case == "replace-job":
            state.write_text("wrongexe")
        if case in ("duplicate", "duplicate-job"):
            shutil.copytree(app, app.with_name("Duplicate.app"))
        if case == "cask-job":
            link = home / "brew/Caskroom/fixture/1" / app.name
            link.parent.mkdir(parents=True)
            link.symlink_to(app)
        return b"no\n" if case in ("decline", "decline-job") else b"yes\n"

    prompts = [(b"by number", b"1\n"), (b"Type yes", b"yes\n")]
    if case in ("approve", "decline", "race", "duplicate"):
        prompts.append((b"Move inactive LaunchAgent", confirm))
    expect_bootout = case in ("registered", "failed", "stuck", "user-race")
    if case.endswith("-job") or expect_bootout:
        prompts.append((b"Unload registered LaunchAgent", confirm))
    option = "--keep-data" if case == "keep" else "--with-data"
    blocked = case in ("replace-job", "duplicate-job", "cask-job", "failed", "stuck", "user-race")
    interact(home, env, ("uninstall", app, option), prompts, expected=int(blocked),
             prompt_timeout=5, exit_timeout=8, binary=stage / "sweep")
    if expect_bootout:
        assert attempt.read_text().splitlines() == [f"gui/{os.getuid()}/{ident}"], case
    else:
        assert not attempt.exists(), case
    if blocked:
        assert exe.read_text() == "fixture" and agent.read_bytes() == original and not list(trash.iterdir()), case
        return
    moved = trash / f"Sweep - LaunchAgents - {agent.name}"
    assert (trash / app.name).is_dir() and not app.exists(), case
    if case in ("approve", "registered"):
        assert moved.read_bytes() == original and not agent.exists(), case
    else:
        assert agent.read_bytes() == original and not moved.exists(), case


if __name__ == "__main__":
    if not os.geteuid() or sys.platform not in ("darwin", "linux") or not __debug__:
        raise SystemExit("Run with Python assertions enabled as a non-root macOS or Linux user")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        stage = Path(tmp).resolve()
        home = stage / "home"
        build(stage, home)
        for case in ("approve", "decline", "loaded", "denied", "unknown", "label",
                     "program", "nonexec", "duplicate", "race", "link", "keep",
                     "registered", "decline-job", "replace-job", "cask-job", "duplicate-job",
                     "wrongpath", "running", "failed", "stuck", "user-race"):
            check(stage, home, case)
            shutil.rmtree(home)
            print(f"LaunchAgent {case} passed")
