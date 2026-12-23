"""Verify maintenance under a disposable HOME and an isolated Homebrew prefix."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from verify import BIN, put
import verify_quarantine


def verify(home):
    prefix = home / "brew"
    env = dict(HOME=str(home), HOMEBREW_PREFIX=str(prefix), PATH="/usr/bin:/bin")
    rules = home / ".config/mole/whitelist_optimize"
    put(rules, b"cache_refresh\n")
    rules.chmod(0o600)
    protections = rules.with_name("whitelist")
    put(protections, b"~/Library/Preferences/com.apple.frameworks.diskimages.plist\n")
    protections.chmod(0o600)
    plan = subprocess.check_output([BIN, "optimise", "-n"], env=env)
    assert b"[protected] Reset Quick Look" in plan and b"[protected] Remove legacy override skip-verify" in plan
    verify_quarantine.interact(home, env, ("optimize", "--whitelist"), [
        (b"q to cancel", b"legacy_overrides_audit\n"), (b"q to cancel", b"s\n")])
    names = json.loads(subprocess.check_output([BIN, "optimize", "--whitelist", "--json"], env=env))
    assert set(names) == {"cache_refresh", "legacy_overrides_audit"} and rules.read_bytes() == b"cache_refresh\n"
    rules.unlink()
    rules.symlink_to(protections)
    assert subprocess.run([BIN, "optimize", "-n"], env=env, capture_output=True).returncode

    # Only an executable inside the selected keg can request a package change.
    keg = prefix / "Cellar/sweep/0.0.1"
    binary = keg / "bin/sweep"
    binary.parent.mkdir(parents=True)
    shutil.copy2(BIN, binary)
    put(keg / "INSTALL_RECEIPT.json", b"{}")
    brew = prefix / "bin/brew"
    put(brew, b"""#!/bin/sh
if [ "$1" = --cellar ]; then
    echo "$HOMEBREW_PREFIX/Cellar/sweep"
else
    echo "$@" >> "$HOME/changes"
fi
""")
    brew.chmod(0o700)
    changes = home / "changes"
    for command in ("update", "remove"):
        assert subprocess.run([binary, command], env=env, capture_output=True).returncode
        subprocess.check_output([binary, command, "-n"], env=env)
        subprocess.check_output([binary, command], env=dict(env, MOLE_DRY_RUN="1"))
    assert not changes.exists()
    if os.geteuid() == 0:
        return
    for name, profile, hook in [
        ("zsh", ".zshrc", 'eval "$(mole completion zsh)"'),
        ("bash", ".bash_profile", 'if output="$(mo completion bash 2>/dev/null)"; then eval "$output"; fi'),
        ("bash", ".bashrc", 'source <(mole completion bash)'),
        ("fish", ".config/fish/config.fish", "mo completion fish | source"),
        ("fish", ".config/fish/completions/mole.fish", "complete -c mole -a clean"),
    ]:
        shell = dict(env, SHELL=f"/bin/{name}")
        rc = home / profile
        put(rc, f"  {hook}  ".encode())
        before = {item: item.lstat().st_mtime_ns for item in home.rglob("*")}
        for args in [("-n",), ()]:
            assert b"Existing Mole completion" in subprocess.check_output(
                [BIN, "completion", *args], env=shell, stdin=subprocess.DEVNULL)
        assert before == {item: item.lstat().st_mtime_ns for item in home.rglob("*")}
        rc.unlink()
    bash = dict(env, SHELL="/bin/bash")
    login = home / ".bash_profile"
    bashrc = home / ".bashrc"

    def add_login():
        login.write_text("export PREVIOUS=yes\n")
        return b"yes\n"

    verify_quarantine.interact(home, bash, ("completion",), [(b"~/.bashrc?", add_login)], expected=1)
    assert not bashrc.exists() and login.read_text() == "export PREVIOUS=yes\n"
    bashrc.write_text('eval "$(mo completion bash)"\n')
    assert b"Existing Mole completion" in subprocess.check_output([BIN, "completion", "-n"], env=bash)
    bashrc.unlink()
    assert b"~/.bash_profile" in subprocess.check_output([BIN, "completion", "-n"], env=bash)
    verify_quarantine.interact(home, bash, ("completion",), [(b"~/.bash_profile?", b"yes\n")])
    assert not bashrc.exists()
    subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c",
                    'source "$HOME/.bash_profile" && [[ $PREVIOUS == yes ]] && complete -p sweep >/dev/null'],
                   env=bash, cwd=home, timeout=10, check=True)
    fish = dict(env, SHELL="/bin/fish")
    target = home / ".config/fish/conf.d/sweep.fish"
    for content in [b"set -gx OTHER 1\n", b"# Sweep shell completion\ncomplete -c sweep"]:
        put(target, content)
        for args in [("-n",), ()]:
            assert subprocess.run([BIN, "completion", *args], env=fish, stdin=subprocess.DEVNULL,
                                  capture_output=True).returncode
        assert target.read_bytes() == content
    target.unlink()
    target.parent.chmod(0o770)
    assert subprocess.run([BIN, "completion", "-n"], env=fish, capture_output=True).returncode
    assert not target.exists()
    target.parent.chmod(0o700)
    if Path("/bin/zsh").exists():
        shell = dict(env, SHELL="/bin/zsh", ZDOTDIR=str(home))
        rc = home / ".zshrc"
        rc.write_text('export PRESERVED="mo completion zsh"\n')
        verify_quarantine.interact(home, shell, ("completion",), [(b"[y/N]", b"y\n")])
        assert b"Already configured" in subprocess.check_output(
            [BIN, "completion"], env=shell, stdin=subprocess.DEVNULL)
        assert rc.read_text().count("# Sweep shell completion") == 1
        subprocess.run(["/bin/zsh", "-f", "-c",
                        'source "$HOME/.zshrc" && [[ $PRESERVED == "mo completion zsh" && ${_comps[mo]} == _mole ]]'],
                       cwd=home, env=shell, timeout=15, check=True)
    original = verify_quarantine.BINARY
    try:
        verify_quarantine.BINARY = binary
        for command in ("update", "remove"):
            for reply in (b"no\n", b"yes\n"):
                verify_quarantine.interact(home, env, (command,), [(b"Type yes", reply)])
    finally:
        verify_quarantine.BINARY = original
    assert changes.read_text().splitlines() == ["upgrade iarmankhan/tap/sweep", "uninstall iarmankhan/tap/sweep"]


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
    print("Maintenance protections, dry runs and confirmed Homebrew commands passed")
