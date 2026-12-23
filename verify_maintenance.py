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
    if Path("/bin/zsh").exists():
        shell = dict(env, SHELL="/bin/zsh", ZDOTDIR=str(home))
        rc = home / ".zshrc"
        rc.write_text("export PRESERVED=yes\n")
        for _ in range(2):
            verify_quarantine.interact(home, shell, ("completion",), [(b"[y/N]", b"y\n")])
        assert rc.read_text().count("# Sweep shell completion") == 1
        subprocess.run(["/bin/zsh", "-f", "-c",
                        'source "$HOME/.zshrc" && [[ $PRESERVED == yes && ${_comps[mo]} == _mole ]]'],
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
