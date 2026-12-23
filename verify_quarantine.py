"""Run reversible moves only in a private synthetic HOME on the local filesystem."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).with_name("sweep")).resolve()


def verify(home):
    env = dict(os.environ, HOME=str(home), GIT_CONFIG_GLOBAL=os.devnull)
    subprocess.run(["git", "init", "-q", home], check=True, env=env)

    def cli(*args, ok=True):
        result = subprocess.run([BINARY, *args], env=env, cwd=home, capture_output=True,
                                timeout=45, text=True)
        assert (result.returncode == 0 if ok else result.returncode in (1, 2)), (args, result)
        return result.stdout

    def history():
        return json.loads(cli("history", "--json"))

    store = home / ".sweep-quarantine"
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
    cli("history", "--json", ok=False)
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
    cli("purge", "--yes", ok=False)
    old = time.time() - 8 * 86400
    os.utime(target, (old, old))
    cli("purge", "--yes", ok=False)  # recent descendant
    os.utime(data, (old, old))
    env["MOLE_DRY_RUN"] = "1"
    cli("purge", "--yes")
    del env["MOLE_DRY_RUN"]
    assert target.exists() and not history()
    agents = home / "Library/LaunchAgents"
    agents.mkdir(parents=True)
    cli("purge", "--yes", ok=False)
    agents.rmdir()
    whitelist = config / "whitelist"
    whitelist.write_text(f"{data}\n")
    cli("purge", "--yes", ok=False)
    assert target.exists() and not history()
    whitelist.unlink()
    paths.rename(config / "saved")
    paths.symlink_to(config / "saved")
    cli("purge", "--yes", ok=False)
    assert target.exists() and not history()
    paths.unlink()
    (config / "saved").rename(paths)
    with data.open("rb"):
        cli("purge", "--yes", ok=False)
        assert target.exists() and not history()
    cli("purge", "--yes")
    [entry] = json.loads(cli("history", "--json", "--limit", "1"))
    assert not target.exists() and entry["path"] == str(target)
    cli("restore", entry["receipt"], "--apply")
    assert target.stat().st_ino == before and data.read_bytes() == b"fixture"

    subprocess.run(["git", "-C", home, "add", "-f", "--", data], env=env, check=True)
    blocked(target)
    cache = home / ".cache/pip"
    cache.mkdir(parents=True)
    (cache / "index").write_text("cached")
    cli("quarantine", cache, "--apply")
    [entry] = history()
    cli("restore", entry["receipt"], "--apply")
    assert (cache / "index").read_text() == "cached" and history() == []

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
    else:
        cli("trash", receipt, "--apply", ok=False)
        assert not list(trash.iterdir()) and history() == [entry]


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
    print("Preview, safeguards, private quarantine, history, atomic restore and cache round-trip passed")
