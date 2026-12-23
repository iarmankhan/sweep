"""Check the default user inventory against an isolated, owner-only home."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from verify import BIN, put, snapshot


def check_clean(home):
    caches = home / "Library/Caches"
    logs = home / "Library/Logs"
    expected = {
        caches / "Example": 1,
        caches / "Homebrew/downloads": 2,
        logs / "DiagnosticReports/Today.ips": 3,
        logs / "Example": 4,
        home / ".vagrant.d/tmp": 5,
        home / ".bun/install/cache": 6,
        home / "Library/Application Support/Code/Code Cache": 7,
        home / ".cache/pip": 8,
    }
    for path, size in expected.items():
        put(path if path.suffix == ".ips" else path / "sample", b"x" * size)

    for path in [
        caches / "Homebrew/api/formula_names.txt",
        caches / "com.apple.Spotlight.index/db",
        caches / "pypoetry/virtualenvs/env/bin/python",
        caches / "CloudKit/db", caches / "pnpm/dlx/app", caches / "foo/.git/index",
        caches / "wallet/secret-keypair.json", caches / "MovedRust/tools",
        caches / "Keep/private", logs / "mole/operations.log",
        caches / "KeepPrefix-v2/session", home / ".npm/_cacache/cache.db",
        home / ".gradle/caches/live", home / ".cache/huggingface/model",
        home / "Library/Application Support/Code/User/settings.json",
    ]:
        put(path, b"private")
    (caches / "shortcut").symlink_to(home)
    whitelist = home / ".config/mole/whitelist"
    put(whitelist, b"# mole_whitelist_format=2\nDS_STORE\nFINDER_METADATA\n"
                   b"~/Library/Caches/Keep/private\n$HOME/.npm/_cacache/*\n"
                   b"${HOME}/Library/Caches/KeepPrefix*\n")
    whitelist.chmod(0o600)
    env = dict(HOME=str(home), CARGO_HOME=str(caches / "MovedRust/tools"))
    before = snapshot(home)
    data = json.loads(subprocess.check_output([BIN, "clean", "-n", "--json"], env=env))
    assert data["errors"] == 0 and data["bytes"] == sum(expected.values()), data
    assert {Path(item["path"]): item["bytes"] for item in data["items"]} == expected, data
    # Extra discovery must not grant quarantine rights to application folders.
    refused = subprocess.run([BIN, "quarantine", caches / "Example", "--apply"],
                             env=env, capture_output=True)
    assert refused.returncode != 0 and snapshot(home) == before
    # Debug summaries must not append through a link into an unrelated file.
    debug = logs / "mole/mole_debug_session.log"
    debug.symlink_to(whitelist)
    before = snapshot(home)
    result = subprocess.run([BIN, "clean", "-n", "--json", "--debug"], env=env, capture_output=True, check=True)
    assert json.loads(result.stdout) == data and snapshot(home) == before
    whitelist.write_text("~/Library/*/Keep\n")
    unsupported = subprocess.run([BIN, "clean", "-n", "--json"], env=env, capture_output=True)
    assert unsupported.returncode != 0 and not unsupported.stdout, unsupported


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check_clean(Path(tmp).resolve())
    print("Default clean inventory, protection boundaries and read-only previews passed")
