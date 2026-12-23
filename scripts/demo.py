"""Try the actual Sweep binary in a throwaway home. No existing project is scanned."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

LOCAL = Path(__file__).resolve().parents[1] / "sweep"
SWEEP = LOCAL if LOCAL.is_file() else shutil.which("sweep")


def demo(home):
    env = dict(os.environ, HOME=str(home), LC_ALL="C")
    work = home / "demo"
    work.mkdir(mode=0o700)
    subprocess.run(["git", "init", "-q", work], env=env, check=True)
    (work / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n')
    target = work / "target"
    target.mkdir(mode=0o700)
    example = target / "example"
    with example.open("wb") as stream:
        stream.truncate(128 * 1024 * 1024)
    inode = example.stat().st_ino

    def run(*args, show=True):
        result = subprocess.check_output([SWEEP, *args], env=env, cwd=work, text=True)
        if show:
            print("$ sweep", *args)
            print(result)
        return result

    run("scan", ".")
    run("quarantine", target)
    run("quarantine", target, "--apply")
    assert not target.exists()
    [item] = json.loads(run("history", "--json", show=False))
    run("restore", item["receipt"], "--apply")
    assert example.stat().st_ino == inode
    run("scan", ".")


if __name__ == "__main__":
    if not SWEEP:
        raise SystemExit("Install sweep or build it with scripts/build-release.sh first")
    with tempfile.TemporaryDirectory() as tmp:
        demo(Path(tmp).resolve())
