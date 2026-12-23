"""Stamp a clean disposable checkout before running the native release checks."""
from pathlib import Path
import re
import subprocess


root = Path(__file__).resolve().parents[1]
sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
if not re.fullmatch("[a-f0-9]{40}", sha):
    raise SystemExit("Expected a complete Git commit ID")
if subprocess.check_output(["git", "status", "--porcelain"], cwd=root):
    raise SystemExit("Use a fresh checkout for a nightly build")
package = (root / "package.blood").read_text()
version = re.search(r'^    version: "([0-9.]+(?:-rc\.\d+)?)"$', package, re.MULTILINE)
if version is None:
    raise SystemExit("Expected a release or release candidate version")
old = version[1]
changes = {}
for filename in ("package.blood", "commands.blood", "cli.blood"):
    path = root / filename
    text = path.read_text()
    if text.count(old) != 1:
        raise SystemExit(f"Unexpected version in {filename}")
    changes[path] = text.replace(old, f"nightly-{sha}")
for path, text in changes.items():
    path.write_text(text)
print(f"Stamped nightly-{sha}")
