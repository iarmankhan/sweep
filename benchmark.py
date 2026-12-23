"""Measure end-to-end CLI latency on generated project trees. No user paths."""
import argparse
import csv
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

from verify import BIN, put

MOLE = "e1180cc9e61de3461f4179e51d8da640848784bc"


def checked_analysis(result, root, totals, files, expected):
    entries = result["entries"]
    assert result["path"] == str(root) and not result["overview"]
    assert result["scan_status"] == "complete" and result["total_files"] == len(totals) * (files + 1)
    assert len(entries) == len(totals) and {Path(e["path"]) for e in entries} == set(totals)
    assert all(e["is_dir"] and e["scan_status"] == "complete" for e in entries)
    measured = {e["path"]: e["size"] for e in entries}
    assert sum(measured.values()) == result["total_size"]
    assert measured == expected and not result.get("large_files"), (measured, expected)


def compare(base, projects, files, source, writer, analyzer=None):
    home = base / "home"
    home.mkdir()
    root = home / "dev"
    candidates = {}
    totals = {}
    for i in range(projects):
        marker, folder = [("package.json", ".next"), ("Cargo.toml", "target"),
                          ("pyproject.toml", ".pytest_cache")][i % 3]
        project = root / f"project {i}"
        put(project / marker, b"{}")
        artifact = project / folder
        for j in range(files):
            put(artifact / f"chunk-{j}", b"x" * 2048)
        candidates[artifact] = files * 2048
        totals[project] = files * 2048 + 2

    cache = home / ".cache"
    (cache / "mole").mkdir(parents=True)
    env = dict(os.environ, HOME=str(home), XDG_CACHE_HOME=str(cache), MO_USE_FIND="1")
    out = base / "paths"
    commands = {"scan": [BIN, "scan", root, "--json"],
                "purge": [BIN, "purge", "-n", "--json"],
                "analyze": [BIN, "analyze", root, "--json"]}
    if source:
        commands["mole-find"] = [
            "/bin/bash", "--noprofile", "--norc", "-c",
            'source "$1/lib/clean/project.sh"; scan_purge_targets "$2" "$3"',
            "bash", source, root, out,
        ]
    if analyzer:
        commands["mole-analyze"] = [analyzer, "--json", root]
    results = {name: [] for name in commands}
    env.pop("MO_ANALYZE_PATH", None)
    expected = {}
    for project in totals:
        stats = (p.stat() for p in project.rglob("*") if p.is_file())
        expected[str(project)] = sum(min(st.st_size, st.st_blocks * 512) for st in stats)
    for i in range(12):
        names = list(commands)
        for name in names[i % len(names):] + names[:i % len(names)]:
            if name == "mole-find":
                out.unlink(missing_ok=True)
            start = time.perf_counter_ns()
            data = subprocess.check_output(commands[name], env=env, timeout=60)
            elapsed = time.perf_counter_ns() - start
            if name == "mole-find":
                paths = list(map(Path, out.read_text().splitlines()))
                assert sorted(paths) == sorted(candidates), paths
            else:
                result = json.loads(data)
                if name in ("analyze", "mole-analyze"):
                    checked_analysis(result, root, totals, files, expected)
                if name != "mole-analyze":
                    sizes = {Path(p["path"]): p["bytes"] for p in result["items"]}
                    assert result["errors"] == 0 and len(sizes) == len(result["items"])
                    assert sizes == (totals if name == "analyze" else candidates)
            if i:
                writer.writerow([projects, files, name, i, elapsed])
                results[name].append(elapsed)
    for name, times in results.items():
        print(f"{projects} × {files}, {name} median {statistics.median(times)/1e6:.3f} ms",
              file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mole", type=Path, help="checkout of tw93/Mole at " + MOLE)
    parser.add_argument("--analyzer", type=Path, help="native cmd/analyze binary built from the pinned Mole source on macOS")
    args = parser.parse_args()
    if args.analyzer and not args.mole:
        parser.error("--analyzer requires the pinned --mole checkout")
    if args.mole:
        assert subprocess.check_output(["git", "-C", args.mole, "rev-parse", "HEAD"],
                                       text=True).strip() == MOLE
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["projects", "files_per_artifact", "command", "sample", "ns"])
    for projects, files in [(3, 10), (60, 10), (3, 2000)]:
        with tempfile.TemporaryDirectory() as tmp:
            compare(Path(tmp).resolve(), projects, files, args.mole, writer, args.analyzer)
