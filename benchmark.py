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
        commands["analyze-stat"] = commands["analyze"]
    results = {name: [] for name in commands}
    env.pop("MO_ANALYZE_PATH", None)
    env.pop("SWEEP_ANALYZE_BULK", None)
    individual = dict(env, SWEEP_ANALYZE_BULK="0")
    expected = {}
    for project in totals:
        stats = (p.stat() for p in project.rglob("*") if p.is_file())
        expected[str(project)] = sum(min(st.st_size, st.st_blocks * 512) for st in stats)
    for i in range(12):
        names = list(commands)
        for name in names[i % len(names):] + names[:i % len(names)]:
            if name == "mole-find":
                out.unlink(missing_ok=True)
            environment = individual if name == "analyze-stat" else env
            start = time.perf_counter_ns()
            data = subprocess.check_output(commands[name], env=environment, timeout=60)
            elapsed = time.perf_counter_ns() - start
            if name == "mole-find":
                paths = list(map(Path, out.read_text().splitlines()))
                assert sorted(paths) == sorted(candidates), paths
            else:
                result = json.loads(data)
                if name in ("analyze", "analyze-stat", "mole-analyze"):
                    checked_analysis(result, root, totals, files, expected)
                if name != "mole-analyze":
                    sizes = {Path(p["path"]): p["bytes"] for p in result["items"]}
                    assert result["errors"] == 0 and len(sizes) == len(result["items"])
                    assert sizes == (totals if name in ("analyze", "analyze-stat") else candidates)
            if i:
                writer.writerow([projects, files, name, i, elapsed])
                results[name].append(elapsed)
    for name, times in results.items():
        print(f"{projects} × {files}, {name} median {statistics.median(times)/1e6:.3f} ms",
              file=sys.stderr)


def compare_history(base, source, writer, operations):
    log = base / "deletions.log"
    env = dict(HOME=str(base), MOLE_DELETE_LOG=str(log), PATH="/usr/bin:/bin", MOLE_TEST_NO_AUTH="1")
    commands = {"sweep": BIN, "mole": source.resolve() / "mole"}
    writer.writerow(["rows", "limit", "command", "sample", "ns"])
    if operations:
        log = base / "operations.log"
        env["OPERATIONS_LOG_FILE"] = str(log)
    for rows in ((100, 75000) if operations else (100, 75000, 310000)):
        if operations:
            with Path(str(log) + ".old").open("wb") as stream:
                stream.write(b"# ========== clean run=bench session started at 10:00 ==========\n")
                stream.write((b"[10:01] [clean run=bench] TRASHED /tmp/" + b"x" * 200 + b"\n") * (rows-1))
            log.write_bytes(b"[10:02] [clean run=bench] SKIPPED /tmp/last\n"
                            b"# ========== clean run=bench session ended at 10:03, 1 items, 7KB ==========\n")
        else:
            with log.open("wb") as stream:
                for i in range(rows):
                    stream.write(f"2026-07-14 08:04:00\ttrash\t4\tok\t/tmp/benchmark/deleted-{i}\n".encode())
            expected = [f"/tmp/benchmark/deleted-{i}" for i in reversed(range(rows - 20, rows))]
        results = {name: [] for name in commands}
        for sample in range(12):
            outputs = []
            for name in (list(commands) if sample % 2 else list(reversed(commands))):
                start = time.perf_counter_ns()
                raw = subprocess.check_output([commands[name], "history", "--json", "--limit", "20"],
                                              env=env, timeout=30)
                elapsed = time.perf_counter_ns() - start
                result = json.loads(raw)
                if operations:
                    session, = result["sessions"]
                    assert session["started_at"] == "10:00" and session["ended_at"] == "10:03"
                    assert session["operation_count"] == rows and session["actions"]["trashed"] == rows - 1
                    assert session["actions"]["skipped"] == 1
                else:
                    assert [row["path"] for row in result["deletions"]] == expected
                outputs.append(result)
                if sample:
                    results[name].append(elapsed)
            assert outputs[0] == outputs[1]
        for name, times in results.items():
            for sample, elapsed in enumerate(times, 1):
                writer.writerow([rows, 20, name, sample, elapsed])
            print(f"{rows} rows, {name} median {statistics.median(times)/1e6:.3f} ms", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mole", type=Path, help="checkout of tw93/Mole at " + MOLE)
    parser.add_argument("--analyzer", type=Path, help="native cmd/analyze binary built from the pinned Mole source on macOS")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--operations", action="store_true", help="compare history JSON across rotated operation logs")
    mode.add_argument("--history", action="store_true", help="compare history JSON on generated deletion logs")
    args = parser.parse_args()
    if (args.history or args.operations) and (not args.mole or args.analyzer):
        parser.error("history benchmarking requires --mole and runs separately from --analyzer")
    if args.analyzer and not args.mole:
        parser.error("--analyzer requires the pinned --mole checkout")
    if args.mole:
        assert subprocess.check_output(["git", "-C", args.mole, "rev-parse", "HEAD"],
                                       text=True).strip() == MOLE
    writer = csv.writer(sys.stdout, lineterminator="\n")
    if args.history or args.operations:
        with tempfile.TemporaryDirectory() as tmp:
            compare_history(Path(tmp).resolve(), args.mole, writer, args.operations)
        sys.exit(0)
    writer.writerow(["projects", "files_per_artifact", "command", "sample", "ns"])
    for projects, files in [(3, 10), (60, 10), (3, 2000)]:
        with tempfile.TemporaryDirectory() as tmp:
            compare(Path(tmp).resolve(), projects, files, args.mole, writer, args.analyzer)
