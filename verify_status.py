"""Check native status and watch behavior without logging host-specific data."""
import json
import math
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile

from verify import BIN
from verify_quarantine import interact


def verify_dashboard(home):
    env = dict(HOME=str(home), TERM="xterm", NO_COLOR="1", PATH="/usr/bin:/bin")
    upstream = home / ".config/mole/status_prefs"
    overlay = home / ".config/sweep/status_prefs"
    upstream.parent.mkdir(parents=True)
    overlay.parent.mkdir()
    upstream.write_text("cpu_cores=4\ncat_hidden=true\n")
    overlay.write_text("future=value\n")
    interact(home, env, ["status"], [
        # As in Mole's TestModelStopsAnimTickWhenCatHidden, modified keys
        # and pasted text must not fire shortcuts or dismiss the dashboard.
        (b"cores (4)", b"\x1bk\x1b[200~cq\x1b[201~\rc"),
        (b"cores (8)", b"c"),
        (b"cores (all)", b"c"), (b"cores (2)", b"k"), (b"(= ", b"q"),
    ], binary=BIN)
    assert upstream.read_text() == "cpu_cores=4\ncat_hidden=true\n"
    assert set(overlay.read_text().splitlines()) == {"cpu_cores=2", "cat_hidden=false", "future=value"}
    interact(home, env, ["status"], [(b"cores (2)", b"\x1b")], binary=BIN)


def verify(home):
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    env["HOME"] = str(home)
    trash = home / ".Trash"
    trash.mkdir()
    original = trash / "fixture"
    original.write_bytes(b"a" * 8192)
    os.link(original, trash / "duplicate")
    (trash / "link").symlink_to(home)
    for url, endpoint in (("socks5://user:sec%ZZret@[::1]:7890/path", "[::1]:7890"),
                          ("socks5://user:p@ss/ret@example.invalid:1080", "Proxy"),
                          ("socks5://[foo:secret]:9999", "Proxy"),
                          ("socks5://example.invalid:65536", "Proxy"),
                          ("proxy.invalid:8080/path://private_token", "proxy.invalid:8080")):
        result = subprocess.check_output([BIN, "status", home, "--json"], env=dict(env, ALL_PROXY=url))
        assert json.loads(result)["proxy"] == {"enabled": True, "type": "SOCKS" if url.startswith("socks") else "HTTP", "host": endpoint}
        assert b"user:" not in result and b"ret@" not in result
    # Keep one known zombie until after a native snapshot. Do not rely on
    # other processes, their names, or their scheduling order.
    child = subprocess.Popen([sys.executable, "-c", "pass", "private-argument-marker"],
                             stdout=subprocess.PIPE, env=env)
    try:
        # EOF indicates exit without reaping the child, including on macOS.
        assert select.select([child.stdout], [], [], 5)[0]
        assert child.stdout.read() == b""
        raw = subprocess.check_output([BIN, "status", home, "--json"], env=env)
        assert b"private-argument-marker" not in raw
        initial = json.loads(raw)
        assert initial["sensors"] is None
        if env.get("SWEEP_SKIP_BLUETOOTH") == "1":
            assert initial["bluetooth"] is None
        else:
            assert initial["bluetooth"] and all(set(row) == {"name", "connected", "battery"}
                                                for row in initial["bluetooth"])
        assert initial["process_watch"] == {"enabled": True, "cpu_threshold": 100, "window": "5m0s"}
        assert initial["process_alerts"] == []
        assert initial["zombie_count"] >= 1
        parents = initial["zombie_parents"]
        assert len(parents) <= 3
        if initial["zombie_parents_complete"]:
            assert any(row["pid"] == os.getpid() for row in parents)
            assert sum(row["count"] for row in parents) == initial["zombie_count"]
    finally:
        child.stdout.close()
        child.wait(timeout=5)
    proc = subprocess.Popen([BIN, "status", home, "--watch", "--interval", "20ms20000us",
                             "--proc-cpu-alerts=false", "--proc-cpu-threshold", "100.5", "--proc-cpu-window=1.001s"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=env)
    try:
        # Keep a rolling stream, not just repeated single snapshots.
        for n in range(1, 4):
            assert select.select([proc.stdout], [], [], 10)[0], "no status update"
            sample = json.loads(proc.stdout.readline())
            if n == 1 or env.get("SWEEP_SKIP_BLUETOOTH") == "1":
                assert sample["bluetooth"] is None
            else:
                assert sample["bluetooth"]
            assert sample["process_watch"] == {"enabled": False, "cpu_threshold": 100.5, "window": "1.001s"}
            assert sample["process_alerts"] is None
            processes = sample["top_processes"]
            assert 0 < len(processes) <= 5 and sample["process_collected_at"]
            assert all(not row["command"] and "/" not in row["name"] for row in processes)
            ranks = [(-row["cpu"], -row["memory"], row["pid"]) for row in processes]
            assert ranks == sorted(ranks)
            assert not sample["trash_approx"]
            assert sample["trash_size"] == min(original.stat().st_blocks * 512, 8192)
            cpu, mem = sample["cpu"], sample["memory"]
            assert 0 < cpu["core_count"] <= cpu["logical_cpu"]
            assert 0 <= cpu["usage"] <= 100
            assert len(cpu["per_core"]) == cpu["logical_cpu"]
            assert all(0 <= load <= 100 for load in cpu["per_core"])
            assert all(sample["disk_io"][key] >= 0 for key in ("read_rate", "write_rate"))
            assert 0 <= mem["swap_used"] <= mem["swap_total"]
            assert mem["pressure"] in ("", "normal", "warn", "critical")
            volume = sample["disks"][0]
            assert volume["path"] == str(home) and volume["total"] == sample["capacity"]
            if sys.platform == "darwin":
                assert sample["platform"].startswith("darwin")
                assert volume["mount"].startswith("/") and volume["fstype"]
            rows = sample["network"]
            assert len({row["name"] for row in rows}) == len(rows) <= 3
            assert all(row["name"] != "all" and "ip" in row for row in rows)
            routed = rows and rows[0]["name"].startswith(("utun", "tun", "ipsec", "ppp"))
            for key in ("rx", "tx"):
                values = sample["network_history"][key + "_history"]
                total = sum(row[key + "_rate_mbs"] for row in (rows[:1] if routed else rows))
                assert len(values) == n and math.isclose(values[-1], total)
            for battery in sample["batteries"]:
                assert 0 <= battery["percent"] <= 100 and 0 <= battery["capacity"] <= 100
                assert battery["cycle_count"] >= 0
            thermal = sample["thermal"]
            assert 0 <= thermal["battery_temp"] < 100 and -200 < thermal["battery_power"] < 200
            assert 0 <= sample["health_score"] <= 100
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
        verify_dashboard(Path(tmp).resolve())
    print("Native status, sensor ranges and consecutive network samples passed")
