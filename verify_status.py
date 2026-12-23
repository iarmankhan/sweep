"""Check native status and watch behavior without logging host-specific data."""
import json
import math
from pathlib import Path
import select
import subprocess
import sys
import tempfile

from verify import BIN


def verify(home):
    proc = subprocess.Popen([BIN, "status", home, "--watch", "--interval", "40ms"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        # Keep a rolling stream, not just repeated single snapshots.
        for n in range(1, 4):
            assert select.select([proc.stdout], [], [], 10)[0], "no status update"
            sample = json.loads(proc.stdout.readline())
            cpu, mem = sample["cpu"], sample["memory"]
            assert 0 < cpu["core_count"] <= cpu["logical_cpu"]
            assert 0 <= cpu["usage"] <= 100
            if not cpu["per_core_estimated"]:
                assert len(cpu["per_core"]) == cpu["logical_cpu"]
                assert all(0 <= load <= 100 for load in cpu["per_core"])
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
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp).resolve())
    print("Native status, sensor ranges and consecutive network samples passed")
