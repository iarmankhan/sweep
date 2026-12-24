"""Read Mole audit logs from an isolated home, including rotated overrides."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from verify import BIN, put, snapshot


def check_history(home):
    ops = home / "my operations"
    audit = home / "my deletions"
    env = dict(os.environ, HOME=str(home), OPERATIONS_LOG_FILE=str(ops), MOLE_DELETE_LOG=str(audit))

    def history(*args):
        return subprocess.check_output([BIN, "history", *args], env=env, timeout=5)

    put(ops.with_suffix(".old"), b"# ========== clean run=a session started at 10:00 ==========\n"
                                 b"# ========== clean run=b session started at 10:01 ==========\n")
    put(ops, b"[10:02] [clean run=a] SKIPPED /a\n"
             b"# ========== clean run=b session ended at 10:03, 1 items, 4KB ==========\n"
             b"[10:04] [clean run=b] REMOVED /b\n")
    put(audit.with_suffix(".old"), b"10:01\ttrash\tunknown\tok\t/a\n")
    put(audit, b"10:02\ttrash\t4\tok\t/b\x1b[2J")
    before = snapshot(home)
    report = json.loads(history("--json", "--limit", "1"))
    row, = report["sessions"]
    assert row["run_id"] == "b" and row["actions"]["removed"] == row["operation_count"] == 1
    assert [entry["path"] for entry in report["deletions"]] == ["/b\x1b[2J"]
    report = json.loads(history("--json"))
    assert report["sessions"][1]["actions"]["skipped"] == 1
    assert report["deletions"][1]["size_kb"] is None
    text = history()
    assert b"/b\\x1b[2J" in text and b"/b\x1b" not in text
    assert snapshot(home) == before
    (home / "linked").symlink_to(home)
    hidden = dict(env, OPERATIONS_LOG_FILE=str(home / "linked/my operations"),
                  MOLE_DELETE_LOG=str(home / "linked/my deletions"))
    empty = json.loads(subprocess.check_output([BIN, "history", "--json"], env=hidden))
    assert empty["sessions"] == [] and empty["deletions"] == []

    # Never present duplicated actions if both rotation names point to the
    # same underlying file, even when their full paths differ.
    alias = home / "aliased"
    os.link(ops, alias)
    os.link(ops, alias.with_suffix(".old"))
    duplicate = subprocess.run([BIN, "history", "--json"], env=dict(env, OPERATIONS_LOG_FILE=str(alias)),
                               capture_output=True, timeout=5)
    assert duplicate.returncode == 1 and not duplicate.stdout and b"cannot read complete" in duplicate.stderr

    # Split a UTF-8 scalar across the 64 KiB read boundary in a log that
    # exceeds the whole-file limit. Preserve a final unterminated record.
    tail = b"\nignored\nt2\ttrash\t4\tok\t/latest"
    suffix = "雪".encode() + b"x" * (65536 - 2 - len(tail))
    with audit.open("wb") as stream:
        stream.seek(17 * 1024 * 1024)
        stream.write(b"\nt1\ttrash\t4\tok\t/" + suffix + tail)
    recent = json.loads(history("--json", "--limit", "2"))["deletions"]
    assert [row["path"] for row in recent] == ["/latest", "/" + suffix.decode()]

    # A long malformed suffix must not make an older rotated row
    # displace a valid live one. Tabs inside the final field are data.
    with audit.open("wb") as stream:
        stream.write(b"t1\t\ttrash\t4\tok\t/foo\tbar\n")
        stream.write((b"x" * 4095 + b"\n") * 4097)
        stream.write(b"t2\ttrash\t1\tok\t/latest")
    recent = json.loads(history("--json", "--limit", "2"))["deletions"]
    assert [row["path"] for row in recent] == ["/latest", "/foo\tbar"], recent
    assert recent[1]["size_kb"] == 4

    # Missing timestamps do not erase session boundaries. Order a run with
    # a blank start by its end time, but preserve the original empty field.
    put(ops, b"# ========== purge run=p session started at  ==========\n"
             b"# ========== purge run=p session ended at 11:00, 2 items, 88KB ==========\n"
             b"# ========== slim session started at 10:10 ==========\n"
             b"# ========== slim session ended at , 1 items, 7KB ==========\n"
             b"[10:20] [slim] TRASHED /next\n")
    purge, later, earlier = json.loads(history("--json", "--limit", "3"))["sessions"]
    assert (purge["run_id"], purge["started_at"], purge["ended_at"]) == ("p", "", "11:00")
    assert (later["started_at"], later["actions"]["trashed"]) == ("10:20", 1)
    assert (earlier["started_at"], earlier["operation_count"]) == ("10:10", 0)

    # Ignore non-regular inputs without following a link or blocking on a pipe.
    ops.rename(home / "target")
    ops.symlink_to(home / "target")
    audit.unlink()
    os.mkfifo(audit)
    report = json.loads(history("--json"))
    assert all(row["operation_count"] == 0 for row in report["sessions"])
    assert [entry["path"] for entry in report["deletions"]] == ["/a"]

    ops.unlink()
    # An oversized rotated operation log can hold the start and most actions
    # of a run that ends in the current file. Neither file needs a final LF.
    with ops.with_suffix(".old").open("wb") as stream:
        stream.write(b"# ========== clean run=long session started at 10:00 ==========\n")
        action = b"[10:01] [clean run=long] TRASHED /tmp/" + b"p" * 3900 + b"\n"
        stream.write(action * 4600)
        stream.write(b"[10:02] [clean run=long] SKIPPED /tmp/last")
    ops.write_bytes(b"[10:03] [clean run=long] REBUILT products\n"
                    b"# ========== clean run=long session ended at 10:04, 4600 items, 7KB ==========")
    row, = json.loads(history("--json", "--limit", "1"))["sessions"]
    assert row["started_at"] == "10:00" and row["ended_at"] == "10:04", row
    assert row["operation_count"] == 4602 and row["actions"]["trashed"] == 4600, row
    assert row["actions"]["skipped"] == row["actions"]["rebuilt"] == 1, row


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check_history(Path(tmp).resolve())
    print("Mole history import checks passed")
