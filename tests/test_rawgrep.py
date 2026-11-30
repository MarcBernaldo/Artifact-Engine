"""`aeng sweep --raw`: every evidence file of every machine, read byte by byte (AE-135)."""
import gzip
import json
import sqlite3
from pathlib import Path

import pytest

from artifact_engine.core import memgrep, rawgrep
from artifact_engine.core import sweep as S


@pytest.fixture(autouse=True)
def _one_process(monkeypatch):
    """In-process, so a patched chunk size reaches the search."""
    monkeypatch.setattr(rawgrep, "workers", lambda: 1)


def _machine(folder: Path, name: str) -> Path:
    """A machine folder as `aeng run` leaves it: evidence, and the run's outputs."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.txt").write_text("10.0.0.5 in the report", encoding="utf-8")
    (folder / "run.json").write_text(json.dumps({"machine": name, "runs": []}), encoding="utf-8")
    (folder / "CSVs").mkdir(exist_ok=True)
    (folder / "CSVs" / "evtx.csv").write_text("10.0.0.5\n", encoding="utf-8")
    conn = sqlite3.connect(folder / f"{name}.db")
    conn.execute('CREATE TABLE "t" ("c" TEXT)')
    conn.execute("INSERT INTO t VALUES ('nothing here')")
    conn.commit()
    conn.close()
    return folder


def _evtx(path: Path, *texts: str) -> None:
    """A binary file with UTF-16LE strings in it, as an EVTX or a hive keeps them."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"ElfChnk\x00\x00\x00" + b"\x00\x00".join(
        t.encode("utf-16-le") for t in texts) + b"\x00" * 64)


def _raw_hits(result):
    return sorted((h.machine, h.column.split(" @")[0].replace("\\", "/"), h.needle, h.count)
                  for h in result.hits if h.table == "raw_file")


def test_a_value_no_table_carries_is_found_in_the_evidence(tmp_path):
    """The point of it: the address sits in an event's free text, which no column
    holds. Found as UTF-16LE, counted in the file, and not inside a longer address;
    the engine's own outputs (report, CSVs, the .db) are not evidence."""
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    _evtx(m / "Windows" / "System32" / "winevt" / "Logs" / "Security.evtx",
          "logon from 10.0.0.5", "again 10.0.0.5", "not 10.0.0.50")
    result = S.sweep(tmp_path, ["10.0.0.5"], raw=True)
    assert [h for h in result.hits if h.table != "raw_file"] == []
    assert _raw_hits(result) == [
        ("HOST-01", "Windows/System32/winevt/Logs/Security.evtx", "10.0.0.5", 2)]
    assert result.hits[0].column.endswith("utf16le")
    assert result.raw_read["HOST-01"][0] == 1
    assert result.clean


def test_without_raw_the_evidence_is_not_read(tmp_path):
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    _evtx(m / "Security.evtx", "10.0.0.5")
    assert S.sweep(tmp_path, ["10.0.0.5"]).hits == []


def test_a_gzip_file_is_read_inflated_across_its_pieces(tmp_path, monkeypatch):
    """Rotated Linux logs are gzip: their bytes are not their text. Inflated piece
    by piece, a value straddling two pieces is found once and counted once."""
    monkeypatch.setattr(memgrep, "CHUNK", 64)
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    log = m / "var" / "log" / "auth.log.2.gz"
    log.parent.mkdir(parents=True)
    text = ("x" * 59 + " 10.0.0.5 ") + ("y" * 200) + " jdoe 10.0.0.5 end"
    log.write_bytes(gzip.compress(text.encode()))
    result = S.sweep(tmp_path, ["10.0.0.5", "jdoe"], raw=True)
    assert _raw_hits(result) == [("HOST-01", "var/log/auth.log.2.gz", "10.0.0.5", 2),
                                 ("HOST-01", "var/log/auth.log.2.gz", "jdoe", 1)]
    assert result.raw_partial == {}


def test_a_gzip_cut_short_is_searched_up_to_the_break_and_said(tmp_path):
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    whole = gzip.compress(("jdoe logged in " * 50000).encode())
    (m / "auth.log.3.gz").write_bytes(whole[:len(whole) // 2])
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert _raw_hits(result)[0][:3] == ("HOST-01", "auth.log.3.gz", "jdoe")
    assert result.raw_partial == {"HOST-01": 1}
    assert result.clean
    assert any(r[0] == "raw_partial" for r in S.csv_rows(result, ["jdoe"]))


def test_a_compressed_container_is_counted_and_passed_over(tmp_path):
    """A zip's bytes are not its text: searching them is a slow way to find nothing,
    and the sweep says it did not look inside."""
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    (m / "kape.zip").write_bytes(b"PK\x03\x04 10.0.0.5")
    result = S.sweep(tmp_path, ["10.0.0.5"], raw=True)
    assert _raw_hits(result) == []
    assert result.raw_compressed == {"HOST-01": 1}
    assert any(r[0] == "raw_skipped" for r in S.csv_rows(result, ["10.0.0.5"]))


def test_a_machine_inside_another_is_searched_once_under_its_own_name(tmp_path):
    """A snapshot found as its own machine sits inside the live volume's folder:
    its files are its hits, not the live machine's too."""
    live = _machine(tmp_path / "HOST-01", "HOST-01")
    snap = _machine(live / "VSS1", "HOST-01_VSS1")
    _evtx(snap / "old.evtx", "jdoe")
    _evtx(live / "new.evtx", "jdoe")
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert _raw_hits(result) == [("HOST-01", "new.evtx", "jdoe", 1),
                                 ("HOST-01_VSS1", "old.evtx", "jdoe", 1)]


def test_a_file_that_cannot_be_read_leaves_the_machine_not_fully_searched(tmp_path, monkeypatch):
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    _evtx(m / "a.evtx", "jdoe")
    _evtx(m / "locked.evtx", "jdoe")
    real = memgrep._scan

    def scan(path, needles, lo, hi):
        if Path(path).name == "locked.evtx":
            return memgrep.ImageResult(counts=dict.fromkeys(needles, 0),
                                       error="PermissionError: in use")
        return real(path, needles, lo, hi)

    monkeypatch.setattr(memgrep, "_scan", scan)
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert _raw_hits(result) == [("HOST-01", "a.evtx", "jdoe", 1)]
    assert not result.clean
    assert [m for m, why in result.unreadable if why.startswith("raw:")] == ["HOST-01"]


def test_a_value_in_too_many_files_is_counted_past_the_list(tmp_path, monkeypatch):
    monkeypatch.setattr(rawgrep, "MAX_FILES", 2)
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    for i in range(5):
        _evtx(m / f"{i}.evtx", "jdoe")
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert len(_raw_hits(result)) == 2
    assert result.raw_unlisted == {("HOST-01", "jdoe"): 3}


def test_the_csv_carries_how_many_times_a_file_holds_the_value(tmp_path):
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    _evtx(m / "a.evtx", "jdoe", "jdoe", "jdoe")
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    rows = S.csv_rows(result, ["jdoe"])
    assert all(len(r) == len(S.SWEEP_CSV_COLUMNS) for r in rows)
    hit = next(r for r in rows if r[0] == "hit")
    assert (hit[3], hit[-1]) == ("raw_file", "3")


def test_gzip_members_one_after_another_are_all_read(tmp_path, monkeypatch):
    """`cat a.gz b.gz` and some rotators make one file of several gzip members;
    the second begins wherever the first ended -- here exactly where a read
    block does, so nothing of it is left over from the first member's read."""
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    first = gzip.compress(b"x" * 5000)
    monkeypatch.setattr(rawgrep, "_READ", len(first))
    (m / "syslog.1.gz").write_bytes(first + gzip.compress(b" jdoe "))
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert _raw_hits(result) == [("HOST-01", "syslog.1.gz", "jdoe", 1)]
    assert result.raw_partial == {}


def test_the_engines_own_database_is_not_evidence(tmp_path):
    """The value is in the machine's .db because a parser put it there: a table
    hit, never a raw one, or every table hit would be told twice."""
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    conn = sqlite3.connect(m / "HOST-01.db")
    conn.execute("INSERT INTO t VALUES ('jdoe')")
    conn.commit()
    conn.close()
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert [h.table for h in result.hits] == ["t"]


def test_several_processes_find_what_one_does(tmp_path, monkeypatch):
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    for i in range(3):
        _evtx(m / f"{i}.evtx", "jdoe", "x", "jdoe")
    (m / "auth.log.1.gz").write_bytes(gzip.compress(b"jdoe"))
    one = _raw_hits(S.sweep(tmp_path, ["jdoe"], raw=True))
    monkeypatch.setattr(rawgrep, "workers", lambda: 2)
    assert _raw_hits(S.sweep(tmp_path, ["jdoe"], raw=True)) == one
    assert len(one) == 4


def test_the_command_reads_the_evidence_with_raw(tmp_path, caplog):
    import argparse
    import logging

    from artifact_engine import cli
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    _evtx(m / "Security.evtx", "jdoe", "jdoe")
    with caplog.at_level(logging.INFO, logger="aeng"):
        rc = cli.cmd_sweep(argparse.Namespace(
            path=str(tmp_path), value=["jdoe"], ioc_file=[], csv=None, verbose=False,
            include_collection=False, memory=False, raw=True))
    text = " ".join(r.message for r in caplog.records)
    assert rc == 0
    assert "jdoe in raw_file.Security.evtx x2" in text
    assert "1 evidence file(s) read" in text


def test_a_gzip_corrupt_midway_keeps_what_came_before(tmp_path):
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    bad = gzip.compress(b"later")[:10] + bytes([255]) * 64     # a reserved block type
    (m / "messages.2.gz").write_bytes(gzip.compress(b"jdoe") + bad)
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert _raw_hits(result) == [("HOST-01", "messages.2.gz", "jdoe", 1)]
    assert result.raw_partial == {"HOST-01": 1}


def test_damage_inside_a_gzip_member_keeps_the_text_before_it(tmp_path):
    """A flipped byte in the middle of one member: what inflated before it is
    searched, not thrown away with the error (found by review)."""
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    data = bytearray(gzip.compress(b"jdoe logged in from 10.0.0.5\n" * 20000))
    data[len(data) // 2] ^= 0xFF
    (m / "auth.log.4.gz").write_bytes(bytes(data))
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    hits = _raw_hits(result)
    assert hits and hits[0][:3] == ("HOST-01", "auth.log.4.gz", "jdoe")
    assert hits[0][3] > 1000
    assert result.raw_partial == {"HOST-01": 1}


def test_a_member_whose_first_byte_ends_a_read_block_is_read(tmp_path, monkeypatch):
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    first = gzip.compress(b"x" * 10)
    monkeypatch.setattr(rawgrep, "_READ", len(first) + 1)
    (m / "syslog.2.gz").write_bytes(first + gzip.compress(b" jdoe "))
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert _raw_hits(result) == [("HOST-01", "syslog.2.gz", "jdoe", 1)]
    assert result.raw_partial == {}


def test_a_memory_image_is_not_a_disk_machines_evidence(tmp_path):
    """A machine detected at the root, and a memory unit beside it: its database
    lies in the same folder. Taken for a machine, it walked the root again, took
    every hit under its own name with the count doubled, and read the image as
    a disk file (found by review)."""
    _machine(tmp_path, "HOST-01")
    _evtx(tmp_path / "Security.evtx", "jdoe")
    (tmp_path / "mem.raw").write_bytes(b" jdoe " * 10)
    unit = tmp_path / "mem_memory"
    unit.mkdir()
    (unit / "memory.image").write_text("mem.raw", encoding="utf-8")
    conn = sqlite3.connect(tmp_path / "mem_memory.db")
    conn.execute('CREATE TABLE "t" ("c" TEXT)')
    conn.commit()
    conn.close()
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert _raw_hits(result) == [("HOST-01", "Security.evtx", "jdoe", 1)]
    assert set(result.raw_read) == {"HOST-01"}


def test_two_databases_in_one_folder_read_its_evidence_once(tmp_path):
    """A machine renamed after a run keeps the old-name database beside the new
    one: one folder, read once, under the name its run.json gives."""
    m = _machine(tmp_path / "HOST-01", "HOST-01")
    conn = sqlite3.connect(m / "OLDNAME.db")
    conn.execute('CREATE TABLE "t" ("c" TEXT)')
    conn.commit()
    conn.close()
    _evtx(m / "Security.evtx", "jdoe")
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert _raw_hits(result) == [("HOST-01", "Security.evtx", "jdoe", 1)]


def test_a_case_of_memory_alone_has_no_disk_evidence_to_read(tmp_path):
    """A memory unit's database lies beside its folder: that folder is not a
    machine's evidence, and `--memory` is what reads the image."""
    (tmp_path / "mem.raw").write_bytes(b" jdoe ")
    (tmp_path / "notes.txt").write_text("jdoe", encoding="utf-8")
    unit = tmp_path / "mem_memory"
    unit.mkdir()
    (unit / "memory.image").write_text("mem.raw", encoding="utf-8")
    conn = sqlite3.connect(tmp_path / "mem_memory.db")
    conn.execute('CREATE TABLE "t" ("c" TEXT)')
    conn.commit()
    conn.close()
    result = S.sweep(tmp_path, ["jdoe"], raw=True)
    assert result.raw_read == {} and _raw_hits(result) == []
