"""AE-123/AE-129: a CSV reaches the .db with every value as written, read once.

Replaces the v0.7.127 tests of the pandas loader's slices: the whole-read answer
they compared against is the one AE-123 found wrong (`NA` -> NULL, `0001` -> 1,
an integer column with a blank -> REAL, a long line dropped without a word)."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

from artifact_engine.core import consolidate as C
from artifact_engine.core import tableload as T


def _load(tmp_path: Path, text: str | bytes, name: str = "artifact.csv"):
    """The CSV loaded the way consolidation loads it: (shape, rows as stored,
    declared types, storage classes)."""
    src = tmp_path / name
    if isinstance(text, bytes):
        src.write_bytes(text)
    else:
        src.write_text(text, encoding="utf-8", newline="")
    conn = sqlite3.connect(":memory:")
    T.attach_stage(conn, tmp_path / ".stage.db")
    shape = C._load_csv(conn, "t", src)
    if shape is None:
        T.detach_stage(conn, tmp_path / ".stage.db")
        return None, [], [], []
    info = conn.execute('PRAGMA table_info("t")').fetchall()
    cols = [c[1] for c in info]
    rows = conn.execute('SELECT * FROM "t"').fetchall()
    kinds = conn.execute("SELECT " + ", ".join(f'typeof("{c}")' for c in cols)
                         + ' FROM "t"').fetchall()
    T.detach_stage(conn, tmp_path / ".stage.db")
    return shape, rows, [c[2] for c in info], kinds


def _text(v):
    return None if v is None else (repr(v) if isinstance(v, float) else str(v))


def test_every_value_reads_back_as_written(tmp_path):
    """The values pandas changed (AE-123): the NA words, leading zeros and signs,
    a float's spelling, booleans. Every non-empty cell reads back as its text."""
    cells = ["NULL", "NA", "N/A", "None", "nan", "0001", "+0100", "-0", "1.50", "True",
             "False", "1e-05", "0.1", "-7", "12", "1_000", " 5", "inf"]
    text = "v\n" + "\n".join(cells) + "\n"
    _shape, rows, types, _ = _load(tmp_path, text)
    assert [_text(r[0]) for r in rows] == cells
    assert types == ["TEXT"]


def test_only_an_empty_cell_is_null(tmp_path):
    _shape, rows, _, _kinds = _load(tmp_path, 'a,b\n,""\nx,\n')
    assert rows == [(None, None), ("x", None)]


@pytest.mark.parametrize("values,decl,kind", [
    (["1", "2", "", "-4"], "INTEGER", "integer"),        # a blank no longer makes it REAL
    (["0.5", "1e-05", "", "2.25"], "REAL", "real"),
    (["1", "0.5", ""], "TEXT", "text"),                  # no type reads both back
    (["5", "1.0", "1e+16"], "TEXT", "text"),             # NUMERIC made 1.0 into 1
    (["-0.0", "0.5"], "TEXT", "text"),                   # REAL loses the sign
    (["1e+16", "0.5"], "REAL", "real"),
    (["1", "0001"], "TEXT", "text"),
    (["9223372036854775807", "1"], "INTEGER", "integer"),
    (["9223372036854775808", "1"], "TEXT", "text"),      # past 64 bits
    (["1.0", "2.50"], "TEXT", "text"),
    (["", ""], "TEXT", "null"),
])
def test_a_column_is_a_number_only_when_every_value_round_trips(tmp_path, values, decl, kind):
    _shape, rows, types, kinds = _load(tmp_path, "v,n\n" + "".join(f"{v},x\n" for v in values))
    assert types[0] == decl
    assert [_text(r[0]) for r in rows] == [v or None for v in values]
    if kind:
        assert {k[0] for k, v in zip(kinds, values) if v} <= {kind} or kind == "null"


def test_a_column_judged_in_batches_is_text_when_a_later_batch_says_so(tmp_path, monkeypatch):
    """Judged a batch at a time: a column of digits in the first and text in the
    third is TEXT, and the early values keep their spelling."""
    monkeypatch.setattr(T, "_ROWS_PER_BATCH", 2)
    _shape, rows, types, _ = _load(tmp_path, "id,n\n1,a\n2,b\n3,c\n4,d\n0005,e\n")
    assert types[0] == "TEXT"
    assert [r[0] for r in rows] == ["1", "2", "3", "4", "0005"]


def test_a_line_longer_than_the_header_is_counted_not_hidden(tmp_path):
    """pandas' `on_bad_lines="skip"` dropped it without a word: 5 rows in, 4 in."""
    shape, rows, _, _ = _load(tmp_path, "a,b\n1,2\n3,4,5\n6,7\n8\n")
    assert rows == [(1, 2), (6, 7), (8, None)]          # a short one is padded
    assert shape.skipped == 1 and shape.rows == 3


def test_the_header_is_named_as_pandas_named_it(tmp_path):
    """No table changes its columns: an empty name, a repeated one."""
    shape, _, _, _ = _load(tmp_path, "a,,a,a.1,a\n1,2,3,4,5\n")
    assert shape.columns == ["a", "Unnamed: 1", "a.2", "a.1", "a.3"]


def test_quoted_delimiters_and_line_breaks_stay_in_their_cell(tmp_path):
    _shape, rows, _, _ = _load(tmp_path, 'cmd,n\n"a,b\nc ""d""",1\n')
    assert rows == [('a,b\nc "d"', 1)]


def test_a_utf8_bom_is_not_part_of_the_first_column(tmp_path):
    shape, _, _, _ = _load(tmp_path, "﻿TimeCreated,x\n1,2\n".encode())
    assert shape.columns == ["TimeCreated", "x"]


def test_a_file_that_is_not_utf8_halfway_is_read_whole_as_latin1(tmp_path):
    body = b"user,n\n" + b"jdoe,1\n" * 50 + "Müller,2\n".encode("latin-1")
    shape, rows, _, _ = _load(tmp_path, body)
    assert shape.encoding == "latin1" and len(rows) == 51
    assert rows[-1] == ("Müller", 2)


def test_a_nul_inside_a_line_does_not_lose_the_file(tmp_path):
    """Python 3.10's csv refuses a line holding a NUL; the file is read again
    with its NULs removed instead of vanishing from the .db."""
    _shape, rows, _, _ = _load(tmp_path, b"k,v\nRun,a\x00b\nX,c\n")
    assert len(rows) == 2 and rows[1] == ("X", "c")
    expected = "ab" if sys.version_info < (3, 11) else "a\x00b"
    assert rows[0][1] == expected


def test_nothing_to_read_creates_no_table(tmp_path):
    assert _load(tmp_path, "")[0] is None
    assert _load(tmp_path, "\n\n", name="blank.csv")[0] is None


def test_an_unreadable_csv_says_so_instead_of_vanishing(tmp_path, caplog, monkeypatch):
    """A table that fails to read used to disappear from the .db with no log line,
    while the parser still reported `ok`."""
    def boom(*a, **k):
        raise MemoryError("Unable to allocate 6.4 GiB")

    monkeypatch.setattr(T, "load", boom)
    with caplog.at_level("WARNING"):
        assert _load(tmp_path, "a,b\n1,2\n", name="mft.csv")[0] is None
    msgs = "\n".join(r.getMessage() for r in caplog.records)
    assert "mft.csv" in msgs and "MemoryError" in msgs


def test_the_delimiter_is_not_fooled_by_a_hostile_cell(tmp_path):
    """A semicolon-dense payload in a quoted cell outvoting the real commas
    collapsed the table to one column, and nothing raised."""
    shape, rows, _, _ = _load(tmp_path,
        "timestamp,client,method,path,status,query\n"
        '2026-01-01T00:00:01,10.0.0.5,GET,/index.php,200,"id=1;WAITFOR;SELECT;a;b;c;d;e;f;g;h"\n'
        '2026-01-01T00:00:02,10.0.0.6,GET,/admin,404,"x=1;y=2;z=3;p=4;q=5;r=6;s=7;t=8;u=9"\n')
    assert shape.columns == ["timestamp", "client", "method", "path", "status", "query"]
    assert len(rows) == 2


def test_a_semicolon_file_is_still_detected(tmp_path):
    shape, _, _, _ = _load(tmp_path, "host;user;when\nHOST-01;jdoe;2026-01-01\n")
    assert shape.columns == ["host", "user", "when"]


def test_build_writes_the_table_and_counts_what_it_could_not(tmp_path):
    from artifact_engine.core.detector import Machine

    host = tmp_path / "HOST-01"
    (host / "CSVs" / "Filesystem").mkdir(parents=True)
    (host / "CSVs" / "Filesystem" / "art_mft.csv").write_text(
        "EntryNumber,FileName,InUse\n" + "".join(f"{i},f{i:04d},True\n" for i in range(9))
        + "9,f0009,True,extra\n", encoding="utf-8")
    m = Machine(name="HOST-01", os="windows", collector="kape", profile_id="windows_kape",
                path=host)
    dropped: dict[str, int] = {}
    assert C.build(m, emit_xlsx=False, dropped=dropped) == []
    assert dropped == {"art_mft": 1}
    conn = sqlite3.connect(host / "HOST-01.db")
    rows = conn.execute('SELECT * FROM "art_mft"').fetchall()
    conn.close()
    assert rows == [(i, f"f{i:04d}", "True") for i in range(9)]
    assert not list(host.glob(".*aeng-stage*"))         # the stage is gone


def test_a_digit_string_past_python_s_limit_is_text_not_a_lost_table(tmp_path):
    """int() refuses a string of more than 4,300 digits: the ValueError lost the
    whole table (found by review)."""
    _, rows, types, _ = _load(tmp_path, "v\n1\n" + "9" * 5000 + "\n")
    assert types == ["TEXT"] and rows[1][0] == "9" * 5000


def test_an_unreadable_csv_makes_the_unit_incomplete(tmp_path, monkeypatch):
    """Said in the log only, from a pool worker it reached no one: the table was
    missing and the verdict complete (found by review)."""
    from artifact_engine.core.detector import Machine

    host = tmp_path / "HOST-01"
    (host / "CSVs").mkdir(parents=True)
    (host / "CSVs" / "art_a.csv").write_text("a\n1\n", encoding="utf-8")

    def boom(*a, **k):
        raise MemoryError("no room")

    monkeypatch.setattr(T, "load", boom)
    m = Machine(name="HOST-01", os="windows", collector="kape", profile_id="windows_kape",
                path=host)
    not_built = C.build(m, emit_xlsx=False)
    assert len(not_built) == 1 and "art_a.csv" in not_built[0]


def test_a_merged_column_keeps_each_volume_s_spelling(tmp_path):
    """A column REAL in one volume and TEXT in another is TEXT; staged typed, the
    REAL ones came back in SQLite's spelling: `0.30000000000000004` as `0.3`,
    a different number that the whole-row dedup could fold into another row
    (found by review). Integers in one volume and floats in another: TEXT too."""
    a, b = tmp_path / "C", tmp_path / "VSS1"
    a.mkdir()
    b.mkdir()
    (a / "x.csv").write_text("k,v,n\n1,0.30000000000000004,7\n2,1e-05,8\n",
                             encoding="utf-8")
    (b / "x.csv").write_text("k,v,n\n3,abc,2.5\n1,0.3,0.5\n", encoding="utf-8")
    conn = sqlite3.connect(":memory:")
    T.attach_stage(conn, tmp_path / ".stage.db")
    C._fold_group(conn, "x", [("C", a / "x.csv"), ("VSS1", b / "x.csv")],
                  {"C": a, "VSS1": b})
    rows = sorted(conn.execute('SELECT k, v, n FROM "x"').fetchall(), key=str)
    T.detach_stage(conn, tmp_path / ".stage.db")
    assert sorted(map(tuple, rows), key=str) == sorted(
        [(1, "0.30000000000000004", "7"), (2, "1e-05", "8"), (3, "abc", "2.5"),
         (1, "0.3", "0.5")], key=str)


def test_a_cached_unit_still_says_what_is_not_in_it(tmp_path):
    """The marker keeps the dropped lines: a re-run that finds the unit unchanged
    reports them again, instead of a clean verdict over the same incomplete .db."""
    from artifact_engine.core.detector import Machine

    host = tmp_path / "HOST-01"
    (host / "CSVs").mkdir(parents=True)
    (host / "CSVs" / "art_a.csv").write_text("a,b\n1,2\n3,4,5\n", encoding="utf-8")
    m = Machine(name="HOST-01", os="windows", collector="kape", profile_id="windows_kape",
                path=host)
    unit = C.plan_units([(m, [])])[0][0]
    first = C.build_unit(unit, emit_xlsx=False)
    again = C.build_unit(unit, emit_xlsx=False)
    assert first["dropped"] == {"art_a": 1}
    assert again.get("cached") and again["dropped"] == {"art_a": 1}


def test_the_report_names_the_tables_lines_are_missing_from():
    from artifact_engine.core import report

    lines = report._dropped_block({"art_a": 2, "art_b": 1})
    assert "NOT IN THE .db: 3 line(s)" in lines[1]
    assert lines[2:] == ["  art_a: 2", "  art_b: 1"]


def test_tables_loaded_in_parallel_are_the_ones_loaded_in_turn(tmp_path, monkeypatch):
    """AE-129: each CSV loaded by a worker into a database of its own and copied
    in order: the same tables (two files of one name included), declared types,
    rows, dropped lines and unreadable files as a build that loads them in turn."""
    from artifact_engine.core.detector import Machine

    def host(root: Path) -> Machine:
        h = root / "HOST-01"
        (h / "CSVs" / "EventLogs").mkdir(parents=True)
        (h / "CSVs" / "Other").mkdir(parents=True)
        (h / "CSVs" / "EventLogs" / "art_x.csv").write_text("a,b\n1,True\n2,0001\n",
                                                            encoding="utf-8")
        (h / "CSVs" / "Other" / "art_x.csv").write_text("c\n0.5\n", encoding="utf-8")
        (h / "CSVs" / "art_long.csv").write_text("a\n1\n2,3\n", encoding="utf-8")
        (h / "CSVs" / "bad.csv").mkdir()                 # a CSV that cannot be opened
        (h / "JSONs").mkdir()
        (h / "JSONs" / "services.json").write_text('[{"name": "svc", "pid": 4}]',
                                                   encoding="utf-8")
        return Machine(name="HOST-01", os="windows", collector="kape",
                       profile_id="windows_kape", path=h)

    def dump(db: Path):
        conn = sqlite3.connect(db)
        try:
            names = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            return {n: (conn.execute(f'PRAGMA table_info("{n}")').fetchall(),
                        conn.execute(f'SELECT * FROM "{n}" ORDER BY rowid').fetchall())
                    for n in names}
        finally:
            conn.close()

    pools = []
    real = C._parts
    monkeypatch.setattr(C, "_parts", lambda *a: (pools.append(a[3]), real(*a))[1])
    got = {}
    for workers in (1, 3):
        m = host(tmp_path / f"w{workers}")
        dropped: dict[str, int] = {}
        not_built = C.build(m, emit_xlsx=False, dropped=dropped, workers=workers)
        got[workers] = (dump(m.path / "HOST-01.db"), dropped,
                        [x.split(" (")[0] for x in not_built])
        assert not (m.path / "CSVs" / ".aeng-parts").exists()
    assert pools == [3], "the second build did not load in parallel"
    assert got[3] == got[1]
    assert set(got[1][0]) >= {"art_x", "art_x_1", "art_long", "art_lr_services"}
    assert got[1][1] == {"art_long": 1} and got[1][2] == ["bad.csv: unreadable, not in the .db"]


def test_a_table_that_fails_its_copy_costs_that_table_only(tmp_path, monkeypatch):
    """AE-129: a worker's table that cannot be copied into the unit's .db is said
    and left out, as a failed serial load is; the other tables are built, and no
    worker's part outlives the build."""
    from artifact_engine.core.detector import Machine

    h = tmp_path / "HOST-01"
    (h / "CSVs").mkdir(parents=True)
    for i in range(6):
        (h / "CSVs" / f"art_{i}.csv").write_text("a\n1\n2\n", encoding="utf-8")
    m = Machine(name="HOST-01", os="windows", collector="kape", profile_id="windows_kape",
                path=h)
    real = C._copy_part

    def copy(conn, db, name):
        if name == "art_2":
            real(conn, db, name)            # the table made, then the failure
            raise sqlite3.OperationalError("disk I/O error")
        real(conn, db, name)

    monkeypatch.setattr(C, "_copy_part", copy)
    not_built = C.build(m, emit_xlsx=False, workers=2)
    assert [x.split(" (")[0] for x in not_built] == ["art_2.csv: not in the .db"]
    conn = sqlite3.connect(h / "HOST-01.db")
    try:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert {f"art_{i}" for i in range(6)} - names == {"art_2"}
    assert not (h / "CSVs" / ".aeng-parts").exists()


def test_a_build_that_stops_leaves_no_parts_behind(tmp_path, monkeypatch):
    """AE-129: when the build stops early, the pool's pending tables are cancelled
    and those already running finish before the parts folder is removed: no copy
    of an input is left in the case."""
    from artifact_engine.core.detector import Machine

    h = tmp_path / "HOST-01"
    (h / "CSVs").mkdir(parents=True)
    body = "a,b\n" + "".join(f"{i},x{i}\n" for i in range(20000))
    for i in range(8):
        (h / "CSVs" / f"art_{i}.csv").write_text(body, encoding="utf-8")
    m = Machine(name="HOST-01", os="windows", collector="kape", profile_id="windows_kape",
                path=h)

    def boom(*a):
        raise KeyboardInterrupt

    monkeypatch.setattr(C, "_copy_part", boom)
    with pytest.raises(KeyboardInterrupt):
        C.build(m, emit_xlsx=False, workers=2)
    assert not (h / "CSVs" / ".aeng-parts").exists()


def test_a_copy_that_fails_mid_insert_lets_go_of_the_part(tmp_path):
    """AE-129: a copy that fails inside its transaction is rolled back before the
    part is detached (SQLite refuses a DETACH mid-transaction), so the part file
    is removed and the next table can be copied."""

    class Failing(sqlite3.Connection):
        def execute(self, sql, *a):
            cur = super().execute(sql, *a)
            if sql.startswith("INSERT"):
                raise sqlite3.OperationalError("disk I/O error")
            return cur

    part = tmp_path / "part0.db"
    src = sqlite3.connect(part)
    src.execute("CREATE TABLE t (a INTEGER)")
    src.executemany("INSERT INTO t VALUES (?)", [(1,), (2,)])
    src.commit()
    src.close()
    conn = sqlite3.connect(tmp_path / "unit.db", factory=Failing)
    try:
        with pytest.raises(sqlite3.OperationalError, match="disk I/O"):
            C._copy_part(conn, part, "art_x")
        assert not part.exists()
        assert [r[1] for r in conn.execute("PRAGMA database_list")] == ["main"]
        assert conn.execute("SELECT COUNT(*) FROM art_x").fetchone()[0] == 0
    finally:
        conn.close()
