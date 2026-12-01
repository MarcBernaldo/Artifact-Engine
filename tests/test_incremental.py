"""AE-129 (b): a unit whose inputs changed in part reloads only those tables.

Every test builds the same unit twice -- once incrementally over the last
build's .db, once in full from the same inputs -- and asks for the same .db,
counts and verdict. Values are invented."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from artifact_engine.core import consolidate
from artifact_engine.core.consolidate import Unit
from artifact_engine.core.detector import Machine, Volume

BASE = {
    "EventLogs/art_logons.csv": "timestamp_utc,user,host\n2026-01-01T00:00:00Z,jdoe,HOST-01\n",
    "Execution/art_runs.csv": "when_utc,exe\n2026-01-01,cmd.exe\n2026-01-02,a,b\n",
    "Execution/art_tasks.csv": "name,cmd\nt1,x.exe\n",
    "alert_win_test.csv": "timestamp_utc,level,rule,description\n"
                          "2026-01-01T00:00:00Z,high,R1,example\n",
}


def _plain(root: Path, files: dict[str, str]) -> Unit:
    for rel, text in files.items():
        f = root / "CSVs" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    m = Machine("HOST-01", "windows", "kape", "windows_kape", root, "src",
                [Volume("C", root, True)])
    return Unit(name="HOST-01", path=root, members=[m], labels=["live"])


def _dump(db: Path) -> dict:
    conn = sqlite3.connect(db)
    try:
        objs = sorted(conn.execute("SELECT type, name, tbl_name FROM sqlite_master "
                                   "WHERE name NOT LIKE 'sqlite_%'").fetchall())
        tables = [n for t, n, _ in objs if t == "table"]
        return {"objects": objs,
                "rows": {n: (conn.execute(f'PRAGMA table_info("{n}")').fetchall(),
                             conn.execute(f'SELECT * FROM "{n}" ORDER BY rowid').fetchall())
                         for n in tables}}
    finally:
        conn.close()


def _apply(root: Path, change: dict[str, str | None]) -> None:
    for rel, text in change.items():
        f = root / "CSVs" / rel
        if text is None:
            f.unlink()
        else:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text, encoding="utf-8")


def _twice(tmp_path: Path, change: dict[str, str | None]):
    """(incremental stats, its .db) and (full stats, its .db) for `change`."""
    inc = _plain(tmp_path / "inc", BASE)
    consolidate.build_unit(inc, emit_xlsx=False)
    _apply(inc.path, change)
    st_inc = consolidate.build_unit(inc, emit_xlsx=False)
    full = _plain(tmp_path / "full", BASE)
    _apply(full.path, change)
    st_full = consolidate.build_unit(full, emit_xlsx=False)
    return st_inc, _dump(inc.output(".db")), st_full, _dump(full.output(".db"))


@pytest.mark.parametrize("change", [
    {"Execution/art_tasks.csv": "name,cmd\nt1,x.exe\nt2,y.exe\n"},          # changed
    {"Execution/art_tasks.csv": None},                                       # removed
    {"Other/art_new.csv": "k\n1\n"},                                         # added
    {"alert_win_test.csv": None},                                            # a view's table
    {"Execution/art_runs.csv": "when_utc,exe\n2026-01-03,a,b,c\n"},         # dropped lines
])
def test_reloading_the_changed_tables_gives_the_db_a_full_build_gives(tmp_path, change):
    st_inc, db_inc, st_full, db_full = _twice(tmp_path, change)
    assert db_inc == db_full
    assert st_inc["dropped"] == st_full["dropped"]
    assert st_inc["not_built"] == st_full["not_built"] == []
    assert st_inc["reused"] >= 2, "nothing was kept: the build was not incremental"


def test_a_change_that_moves_the_names_builds_in_full(tmp_path):
    """A new `A/art_logons.csv` sorts before `EventLogs/art_logons.csv` and takes
    the name the unchanged table had: nothing can be kept under its old name."""
    st_inc, db_inc, _st_full, db_full = _twice(tmp_path, {"A/art_logons.csv": "x\n1\n"})
    assert db_inc == db_full
    assert st_inc["reused"] == 0


def test_a_unit_whose_db_was_touched_is_built_in_full(tmp_path):
    u = _plain(tmp_path, BASE)
    consolidate.build_unit(u, emit_xlsx=False)
    conn = sqlite3.connect(u.output(".db"))
    conn.execute("CREATE TABLE notes (x)")
    conn.commit()
    conn.close()
    _apply(u.path, {"Execution/art_tasks.csv": "name,cmd\nt9,z.exe\n"})
    st = consolidate.build_unit(u, emit_xlsx=False)
    assert st["reused"] == 0
    assert "notes" not in _dump(u.output(".db"))["rows"]


def test_a_row_edited_in_a_kept_table_is_not_kept(tmp_path):
    """Only the .db the marker was written for is built on: a row changed by
    hand in a table whose input did not change comes back as its input says."""
    u = _plain(tmp_path, BASE)
    consolidate.build_unit(u, emit_xlsx=False)
    conn = sqlite3.connect(u.output(".db"))
    conn.execute("UPDATE art_logons SET user = 'nobody'")
    conn.commit()
    conn.close()
    _apply(u.path, {"Execution/art_tasks.csv": "name,cmd\nt9,z.exe\n"})
    st = consolidate.build_unit(u, emit_xlsx=False)
    assert st["reused"] == 0
    assert _dump(u.output(".db"))["rows"]["art_logons"][1] == [
        ("2026-01-01T00:00:00Z", "jdoe", "HOST-01")]


def test_a_db_with_a_table_the_marker_does_not_know_is_built_in_full(tmp_path):
    """A .db's size and time can be put back as they were; its tables are
    checked too."""
    u = _plain(tmp_path, BASE)
    consolidate.build_unit(u, emit_xlsx=False)
    db = u.output(".db")
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE notes (x)")
    conn.commit()
    conn.close()
    marker = consolidate._marker(u)
    m = json.loads(marker.read_text(encoding="utf-8"))
    m["db_stat"] = consolidate._db_stat(u)          # as if size and time matched
    marker.write_text(json.dumps(m), encoding="utf-8")
    _apply(u.path, {"Execution/art_tasks.csv": "name,cmd\nt9,z.exe\n"})
    st = consolidate.build_unit(u, emit_xlsx=False)
    assert st["reused"] == 0
    assert "notes" not in _dump(db)["rows"]


def test_an_xlsx_build_is_always_in_full(tmp_path):
    u = _plain(tmp_path, BASE)
    consolidate.build_unit(u, emit_xlsx=True)
    _apply(u.path, {"Execution/art_tasks.csv": "name,cmd\nt9,z.exe\n"})
    assert consolidate.build_unit(u, emit_xlsx=True)["reused"] == 0


def test_a_build_that_stops_leaves_no_marker(tmp_path, monkeypatch):
    """The marker vouches for the outputs: it goes before they are rewritten,
    so a build that dies part way is not taken for a finished one."""
    u = _plain(tmp_path, BASE)
    consolidate.build_unit(u, emit_xlsx=False)

    def boom(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(consolidate, "_load_csv", boom)
    with pytest.raises(KeyboardInterrupt):
        consolidate.build_unit(u, emit_xlsx=False, force=True)
    assert not consolidate._marker(u).exists()


# --- merged units ---------------------------------------------------------------

VOLS = {"C": {"EventLogs/evtx_Security.csv": "a,b\n1,x\n2,y\n",
              "Registry/art_reg_run.csv": "k,v\n1,a\n",
              "Registry/art_empty.csv": "k,v\n"},
        "VSS1": {"EventLogs/evtx_Security.csv": "a,b\n1,x\n3,z,extra\n4,w\n"},
        "VSS2": {"Registry/art_reg_run.csv": "k,v\n1,a\n2,b\n",
                 "Other/art_only2.csv": "q\n7\n"}}
COUNTS = ("rows", "artifacts", "unique", "total_rows", "merged_rows", "tables", "dropped")


def _merged(root: Path, vols) -> Unit:
    from tests.test_merge_vss import _host, _unit
    return _unit(_host(root, vols))


@pytest.mark.parametrize("label, rel, text", [
    ("VSS2", "Registry/art_reg_run.csv", "k,v\n1,a\n5,e\n"),     # one volume of a fold
    ("VSS2", "Other/art_only2.csv", None),                        # a table gone
    ("VSS1", "Registry/art_reg_run.csv", "k,v\n9,i\n"),          # a volume joins a fold
])
def test_a_merged_unit_reloads_only_its_changed_artifacts(tmp_path, label, rel, text):
    out = {}
    for mode in ("inc", "full"):
        unit = _merged(tmp_path / mode, VOLS)
        if mode == "inc":
            consolidate.build_unit(unit, emit_xlsx=False)
        f = unit.members[list(unit.labels).index(label)].path / "CSVs" / rel
        if text is None:
            f.unlink()
        else:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text, encoding="utf-8")
        st = consolidate.build_unit(unit, emit_xlsx=False)
        out[mode] = (_dump(unit.output(".db")), {k: st[k] for k in COUNTS}, st["reused"])
    assert out["inc"][:2] == out["full"][:2]
    assert out["inc"][2] >= 1 and out["full"][2] == 0


def test_an_unchanged_merged_unit_reports_the_counts_it_was_built_with(tmp_path):
    """A merged unit found unchanged wrote its report with every count at zero:
    the counts now come from the marker."""
    unit = _merged(tmp_path, VOLS)
    first = consolidate.build_unit(unit, emit_xlsx=False)
    again = consolidate.build_unit(unit, emit_xlsx=False)
    assert again.get("cached")
    assert {k: again[k] for k in COUNTS} == {k: first[k] for k in COUNTS}
    assert first["total_rows"] > 0


def test_two_names_that_differ_only_in_case_are_two_tables(tmp_path):
    """SQLite compares table names without case: `Foo` and `foo` were one table,
    the second written dropping the first, in a full build too."""
    u = _plain(tmp_path / "u", {"a/Foo.csv": "k\nA1\n", "b/foo.csv": "k\nB1\n"})
    consolidate.build_unit(u, emit_xlsx=False)
    rows = _dump(u.output(".db"))["rows"]
    assert sorted(r for _cols, r in rows.values()) == [[("A1",)], [("B1",)]]


def test_a_case_only_name_clash_rebuilt_in_part_is_the_full_build(tmp_path):
    files = {"a/Foo.csv": "k\nA1\n", "b/foo.csv": "k\nB1\n"}
    inc = _plain(tmp_path / "inc", files)
    consolidate.build_unit(inc, emit_xlsx=False)
    _apply(inc.path, {"a/Foo.csv": "k\nA2\n"})
    st = consolidate.build_unit(inc, emit_xlsx=False)
    full = _plain(tmp_path / "full", files)
    _apply(full.path, {"a/Foo.csv": "k\nA2\n"})
    consolidate.build_unit(full, emit_xlsx=False)
    assert _dump(inc.output(".db")) == _dump(full.output(".db"))
    assert st["reused"] == 1


def test_a_db_open_in_another_program_is_left_as_it_was(tmp_path):
    """An open .db cannot be deleted, so a full build leaves it whole and says
    it is locked; an incremental one must not write into it instead -- above
    all one that would then have to start over in full."""
    u = _plain(tmp_path, BASE)
    consolidate.build_unit(u, emit_xlsx=False)
    before = _dump(u.output(".db"))
    _apply(u.path, {"A/art_logons.csv": "x\n1\n",
                    "Execution/art_tasks.csv": "name,cmd\nt9,z.exe\n"})
    with open(u.output(".db"), "rb"):
        st = consolidate.build_unit(u, emit_xlsx=False)
    assert [x.split(":")[1].strip().split(",")[0] for x in st["not_built"]] == ["locked"]
    assert _dump(u.output(".db")) == before
