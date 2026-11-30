"""Searching a whole case for what one machine taught you."""
import json
import sqlite3
import sys
from pathlib import Path

import pytest

from artifact_engine.core import sweep as S


def _machine(root: Path, name: str, rows: dict[str, list[tuple]]) -> Path:
    """A machine folder with the consolidated database `aeng run` leaves in it."""
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "report.txt").write_text("", encoding="utf-8")      # a run's outputs beside it
    db = d / f"{name}.db"
    conn = sqlite3.connect(db)
    conn.execute('CREATE TABLE "evtx_Security" '
                 '("TimeCreated" TEXT, "RemoteHost" TEXT, "UserName" TEXT)')
    conn.execute('CREATE TABLE "amc_ProgramEntries" '
                 '("FullPath" TEXT, "SHA1" TEXT, "RunCount" INTEGER)')
    for table, values in rows.items():
        conn.executemany(f'INSERT INTO "{table}" VALUES (?,?,?)', values)
    conn.commit()
    conn.close()
    return db


@pytest.fixture
def case(tmp_path) -> Path:
    _machine(tmp_path, "HOST-01", {
        "evtx_Security": [("2026-03-14T08:21:00Z", "10.0.0.5", "CORP\\jdoe"),
                          ("2026-03-14T08:25:00Z", "10.0.0.50", "CORP\\other")],
        "amc_ProgramEntries": [(r"C:\Windows\Temp\bad.exe", "abc123", 3)]})
    _machine(tmp_path, "HOST-02", {
        "evtx_Security": [("2026-03-15T09:00:00Z", "10.0.0.50", "CORP\\svc")],
        "amc_ProgramEntries": [(r"C:\Users\Public\bad.exe", "abc123", 1)]})
    _machine(tmp_path, "HOST-03", {})
    return tmp_path


def test_an_address_does_not_match_a_longer_one(case):
    """`LIKE '%10.0.0.5%'` also matches 10.0.0.50, and that is not a near miss --
    it is a different host, named in a report. SQL does the coarse pass; the
    boundary check decides."""
    result = S.sweep(case, ["10.0.0.5"])
    assert [(h.machine, h.column) for h in result.hits] == [("HOST-01", "RemoteHost")]

    # and the longer one still finds itself, on both machines that carry it
    assert {h.machine for h in S.sweep(case, ["10.0.0.50"]).hits} == {"HOST-01", "HOST-02"}


def test_what_one_machine_taught_you_is_found_on_the_others(case):
    """The whole point: a hash learned on the machine being worked on, asked of the
    ones already finished, without re-parsing any of them."""
    result = S.sweep(case, ["abc123"])
    assert {h.machine for h in result.hits} == {"HOST-01", "HOST-02"}
    assert {h.table for h in result.hits} == {"amc_ProgramEntries"}
    # the paths differ, which is exactly the sort of thing a name-only search misses
    assert {h.context for h in S.sweep(case, ["bad.exe"]).hits} == {
        r"C:\Windows\Temp\bad.exe", r"C:\Users\Public\bad.exe"}


def test_a_machine_that_could_not_be_read_is_never_reported_as_clean(case):
    """The finding that matters more than the hits. A sweep over a case where one
    database is locked or corrupt has NOT established that machine is clean, and an
    answer that folds it in with the quiet ones is a false reassurance."""
    (case / "HOST-04").mkdir()
    (case / "HOST-04" / "report.txt").write_text("", encoding="utf-8")
    (case / "HOST-04" / "HOST-04.db").write_bytes(b"not a database at all")

    result = S.sweep(case, ["abc123"])
    assert result.clean is False
    assert [m for m, _ in result.unreadable] == ["HOST-04"]
    assert "HOST-04" not in result.searched
    assert sorted(result.searched) == ["HOST-01", "HOST-02", "HOST-03"]


def test_a_case_that_reads_completely_says_so(case):
    result = S.sweep(case, ["abc123"])
    assert result.clean is True
    assert sorted(result.searched) == ["HOST-01", "HOST-02", "HOST-03"]


def test_every_hit_says_where_it_came_from(case):
    """A hit nobody can go and verify is worth nothing in a report."""
    hit = S.sweep(case, ["abc123"]).hits[0]
    assert hit.where() == f"{hit.machine}:amc_ProgramEntries.SHA1"
    assert hit.needle == "abc123"
    assert hit.context


def test_the_search_is_case_insensitive(case):
    """Accounts and hostnames arrive in whatever case the tool that wrote them
    used; the same account is not two accounts."""
    assert S.sweep(case, ["corp\\JDOE"]).hits
    assert S.sweep(case, ["BAD.EXE"]).hits


def test_the_cases_own_outputs_are_not_machines(tmp_path):
    """A `case.db` left at the root by v0.7.200-v0.7.209, and anything else there, is
    not a host. Sweeping it would report the case's own notes as evidence."""
    _machine(tmp_path, "HOST-01", {})
    (tmp_path / "case.db").write_bytes(b"")
    (tmp_path / "notes.db").write_bytes(b"")
    assert [label for label, _ in S.find_case_databases(tmp_path)] == ["HOST-01"]


def _run_json(folder: Path, machine: str) -> None:
    (folder / "run.json").write_text(json.dumps({"machine": machine, "runs": []}),
                                     encoding="utf-8")


def test_a_machine_detected_at_the_root_is_searched(tmp_path):
    """`-p` pointed at one collection: the machine is the root, and its database,
    report and run.json are written there. Dropped as the case's own state, the
    case's only machine was never searched (AE-132)."""
    db = _machine(tmp_path, "HOST-01", {"evtx_Security": [("t", "10.0.0.5", "jdoe")]})
    for f in db.parent.iterdir():
        f.rename(tmp_path / f.name)
    db.parent.rmdir()
    _run_json(tmp_path, "HOST-01")
    (tmp_path / "notes.db").write_bytes(b"")        # still the case's own
    assert [label for label, _ in S.find_case_databases(tmp_path)] == ["HOST-01"]
    assert [h.machine for h in S.sweep(tmp_path, ["10.0.0.5"]).hits] == ["HOST-01"]


def test_a_live_volume_merged_at_the_root_is_searched(tmp_path):
    """A live volume and its snapshot in `<root>/C` and `<root>/VSS1`: their merged
    unit's database is written at the root, named after the live machine (AE-132)."""
    db = _machine(tmp_path, "HOST-01", {})
    db.rename(tmp_path / db.name)
    for vol, name in (("C", "HOST-01"), ("VSS1", "HOST-01_VSS1")):
        (tmp_path / vol).mkdir(exist_ok=True)
        _run_json(tmp_path / vol, name)
    (tmp_path / "other.db").write_bytes(b"")
    assert [label for label, _ in S.find_case_databases(tmp_path)] == ["HOST-01"]


def test_volume_databases_a_merged_unit_replaced_are_not_searched(tmp_path):
    """An earlier unmerged run left `C/HOST-01.db` and `VSS1/HOST-01_VSS1.db`; the
    merged run wrote `HOST-01.db` above them. Searched too, each hit came twice
    under one name and the MCP tools opened the stale copy (found by review)."""
    for root in (tmp_path / "root", tmp_path / "below" / "coll"):
        root.mkdir(parents=True)
        db = _machine(root, "HOST-01", {})
        db.rename(root / db.name)
        for vol, name in (("C", "HOST-01"), ("VSS1", "HOST-01_VSS1")):
            _machine(root, vol, {}).rename(root / vol / f"{name}.db")
            _run_json(root / vol, name)
        found = S.find_case_databases(root if root.name == "root" else tmp_path / "below")
        assert [(label, db.parent == root) for label, db in found] == [("HOST-01", True)]


def test_a_machine_named_case_below_the_root_is_searched(tmp_path):
    """Only the ROOT's case.db is the engine's own: one in a machine's folder is that
    machine's database. Matched by name at any depth, it was never searched (AE-131)."""
    _machine(tmp_path / "acq", "case", {})
    _machine(tmp_path, "HOST-01", {})
    assert sorted(label for label, _ in S.find_case_databases(tmp_path)) == ["HOST-01", "case"]


def test_an_old_case_db_a_level_down_is_not_a_machine(tmp_path):
    """A folder of cases swept at once: one of them was processed by v0.7.200-v0.7.209,
    which wrote case.db at ITS root, a copy of every host's alerts. Taken for a machine
    named `case`, it reported each hit twice (found by review, AE-131)."""
    case = tmp_path / "delivery-1"
    _machine(case, "HOST-01", {})
    (case / "HOST-01" / "run.json").write_text("{}", encoding="utf-8")
    conn = sqlite3.connect(case / "case.db")
    conn.execute('CREATE TABLE "hosts" ("host", "db", "status", "critical", "high", "medium", '
                 '"low", "flagged", "timeline_rows", "first_time_utc", "last_time_utc")')
    conn.commit()
    conn.close()
    assert [label for label, _ in S.find_case_databases(tmp_path)] == ["HOST-01"]


def test_the_evidences_own_case_db_is_never_read_to_tell(tmp_path, monkeypatch):
    """An application's own SQLite file called case.db, inside an acquisition, is no
    engine database and is passed over before anything reads it: one that is not
    the old case database is read to its end before it is ruled out, on every
    sweep and every MCP call (AE-131)."""
    from artifact_engine.core import retired_outputs

    _machine(tmp_path, "HOST-01", {})
    app = tmp_path / "HOST-01" / "C" / "Users" / "jdoe" / "AppData" / "app"
    app.mkdir(parents=True)
    (app / "case.db").write_bytes(b"SQLite format 3\x00" + bytes(4080))
    read: list[Path] = []
    monkeypatch.setattr(retired_outputs, "is_one", lambda p: bool(read.append(p)))
    assert [label for label, _ in S.find_case_databases(tmp_path)] == ["HOST-01"]
    assert read == []


def test_a_table_that_cannot_be_read_does_not_hide_the_rest(case, monkeypatch):
    """One corrupt page in an artifact nobody asked about must not turn into a
    silent zero for the whole machine."""
    real_connect = sqlite3.connect

    class Flaky:
        """A connection that fails on one table and works on the rest."""

        def __init__(self, conn):
            self._conn = conn

        def execute(self, sql, *a, **kw):
            if 'FROM "evtx_Security"' in sql:
                raise sqlite3.DatabaseError("database disk image is malformed")
            return self._conn.execute(sql, *a, **kw)

        def __getattr__(self, name):
            return getattr(self._conn, name)

        def __setattr__(self, name, value):
            if name == "_conn":
                object.__setattr__(self, name, value)
            else:
                setattr(self._conn, name, value)

    monkeypatch.setattr(S.sqlite3, "connect",
                        lambda *a, **kw: Flaky(real_connect(*a, **kw)))
    result = S.sweep(case, ["abc123"])
    assert {h.machine for h in result.hits} == {"HOST-01", "HOST-02"}, \
        "a bad table took the readable ones with it"


def test_nothing_to_look_for_is_not_a_search(case):
    assert S.sweep(case, []).searched == []
    assert S.sweep(case, ["  "]).hits == []


def test_a_quoted_column_name_does_not_break_the_query(tmp_path):
    """Column names come from whatever an external tool called them: spaces, dots
    and the occasional quote. One of those in a table name is an injection into
    the query this builds."""
    d = tmp_path / "HOST-01"
    d.mkdir()
    (d / "report.txt").write_text("", encoding="utf-8")
    conn = sqlite3.connect(d / "HOST-01.db")
    conn.execute('CREATE TABLE "weird ""table""" ("Event ID" TEXT, "a.b" TEXT)')
    conn.execute('INSERT INTO "weird ""table""" VALUES (?,?)', ("4624", "10.0.0.5"))
    conn.commit()
    conn.close()

    hits = S.sweep(tmp_path, ["10.0.0.5"]).hits
    assert [(h.table, h.column) for h in hits] == [('weird "table"', "a.b")]


def test_the_command_says_which_machines_it_could_not_search(case, caplog):
    """The console has to carry the same distinction the result does. An analyst
    reading "0 hits" and not seeing that two machines were skipped has been given
    a wrong answer, not an incomplete one."""
    import argparse
    import logging

    from artifact_engine import cli

    (case / "HOST-04").mkdir()
    (case / "HOST-04" / "report.txt").write_text("", encoding="utf-8")
    (case / "HOST-04" / "HOST-04.db").write_bytes(b"not a database")

    with caplog.at_level(logging.INFO, logger="aeng"):
        rc = cli.cmd_sweep(argparse.Namespace(
            path=str(case), value=["abc123"], verbose=False,
            include_collection=False, ioc_file=[], csv=None))

    said = " ".join(r.message for r in caplog.records)
    assert "HOST-04" in said and "NOT searched" in said
    assert rc == cli.EXIT_INCOMPLETE, \
        "incomplete coverage must not exit clean: a script cannot see the warning"


def test_a_fully_covered_sweep_exits_clean(case):
    import argparse

    from artifact_engine import cli

    assert cli.cmd_sweep(argparse.Namespace(
        path=str(case), value=["abc123"], verbose=False,
            include_collection=False, ioc_file=[], csv=None)) == 0


def test_a_case_with_nothing_consolidated_is_an_error_not_an_empty_answer(tmp_path):
    """`aeng run` has not been run, or produced nothing. Reporting "0 hits" would
    say something about the case; there is nothing to say anything about yet."""
    import argparse

    from artifact_engine import cli

    assert cli.cmd_sweep(argparse.Namespace(
        path=str(tmp_path), value=["abc123"], verbose=False,
        include_collection=False, ioc_file=[], csv=None)) == 1


# --------------------------------------------------------------------------- #
# A partner's IOC list, and the record the sweep leaves behind
# --------------------------------------------------------------------------- #
def _ioc_file(tmp_path: Path, text: str, name: str = "iocs.txt") -> Path:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_an_ioc_file_is_read_the_way_people_actually_paste_one(tmp_path):
    """A column out of a spreadsheet: quoted, comma-terminated, with a header."""
    f = _ioc_file(tmp_path, '# indicators from the partner\n'
                            '"abc123",\n'
                            '\n'
                            "  10.0.0.5  \n"
                            "'bad.exe'\n")
    ioc = S.read_iocs(f)
    assert ioc.values == ["abc123", "10.0.0.5", "bad.exe"]
    assert ioc.ignored == 2                    # the header and the blank line
    assert ioc.error == ""


def test_a_hash_that_only_starts_a_line_is_a_comment_not_a_truncation(tmp_path):
    """`#` is a legitimate character inside a URL, and stripping from the middle
    would silently shorten a value into one that matches nothing."""
    f = _ioc_file(tmp_path, "http://example.invalid/a#fragment\n#a real comment\n")
    ioc = S.read_iocs(f)
    assert ioc.values == ["http://example.invalid/a#fragment"]
    assert ioc.ignored == 1


def test_an_unreadable_ioc_file_is_an_error_not_zero_values(tmp_path):
    """A sweep of nothing reads exactly like a clean case."""
    ioc = S.read_iocs(tmp_path / "not-there.txt")
    assert ioc.values == [] and ioc.error


def test_needles_are_merged_in_order_and_deduplicated_case_insensitively():
    """The search itself ignores case, so keeping `X` and `x` apart would scan
    every table twice to report one row under two names."""
    needles, dropped = S.merge_needles(["abc123", "10.0.0.5"],
                                       ["ABC123", "bad.exe", "  ", "10.0.0.5"])
    assert needles == ["abc123", "10.0.0.5", "bad.exe"]
    assert dropped == 2


def test_a_value_short_enough_to_match_anything_is_named(tmp_path):
    assert S.short_needles(["ab", "abc123", "1", "10.0.0.5"]) == ["ab", "1"]


def test_a_bulk_list_finds_everything_a_repeated_q_would(case, tmp_path):
    """The batching exists so a two-hundred-value list is not one enormous query.
    It must not change the answer."""
    many = [f"filler-{i}" for i in range(250)] + ["abc123", "10.0.0.5"]
    bulk = S.sweep(case, many)
    one_by_one = S.sweep(case, ["abc123", "10.0.0.5"])
    assert {(h.machine, h.table, h.column, h.needle) for h in bulk.hits} == \
           {(h.machine, h.table, h.column, h.needle) for h in one_by_one.hits}


def test_the_csv_records_the_values_that_hit_nothing(case, tmp_path):
    """Most of an IOC list hits nothing, and that IS the result. A CSV of hits
    alone cannot support "we checked twenty IOCs across twelve machines"."""
    needles = ["abc123", "not-on-any-machine"]
    result = S.sweep(case, needles)
    out = tmp_path / "sweep.csv"
    assert S.write_csv(result, needles, out) == out

    import csv as _csv
    with out.open(encoding="utf-8") as fh:
        rows = list(_csv.DictReader(fh))
    assert [r["needle"] for r in rows if r["status"] == "no_hits"] == \
           ["not-on-any-machine"]
    assert {r["machine"] for r in rows if r["status"] == "hit"} == {"HOST-01", "HOST-02"}
    assert all(r["context"] for r in rows)


def test_the_csv_carries_the_machines_that_could_not_be_opened(case, tmp_path):
    """The half of the answer that is not the hits has to survive into the file,
    or the file is the false reassurance the module exists to avoid."""
    (case / "HOST-04").mkdir()
    (case / "HOST-04" / "report.txt").write_text("", encoding="utf-8")
    (case / "HOST-04" / "HOST-04.db").write_bytes(b"not a database")
    needles = ["abc123"]
    result = S.sweep(case, needles)
    out = tmp_path / "sweep.csv"
    S.write_csv(result, needles, out)

    import csv as _csv
    with out.open(encoding="utf-8") as fh:
        rows = list(_csv.DictReader(fh))
    skipped = [r for r in rows if r["status"] == "not_searched"]
    assert [r["machine"] for r in skipped] == ["HOST-04"]
    assert skipped[0]["context"]


def test_the_csv_header_is_the_declared_one(case, tmp_path):
    out = tmp_path / "sweep.csv"
    S.write_csv(S.sweep(case, ["abc123"]), ["abc123"], out)
    assert out.read_text(encoding="utf-8").splitlines()[0] == \
        ",".join(S.SWEEP_CSV_COLUMNS)


def test_the_command_accepts_a_list_and_writes_the_record(case, tmp_path, caplog):
    import argparse
    import logging

    from artifact_engine import cli

    f = _ioc_file(tmp_path, "# partner list\nabc123\nnot-on-any-machine\n")
    out = tmp_path / "sweep.csv"
    with caplog.at_level(logging.INFO, logger="aeng"):
        rc = cli.cmd_sweep(argparse.Namespace(
            path=str(case), value=[], ioc_file=[str(f)], csv=str(out),
            verbose=False, include_collection=False))
    assert rc == 0
    assert out.is_file()
    said = " ".join(r.message for r in caplog.records)
    assert "2 value(s)" in said and "1 line(s) ignored" in said


def test_the_command_refuses_a_sweep_with_nothing_to_look_for(case, caplog):
    import argparse

    from artifact_engine import cli

    rc = cli.cmd_sweep(argparse.Namespace(
        path=str(case), value=[], ioc_file=[], csv=None,
        verbose=False, include_collection=False))
    assert rc == 1


def test_the_command_stops_on_an_ioc_file_it_cannot_read(case, tmp_path, caplog):
    """Continuing with the values that DID load would sweep a short list and
    report it as a clean case."""
    import argparse

    from artifact_engine import cli

    rc = cli.cmd_sweep(argparse.Namespace(
        path=str(case), value=["abc123"], ioc_file=[str(tmp_path / "gone.txt")],
        csv=None, verbose=False, include_collection=False))
    assert rc == 1


def test_an_sqlite_file_of_the_evidence_is_not_a_machine(tmp_path):
    """v0.7.167: a case holds the evidence's own SQLite files (a browser history, a
    package database); one UAC case had 487 of them, each reported as a machine
    that could not be read. A machine is a database with a run's outputs beside it
    -- report.txt, or the run.json written before consolidation."""
    _machine(tmp_path, "HOST-01", {})
    ev = tmp_path / "HOST-01" / "C" / "Users" / "jdoe" / "AppData"
    ev.mkdir(parents=True)
    (ev / "History.db").write_bytes(b"SQLite format 3\x00")
    early = tmp_path / "HOST-02"
    early.mkdir()
    (early / "run.json").write_text("{}", encoding="utf-8")
    (early / "HOST-02.db").write_bytes(b"")
    assert [label for label, _ in S.find_case_databases(tmp_path)] == ["HOST-01", "HOST-02"]


def test_a_merged_hosts_database_is_found_above_its_volume_folders(tmp_path):
    """v0.7.167: a host collected with its shadow copies merges into one `.db` in
    the collection folder, while each volume folder below it holds its own
    run.json: that `.db` is the engine's, not evidence."""
    host = tmp_path / "HOST-03"
    (host / "C").mkdir(parents=True)
    (host / "C" / "run.json").write_text("{}", encoding="utf-8")
    (host / "HOST-03.db").write_bytes(b"")
    assert [label for label, _ in S.find_case_databases(tmp_path)] == ["HOST-03"]


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows")
def test_a_junction_back_up_the_tree_lists_a_machine_once(tmp_path):
    """SYSVOL holds junctions that point back up: walked, one `.db` shows under
    dozens of paths, each counted as a machine and swept again."""
    import _winapi
    _machine(tmp_path, "HOST-01", {})
    _winapi.CreateJunction(str(tmp_path), str(tmp_path / "HOST-01" / "L"))
    assert [label for label, _ in S.find_case_databases(tmp_path)] == ["HOST-01"]


def test_a_snapshot_inside_a_machine_folder_is_its_own_machine(tmp_path):
    """Unmerged, a snapshot found inside the live machine's folder is a machine of
    its own: not a volume database a merged unit replaced (found by a raw test)."""
    live = tmp_path / "HOST-01"
    _machine(tmp_path, "HOST-01", {})
    _run_json(live, "HOST-01")
    _machine(live, "VSS1", {}).rename(live / "VSS1" / "HOST-01_VSS1.db")
    _run_json(live / "VSS1", "HOST-01_VSS1")
    assert sorted(label for label, _ in S.find_case_databases(tmp_path)) == [
        "HOST-01", "HOST-01_VSS1"]
