"""The whole pipeline, from an archive on disk to the graph, over an invented case.

The rest of the suite tests the parts one at a time. This runs `aeng run` as a user
would, over the case `tests/synthetic_case.py` builds, and checks what a run must
leave behind: the originals untouched and hashed, the archive extracted, both
machines found, the parsers run without an error, the findings of the story in
their tables, the panels and the graph written, and a second run that re-parses
nothing.

The config pins what CI has: no downloaded tool (an empty `tools_dir`) and only the
assets the repository ships (`assets_dir` is a copy of the git-tracked files), so
the run is the same here and on a runner.
"""
from __future__ import annotations

import csv
import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
import synthetic_case as sc  # tests/ is on the path: no package, pytest's rootdir

REPO = Path(__file__).resolve().parents[1]
ASSETS = REPO / "src" / "artifact_engine" / "data" / "assets"


def _shipped_assets(dest: Path) -> Path:
    """A copy of the assets the repository tracks: what a fresh clone has before setup."""
    listed = subprocess.run(["git", "ls-files", "-z", "--", str(ASSETS)], cwd=REPO,
                            capture_output=True, check=False)
    names = [n for n in listed.stdout.decode("utf-8").split("\0") if n]
    if listed.returncode != 0 or not names:
        pytest.skip("not a git checkout: the shipped assets cannot be told apart")
    for name in names:
        rel = Path(name).relative_to(ASSETS.relative_to(REPO).as_posix())
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, dest / rel)
    return dest


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _aeng(case: Path, config: Path) -> int:
    log = case.parent / "console.log"
    with log.open("a", encoding="utf-8", errors="replace") as fh:
        return subprocess.run([sys.executable, "-m", "artifact_engine", "run", "-p", str(case),
                               "-c", str(config)], stdout=fh, stderr=subprocess.STDOUT,
                              cwd=case.parent, timeout=900, check=False).returncode


@pytest.fixture(scope="module")
def run(tmp_path_factory) -> dict:
    base = tmp_path_factory.mktemp("e2e")
    case = sc.build(base / "case")
    tools = base / "tools"
    tools.mkdir()
    assets = _shipped_assets(base / "assets")
    config = base / "config.yaml"
    config.write_text(f"tools_dir: {tools.as_posix()}\nassets_dir: {assets.as_posix()}\n"
                      "max_workers: 4\nsigma_rules_repo: ''\n", encoding="utf-8")
    archive = case / f"{sc.LINUX_HOST}_uac.tar.gz"
    before = _sha256(archive)
    first = _aeng(case, config)
    summary = json.loads((case / "run-summary.json").read_text(encoding="utf-8"))
    second = _aeng(case, config)
    again = json.loads((case / "run-summary.json").read_text(encoding="utf-8"))
    return {"case": case, "rc": first, "summary": summary, "rc2": second, "again": again,
            "archive": archive, "before": before,
            "console": (base / "console.log").read_text(encoding="utf-8", errors="replace")}


def _db(run: dict, name: str) -> Path:
    found = list(run["case"].rglob(f"{name}.db"))
    assert len(found) == 1, f"{name}.db: {found}"
    return found[0]


def _rows(db: Path, sql: str) -> list[tuple]:
    con = sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def test_the_run_ends_complete_with_no_parser_error(run):
    s = run["summary"]
    assert run["rc"] == 0, run["console"][-3000:]
    assert s["status"] == "complete", s
    assert s["machines"] == 2
    assert s["totals"]["errors"] == 0, s["errors"]
    assert s["totals"]["ok"] > 0


def test_the_original_is_hashed_and_left_as_it_was(run):
    assert _sha256(run["archive"]) == run["before"]
    traces = (run["case"] / "traces.csv").read_text(encoding="utf-8")
    assert run["before"].lower() in traces.lower()


def test_the_linux_findings_reach_their_tables(run):
    db = _db(run, f"{sc.LINUX_HOST}_uac")
    assert _rows(db, "select user from art_users where suspicious = 'yes'") == [("toor",)]
    assert _rows(db, "select reason from art_shell_history where suspicious = 'yes'") == [
        ("history_evasion",)]
    brute = _rows(db, "select user, source_ip from art_log_auth "
                      "where event = 'ssh_accepted' and suspicious = 'yes'")
    assert brute == [("root", sc.ATTACKER)]
    assert _rows(db, "select count(*) from art_web_access")[0][0] == 72
    web = _rows(db, "select source_ip from alert_web where rule like '%scanner_ua%'")
    assert web == [(sc.ATTACKER,)]


def test_the_windows_finding_reaches_its_table(run):
    db = _db(run, sc.WINDOWS_HOST)
    flagged = _rows(db, "select task, hidden from art_tasks where suspicious = 'yes'")
    assert flagged == [("\\Updater", "yes")]
    cradle = _rows(db, "select user, reason from art_consolehost where suspicious = 'yes'")
    assert cradle == [("jdoe", "download_cradle")]


def test_a_tool_with_nothing_to_read_is_a_skip_not_an_error(run):
    # HOST-02 has Users/, with no .lnk, Jump List or NTUSER.DAT, and no tool is installed.
    runs = json.loads(next(run["case"].rglob(f"{sc.WINDOWS_HOST}_kape/C/run.json"))
                      .read_text(encoding="utf-8"))["runs"]
    got = {r["parser_id"]: (r["status"], r["detail"]) for r in runs}
    for pid in ("art_lnk", "art_jumplist", "art_reg_userassist", "art_reg_run_mru"):
        status, detail = got[pid]
        assert status == "skipped" and "nothing here for it to read" in detail, (pid, detail)


def test_the_panels_and_the_graph_are_written(run):
    case = run["case"]
    assert len(list(case.rglob("report.txt"))) == 2
    assert list(case.rglob("web_metrics.html"))
    assert (case / "lateral_movement.html").is_file()
    with (case / "lateral_movement.csv").open(encoding="utf-8", newline="") as fh:
        edges = {(r["src"], r["user"], r["status"]): r["reasons"] for r in csv.DictReader(fh)}
    assert "brute_success" in edges[(sc.ATTACKER, "root", "ok")]
    assert (sc.ADMIN, "jdoe", "ok") in edges


def test_a_second_run_parses_nothing_again(run):
    s, again = run["summary"], run["again"]
    assert run["rc2"] == 0
    assert again["status"] == "complete"
    assert again["totals"]["errors"] == 0
    assert again["totals"]["ok"] == s["totals"]["ok"]
    assert again["totals"]["cached"] == again["totals"]["ok"]
