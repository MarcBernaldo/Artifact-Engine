"""A missing tool is an error only when the machine holds something for it (AE-136)."""
from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from artifact_engine.core import scheduler as S
from artifact_engine.core import toolinputs
from artifact_engine.core.detector import Volume
from artifact_engine.registry import load_parsers

PARSERS = Path(__file__).resolve().parents[1] / "src/artifact_engine/data/parsers"
BY_ID = {p.id: p for p in load_parsers([PARSERS])}


def _task(parser_id: str, volume: Path) -> SimpleNamespace:
    return SimpleNamespace(parser=BY_ID[parser_id], volume=Volume("C", volume))


def _write(base: Path, rel: str) -> None:
    (base / rel).parent.mkdir(parents=True, exist_ok=True)
    (base / rel).write_bytes(b"x")


@pytest.fixture
def no_tools(tmp_path):
    d = tmp_path / "tools"
    d.mkdir()
    return d


def test_no_tool_and_nothing_to_read_is_a_skip(tmp_path, no_tools):
    vol = tmp_path / "C"
    _write(vol, "Users/jdoe/Documents/notes.txt")
    for pid in ("art_lnk", "art_jumplist", "art_reg_userassist", "art_reg_run_mru"):
        assert S._nothing_for_missing_tool(_task(pid, vol), no_tools), pid
    run = S._skipped_no_tool(_task("art_lnk", vol))
    assert run.status == "skipped" and "LECmd.exe not installed" in run.detail


@pytest.mark.parametrize("pid,rel", [
    ("art_lnk", "Users/jdoe/AppData/Roaming/Microsoft/Windows/Recent/report.docx.lnk"),
    ("art_jumplist", "Users/jdoe/AppData/Roaming/Microsoft/Windows/Recent/"
                     "AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms"),
    ("art_reg_userassist", "Users/jdoe/NTUSER.DAT"),
    ("art_reg_run_mru", "Users/jdoe/ntuser.dat"),
    ("art_prefetch", "Windows/prefetch/CMD.EXE-0BD30981.pf"),
    ("art_recyclebin", "$Recycle.Bin/S-1-5-21-1000/$IABC123.txt"),
])
def test_no_tool_with_its_input_present_is_still_the_workers_error(tmp_path, no_tools, pid, rel):
    vol = tmp_path / "C"
    _write(vol, rel)
    assert not S._nothing_for_missing_tool(_task(pid, vol), no_tools)


def test_an_installed_tool_is_never_answered_here(tmp_path):
    vol = tmp_path / "C"
    (vol / "Users").mkdir(parents=True)
    tools = tmp_path / "tools"
    _write(tools, BY_ID["art_lnk"].tool.binary)
    assert not S._nothing_for_missing_tool(_task("art_lnk", vol), tools)


def test_a_parser_not_listed_keeps_its_error(tmp_path, no_tools):
    vol = tmp_path / "C"
    (vol / "Windows/System32/config").mkdir(parents=True)
    assert "art_reg_services" not in toolinputs.INPUTS
    assert not S._nothing_for_missing_tool(_task("art_reg_services", vol), no_tools)


def test_a_folder_that_cannot_be_listed_goes_to_the_worker(tmp_path, no_tools, monkeypatch):
    # A profile whose permissions came with the image: Path.glob would pass over
    # it and answer "nothing here"; the files it hides must not become a skip.
    vol = tmp_path / "C"
    _write(vol, "Users/jdoe/AppData/Roaming/Microsoft/Windows/Recent/a.lnk")
    real = os.scandir

    def scandir(path="."):
        if os.path.basename(os.fspath(path)) == "jdoe":
            raise PermissionError(13, "denied", os.fspath(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    for pid in ("art_lnk", "art_jumplist", "art_reg_userassist"):
        assert not S._nothing_for_missing_tool(_task(pid, vol), no_tools), pid


def test_a_hive_is_looked_for_only_in_a_profile_folder(tmp_path):
    _write(tmp_path / "C", "Users/NTUSER.DAT")
    _write(tmp_path / "C", "Users/jdoe/Backup/NTUSER.DAT")
    assert not toolinputs.holds_input(tmp_path / "C", "art_reg_userassist")


@pytest.mark.parametrize("pid", sorted(toolinputs.INPUTS))
def test_each_listed_parser_runs_a_tool_and_reads_inside_what_it_requires(pid):
    p = BY_ID[pid]
    assert p.command and p.tool, pid
    folder = toolinputs.INPUTS[pid][0]
    assert any(folder.lower() == r.lower().rstrip("/") for r in p.requires), (folder, p.requires)
