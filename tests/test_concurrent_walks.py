"""Walks a handler makes while other parsers write beside it.

A parser writes into a `.work_<id>` folder under the machine's CSVs/ and removes
it when done. A handler looking for a live_response folder, another parser's
table or its own evidence walks the same tree at that moment; on Python 3.10 an
`rglob` that met a folder removed mid-walk raised, and the parser ended in error.

`_vanish` stands in for that removal through `os.scandir`, which `os.walk` reads
and pathlib's glob does not: each test also checks the walk went through it, so a
handler put back on `rglob` fails here.
"""
from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from artifact_engine.core.runner import HandlerSkip
from artifact_engine.handlers import _lincommon as L
from artifact_engine.handlers import _tables as T
from artifact_engine.handlers import _webcommon, mem_findings, win_timeline, win_usn


def _vanish(monkeypatch, name: str = "") -> list[str]:
    """os.scandir as if the folder called `name` were removed; the folders read."""
    real, seen = os.scandir, []

    def scandir(path="."):
        seen.append(os.path.basename(os.fspath(path)))
        if name and seen[-1] == name:
            raise FileNotFoundError(2, "removed", os.fspath(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    return seen


def _files(base, *rels):
    for rel in rels:
        (base / rel).parent.mkdir(parents=True, exist_ok=True)
        (base / rel).write_text("x\n")


# --- live_response ----------------------------------------------------------------

def test_the_folder_beside_root_is_the_one(tmp_path):
    (tmp_path / "live_response").mkdir()
    (tmp_path / "wrapped" / "live_response").mkdir(parents=True)
    assert L.live_response(tmp_path) == tmp_path / "live_response"


def test_a_collection_wrapped_in_a_folder_is_found(tmp_path):
    (tmp_path / "uac-host" / "live_response").mkdir(parents=True)
    assert L.live_response(tmp_path) == tmp_path / "uac-host" / "live_response"


def test_the_filesystem_copy_and_the_engine_output_are_not_searched(tmp_path):
    (tmp_path / "[root]" / "home" / "jdoe" / "live_response").mkdir(parents=True)
    (tmp_path / "CSVs" / "Detections" / ".work_x" / "live_response").mkdir(parents=True)
    (tmp_path / "JSONs" / ".work_lr" / "live_response").mkdir(parents=True)
    assert L.live_response(tmp_path) is None


def test_a_folder_removed_during_the_search_is_passed_over(tmp_path, monkeypatch):
    (tmp_path / "gone" / "deeper").mkdir(parents=True)
    (tmp_path / "kept").mkdir()
    seen = _vanish(monkeypatch, "gone")
    assert L.live_response(tmp_path) is None
    assert "kept" in seen


# --- walk_files -------------------------------------------------------------------

def test_a_machine_walk_leaves_out_the_engine_output_at_the_top_only(tmp_path):
    _files(tmp_path, "CSVs/Detections/a.csv", "JSONs/b.json", "Users/jdoe/CSVs/c.csv",
           ".workspace/d.log", "e.log")
    got = {p.relative_to(tmp_path).as_posix() for p in T.walk_files(tmp_path)}
    assert got == {"Users/jdoe/CSVs/c.csv", ".workspace/d.log", "e.log"}


def test_an_output_walk_never_enters_a_scratch_folder(tmp_path, monkeypatch):
    _files(tmp_path, "Detections/.work_alert_x/sub/a.csv", "Detections/b.csv")
    seen = _vanish(monkeypatch, ".work_alert_x")
    got = [p.relative_to(tmp_path).as_posix() for p in T.walk_files(tmp_path, output=True)]
    assert got == ["Detections/b.csv"]
    assert "Detections" in seen and ".work_alert_x" not in seen


def test_a_folder_removed_during_a_walk_is_passed_over(tmp_path, monkeypatch):
    _files(tmp_path, "gone/a.log", "kept/b.log")
    seen = _vanish(monkeypatch, "gone")
    assert [p.name for p in T.walk_files(tmp_path)] == ["b.log"]
    assert "kept" in seen


# --- find_table -------------------------------------------------------------------

def test_a_table_is_found_in_any_category_folder(tmp_path):
    _files(tmp_path, "Execution/art_prefetch.csv")
    assert T.find_table(tmp_path, "art_prefetch") == tmp_path / "Execution" / "art_prefetch.csv"
    assert T.find_table(tmp_path, "art_amcache") is None


def test_a_table_still_being_written_is_not_read(tmp_path, monkeypatch):
    _files(tmp_path, "Execution/.work_art_prefetch/art_prefetch.csv", "Execution/other.csv")
    seen = _vanish(monkeypatch)
    assert T.find_table(tmp_path, "art_prefetch") is None
    assert "Execution" in seen and ".work_art_prefetch" not in seen


def test_of_two_copies_the_first_in_path_order_is_taken(tmp_path):
    _files(tmp_path, "B/art_x.csv", "a/art_x.csv")
    assert T.find_table(tmp_path, "art_x") == tmp_path / "a" / "art_x.csv"


# --- the handlers that walk -------------------------------------------------------

def test_memory_findings_read_no_table_still_being_written(tmp_path, monkeypatch):
    _files(tmp_path, "Memory/.work_art_mem_x/art_mem_pslist.csv", "Memory/art_mem_other.csv")
    seen = _vanish(monkeypatch)
    assert mem_findings._read(tmp_path, "art_mem_pslist") is None
    assert "Memory" in seen


def test_the_timeline_is_not_looked_for_in_the_engine_output(tmp_path, monkeypatch):
    _files(tmp_path, "CSVs/Other/ActivitiesCache.db", "Users/jdoe/notes.txt")
    seen = _vanish(monkeypatch)
    with pytest.raises(HandlerSkip, match="no ActivitiesCache.db"):
        win_timeline.run(SimpleNamespace(evidence=tmp_path, out=tmp_path / "out"))
    assert "jdoe" in seen and "CSVs" not in seen


def test_the_journal_is_not_looked_for_in_the_engine_output(tmp_path, monkeypatch):
    _files(tmp_path, "CSVs/FileSystem/copy$J", "Users/jdoe/notes.txt")
    seen = _vanish(monkeypatch)
    assert win_usn._find_usn(tmp_path) is None
    assert "jdoe" in seen


def test_a_loose_web_drop_is_walked_without_the_engine_output(tmp_path, monkeypatch):
    _files(tmp_path, "CSVs/Web/.work_x/access.log", ".workspace/site.access.log")
    seen = _vanish(monkeypatch)
    got = [p.relative_to(tmp_path).as_posix()
           for p in _webcommon.iter_access_files(tmp_path, clf_only=False)]
    assert got == [".workspace/site.access.log"]
    assert ".workspace" in seen and "CSVs" not in seen
