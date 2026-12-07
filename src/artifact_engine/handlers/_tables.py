"""Where a handler finds the machine folder, another parser's table, and its files."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

# The engine's own output, beside the evidence in a machine folder.
OUTPUT_DIRS = frozenset({"csvs", "jsons"})


def machine_root(out: Path) -> Path:
    """The machine folder: the parent of the CSVs/ tree a handler writes into."""
    out = Path(out)
    for p in (out, *out.parents):
        if p.name.lower() == "csvs":
            return p.parent
    return out


def walk_files(base: Path, *, output: bool = False) -> Iterator[Path]:
    """Every file below `base`, folders in name order, for a handler searching a
    tree the parsers running alongside write into.

    Parsers create and remove `.work_<id>` scratch folders in the engine's output
    while this walks. A machine folder (`output=False`): its CSVs/ and JSONs/ at
    the top are left out, and every other folder is evidence and read. The output
    tree itself (`output=True`): no `.work*` folder is entered. Either way a folder
    gone by the time it is read is passed over. The `rglob`s this replaces
    (v0.7.220) walked into the scratch folders, and on Python 3.10 one removed
    mid-walk ended the searching parser in error.
    """
    root = os.fspath(base)
    for top, dirs, files in os.walk(root):            # unreadable folders: skipped
        if output:
            dirs[:] = sorted(d for d in dirs if not d.startswith(".work"))
        else:
            dirs[:] = sorted(d for d in dirs if top != root or d.lower() not in OUTPUT_DIRS)
        for f in sorted(files):
            yield Path(top) / f


def find_table(csvs: Path, table: str) -> Path | None:
    """`<table>.csv` under the machine's CSVs/, outside any parser's scratch dir."""
    name = f"{table}.csv".lower()
    return min((p for p in walk_files(csvs, output=True) if p.name.lower() == name),
               default=None)
