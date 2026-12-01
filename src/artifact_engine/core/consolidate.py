"""Phase 4 - Consolidate a machine's CSVs and JSON into SQLite (.db) and Excel (.xlsx).

Walks every CSV under <machine>/CSVs -- EXCEPT anything inside a `VSS<n>` subfolder,
since VSS snapshots are consolidated as their own machines (own folder + .db) and
must not be re-absorbed into the live machine's .db -- AND every JSON under
<machine>/JSONs (the JSON-native LiveResponse output) and writes ALL of
them to the .db, and to the .xlsx when emit_xlsx is on (off by default) - no size
filtering. JSON tables get an `art_lr_` prefix so the live/volatile state is told
apart from the disk-based equivalents (art_lr_services vs the registry's
art_reg_services, etc.); its two judgement files are `alert_lr` and
`alert_lr_correlation`. The only thing the .xlsx can't take is a sheet beyond
Excel's hard structural limits (1,048,576 rows / 16,384 cols); such a sheet is
skipped from the .xlsx only and stays in the .db.

Robust: detects the separator, tries several encodings, unique table/sheet names
of <=31 characters (Excel limit).

With `merge_vss` (and `avoid_vss: false`), a host's live volume and its shadow
copies are consolidated as ONE unit -- see `plan_units` and `_build_merged`.
"""

from __future__ import annotations

import csv
import hashlib
import json as jsonlib
import re
import shutil
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

import pandas as pd

from artifact_engine import __version__
from artifact_engine.core import dbnav, runner, tableload
from artifact_engine.core.detector import Machine
from artifact_engine.logging_setup import get_logger

if TYPE_CHECKING:
    from collections.abc import Callable

log = get_logger()

_DELIMITERS = [",", "|", "\t", ";"]
_ENCODINGS = ["utf-8", "latin1", "cp1252"]
_XLSX_MAX_ROWS = 1_048_576      # Excel hard limit (incl. header); bigger sheets -> .db only
_XLSX_MAX_COLS = 16_384         # Excel hard limit
# Case-root list of the per-volume outputs a merged run no longer produces.
STALE_LIST = "stale-outputs.txt"
# The .db is a derived artifact, rebuilt from scratch every run, so durability is
# irrelevant: drop fsync and the rollback journal to speed up the bulk inserts.
_PRAGMA_FAST = "PRAGMA synchronous=OFF; PRAGMA journal_mode=OFF; PRAGMA temp_store=MEMORY;"
# A merged build adds a GROUP BY over every column of tables with millions of rows.
# temp_store=MEMORY would build that sorter in RAM (a multi-GB spike on the biggest
# artifacts), so the merged path keeps its temporaries on disk and buys back the
# speed with a bigger page cache (negative = KiB, so 128 MB).
_PRAGMA_MERGE = ("PRAGMA synchronous=OFF; PRAGMA journal_mode=OFF; "
                 "PRAGMA temp_store=FILE; PRAGMA cache_size=-131072;")


def _detect_sep(path: Path, sample: int = 4096) -> str:
    """Delimiter of a CSV, decided on the HEADER and confirmed on the rows below.

    Counting separators over raw bytes let one hostile cell win the vote: a
    semicolon-dense SQLi probe or a PowerShell script block quoted inside an
    otherwise comma-delimited file outnumbers the real commas within the first
    4 KB, `read_csv` then parses the whole artifact as ONE column, and nothing
    raises -- the table is present, correctly named and unusable. So require the
    delimiter to split the header into more than one field AND to yield that same
    field count on the next lines; among the candidates that qualify, the one
    splitting the header most is right.
    """
    try:
        with open(path, "rb") as fh:                 # read only the sample, not
            raw = fh.read(sample).decode("utf-8", errors="replace")  # the whole file
    except OSError:
        return ","
    lines = [ln for ln in raw.splitlines()[:4] if ln]
    if not lines:
        return ","
    header = lines[0]
    # csv.reader honours quoting, so a delimiter inside a quoted cell does not count
    best, best_fields = ",", 0
    for d in _DELIMITERS:
        try:
            widths = [len(next(csv.reader([ln], delimiter=d))) for ln in lines]
        except (csv.Error, StopIteration):
            continue
        if widths[0] < 2 or any(w != widths[0] for w in widths[1:]):
            continue                                 # header alone, or ragged rows
        if widths[0] > best_fields:
            best, best_fields = d, widths[0]
    if best_fields:
        return best
    # Nothing agreed (a single-line file, or genuinely ragged rows): split the
    # HEADER only. Still better than counting over quoted cell content, which is
    # exactly where a planted value hides.
    return max(_DELIMITERS,
               key=lambda d: len(next(csv.reader([header], delimiter=d))))


def _load_csv(conn: sqlite3.Connection, name: str, path: Path,
              extra: dict[str, str] | None = None, into: str = "main",
              typed: bool = True, problems: list[str] | None = None) -> tableload.Shape | None:
    """One CSV into table `name`, every value as written (`core/tableload.py`,
    AE-123): None when there is nothing to read, or it could not be read.

    A file that cannot be read is said out loud: it used to return None in
    silence, and the table then vanished from the .db while the parser still
    reported `ok` -- a missing table is indistinguishable from an artifact that
    was never collected, and an analyst reads the second as "there was nothing
    there". And in `problems` (the unit's `not_built`), so the run's verdict says
    the unit is incomplete (found by review: a warning alone, in a pool worker,
    reached no one)."""
    try:
        return tableload.load(conn, name, path, _detect_sep(path), extra, into, typed)
    except Exception as e:  # noqa: BLE001 - reported, not swallowed
        log.warning(f"[!] {path.name}: unreadable, NOT in the .db/.xlsx "
                    f"({type(e).__name__}: {e})")
        if problems is not None:
            problems.append(f"{path.name}: unreadable, not in the .db "
                            f"({type(e).__name__}: {e})"[:300])
        try:
            conn.execute(f"DROP TABLE IF EXISTS {into}.{_q(name)}")
        except sqlite3.Error:
            pass
        return None


@dataclass
class _Part:
    """One table built by a worker in a database of its own (`_csv_part`,
    `_merge_part`), for the parent to copy into the unit's `.db`."""

    db: Path | None
    shape: tableload.Shape | None = None
    problems: list[str] = field(default_factory=list)
    merged: dict | None = None          # a merged group's counts


class _Restart(Exception):
    """An incremental build found the `.db` is not the one its marker describes,
    or the kept tables would not keep their names: it is built again in full."""


@dataclass
class _Incr:
    """What an incremental build may keep (AE-129): the previous build's tables
    by their inputs, and the inputs whose content has not changed since."""

    tables: dict[tuple[str, ...], dict]
    same: set[str]
    reused: int = 0

    @property
    def names(self) -> set[str]:
        return {r["name"] for r in self.tables.values()}

    def kept(self, inputs: list[str]) -> dict | None:
        """The previous table of exactly these inputs, all unchanged; else None."""
        rec = self.tables.get(tuple(inputs))
        if rec is not None and all(i in self.same for i in inputs):
            return rec
        return None


def _incr_prepare(conn: sqlite3.Connection, incr: _Incr, keep: set[str]) -> None:
    """Before an incremental build loads anything: the views go (made again at
    the end, over the tables there are then) and so does every table not kept.
    A table or view the previous build did not write, or a kept table that is
    gone, means the `.db` is not the one the marker describes: built in full."""
    have = {r[0] for r in conn.execute(
        "SELECT name FROM main.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    views = {r[0] for r in conn.execute(
        "SELECT name FROM main.sqlite_master WHERE type='view'")}
    if have - incr.names or keep - have:
        raise _Restart("the tables in the .db are not the ones the last build wrote")
    if views - {dbnav.VIEW_ALERTS, dbnav.VIEW_LOGONS, dbnav.VIEW_TIMELINE}:
        raise _Restart("a view the last build did not write")
    for v in sorted(views):
        conn.execute(f"DROP VIEW IF EXISTS main.{_q(v)}")
    for t in sorted(have - keep):
        conn.execute(f"DROP TABLE IF EXISTS main.{_q(t)}")
    conn.commit()


def _keep_table(incr: _Incr, rec: dict, name: str, records: list[dict],
                dropped: dict[str, int] | None) -> None:
    """A table kept from the previous build. It must get the name it had: if
    the names around it moved, the build starts over in full."""
    if rec["name"] != name:
        raise _Restart(f"a kept table would change its name ({name})")
    incr.reused += 1
    records.append(rec)
    n = int(rec.get("dropped") or 0)
    if n and dropped is not None:
        dropped[name] = dropped.get(name, 0) + n


def _part_dir(machine: Machine) -> Path:
    """Where a build's workers write their tables: inside the machine's `CSVs`
    folder, which phase 0, the raw sweep and the inputs' walk all leave alone
    (a part is a `.db`, never a `.csv`). Removed when the build ends."""
    return machine.path / "CSVs" / ".aeng-parts"


def _open_part(db: Path) -> sqlite3.Connection:
    db.unlink(missing_ok=True)
    conn = sqlite3.connect(db)
    conn.executescript(_PRAGMA_MERGE)
    tableload.attach_stage(conn, db.with_suffix(".stage"))
    return conn


def _close_part(conn: sqlite3.Connection, db: Path) -> None:
    tableload.detach_stage(conn, db.with_suffix(".stage"))
    conn.commit()
    conn.close()


def _csv_part(task: tuple[Path, Path]) -> _Part:
    """Worker: one CSV into table `t` of its own database."""
    path, db = task
    problems: list[str] = []
    try:
        conn = _open_part(db)
        try:
            shape = _load_csv(conn, "t", path, problems=problems)
        finally:
            _close_part(conn, db)
    except Exception as e:  # noqa: BLE001 - said in the verdict, not raised past the pool
        problems.append(f"{path.name}: not in the .db ({type(e).__name__}: {e})"[:300])
        shape = None
    if shape is not None:
        shape.sample = []                # the parent needs none of it
    return _Part(db if shape is not None else None, shape, problems)


def _merge_part(task) -> _Part:
    """Worker: one artifact's volumes into table `t` of its own database."""
    sources, roots, labels, db = task
    problems: list[str] = []
    made = False
    try:
        conn = _open_part(db)
        try:
            counts = _merge_group(conn, "t", sources, roots, labels, problems)
            # Copied whenever the table exists, rows or not: one volume's
            # header-only artifact is an empty table in a serial build too.
            made = conn.execute("SELECT 1 FROM sqlite_master "
                                "WHERE type='table' AND name='t'").fetchone() is not None
        finally:
            _close_part(conn, db)
    except Exception as e:  # noqa: BLE001
        problems.append(f"{sources[0][1].name}: not in the .db ({type(e).__name__}: {e})"[:300])
        counts = {"staged": 0, "per_vol": {}, "unique": {}, "drop": 0}
        made = False
    return _Part(db if made else None, None, problems, counts)


def _copy_part(conn: sqlite3.Connection, db: Path, name: str) -> None:
    """A worker's table `t` into the unit's `.db` as `name`, its declared types
    kept, and the part removed. SQLite's own copy: about an eighth of the load
    (4.7 s against 38.8 s for a 5.5 M-row USN table)."""
    conn.commit()
    conn.execute("ATTACH DATABASE ? AS aeng_part", (str(db),))
    try:
        info = conn.execute('PRAGMA aeng_part.table_info("t")').fetchall()
        tableload.create(conn, name, [r[1] for r in info], [r[2] for r in info])
        conn.execute(f'INSERT INTO main.{_q(name)} SELECT * FROM aeng_part."t"')
        conn.commit()
    except BaseException:
        conn.rollback()                 # DETACH is refused inside a transaction
        raise
    finally:
        conn.execute("DETACH DATABASE aeng_part")
        db.unlink(missing_ok=True)


def _take_part(conn: sqlite3.Connection, db: Path, name: str, what: str,
               problems: list[str]) -> bool:
    """`_copy_part`, a failure costing that table only -- said under its input
    `what` and the half-made table dropped -- as a serial build's failed load does."""
    try:
        _copy_part(conn, db, name)
        return True
    except Exception as e:  # noqa: BLE001 - said in the verdict
        conn.execute(f"DROP TABLE IF EXISTS main.{_q(name)}")
        conn.commit()
        problems.append(f"{what}: not in the .db ({type(e).__name__}: {e})"[:300])
        return False


def _parts(fn, tasks: list, names: list[str], workers: int):
    """`fn` over `tasks` in a process pool, the results in task order -- so the
    tables are named and written in the order a serial build gives them. A
    worker that died costs its table, said under its input's `names` entry."""
    from concurrent.futures import ProcessPoolExecutor
    ex = ProcessPoolExecutor(max_workers=workers)
    try:
        futs = [ex.submit(fn, t) for t in tasks]
        for what, fut in zip(names, futs):
            try:
                yield fut.result()
            except Exception as e:  # noqa: BLE001 - a dead worker: that table, said
                yield _Part(None, None,
                            [f"{what}: not in the .db ({type(e).__name__}: {e})"[:300]])
    finally:
        # Closed by the build before it removes the parts folder: a build that
        # stops early cancels what has not started and waits for what has, so no
        # worker writes a part after the folder is gone.
        ex.shutdown(wait=True, cancel_futures=True)


def _stage_path(db_path: Path) -> Path:
    """Where a build stages rows (`tableload.attach_stage`): beside its output,
    named like it so phase 0 and a re-run know it for the engine's own."""
    return db_path.with_name(f".{db_path.stem}.aeng-stage.db")


def _read_json(path: Path) -> pd.DataFrame | None:
    """Load a LiveResponse JSON artifact (array of objects, or the suspicious.json
    object whose `findings` array is the table) into a DataFrame. Nested dict/list
    cells are kept as JSON text so the table stays bounded (no column explosion)."""
    try:
        data = jsonlib.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if isinstance(data, dict):
        # suspicious.json nests its rows under "findings"; correlation.json under
        # "entities" -- either becomes the table (else the object is a single row).
        arr = next((data[k] for k in ("findings", "entities") if isinstance(data.get(k), list)), None)
        records = arr if arr is not None else [data]
    elif isinstance(data, list):
        records = data
    else:
        return None
    if not records:
        return None
    try:
        df = pd.DataFrame(records)
    except Exception:  # noqa: BLE001
        return None
    if df.empty:
        return None
    for col in df.columns:
        if df[col].map(lambda v: isinstance(v, (dict, list))).any():
            df[col] = df[col].map(
                lambda v: jsonlib.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v)
    return df


def _to_db(conn: sqlite3.Connection | None, name: str,
           df: pd.DataFrame) -> tuple[bool, pd.DataFrame]:
    """Write one DataFrame to the .db with the int-too-large text fallback. Returns
    (wrote, df) -- df may have been converted to all-text on the fallback, so the
    caller writes that SAME frame to the .xlsx (keeping the two outputs consistent)."""
    if conn is None:
        return False, df
    try:
        df.to_sql(name, conn, if_exists="replace", index=False, chunksize=50_000)
        return True, df
    except Exception as e:  # noqa: BLE001
        # SQLite INTEGER is signed 64-bit; some artifacts (e.g. Amcache file IDs,
        # read as uint64) exceed it -> "int too large". Retry as all-text so the
        # FULL table is kept (replace overwrites any partial table).
        try:
            df = df.astype(str)
            df.to_sql(name, conn, if_exists="replace", index=False, chunksize=50_000)
            return True, df
        except Exception as e2:  # noqa: BLE001
            log.debug(f"sqlite: {name}: {e} / retry: {e2}")
            return False, df


def _append_rows(ws, df: pd.DataFrame, start: int) -> int:
    """Append a frame's rows to a worksheet, one whole row at a time.

    Values are handed over as Python natives: xlsxwriter falls back to `float()`
    for anything it does not recognise, which would quietly round a numpy int64
    past 2^53 (Amcache file IDs live up there), and NaN/NaT reach it as a float it
    refuses outright -- both become an empty cell instead.
    """
    r = start
    for row in df.itertuples(index=False, name=None):
        cells = []
        for v in row:
            if isinstance(v, str) or v is None:
                cells.append(v)
            # `v != v` IS the NaN/NaT test: it is the one value unequal to itself,
            # and it catches both without importing pandas' per-dtype checks.
            elif v != v:                       # noqa: PLR0124 - NaN / NaT -> empty cell
                cells.append(None)
            else:
                cells.append(v.item() if hasattr(v, "item") else v)
        ws.write_row(r, 0, cells)
        r += 1
    return r


def _sheet_open(xls, name: str, columns) -> object:
    """Start a sheet and write its header row.

    NOT `DataFrame.to_excel`: pandas emits cells COLUMN by column, and xlsxwriter's
    constant_memory mode flushes a row as soon as a later one is touched -- so
    every cell pandas writes back into an earlier row is silently dropped, leaving
    a sheet whose columns past the first are empty except on the very last row.
    Writing whole rows in order is what that mode requires, and it keeps the
    bounded memory the mode was chosen for in the first place.
    """
    ws = xls.book.add_worksheet(name[:31])
    ws.write_row(0, 0, [str(c) for c in columns])
    return ws


# The live response's JSON files become tables of their own: `art_lr_<file>`, and
# the two that are judgements -- its suspicious rows and the correlation across
# artifacts -- `alert_lr` and `alert_lr_correlation` (v0.7.171).
_LR_ALERTS = {"suspicious": "alert_lr", "correlation": "alert_lr_correlation"}


def lr_table(stem: str) -> str:
    return _LR_ALERTS.get(stem.lower(), f"art_lr_{stem}")


def _unique(name: str, used: set[str]) -> str:
    """`name`, cut to 31 characters and made unique among `used` -- WITHOUT case,
    as SQLite and Excel compare names: `Foo` and `foo` are one table, and the
    second one written dropped the first. `used` holds the names lowercased."""
    name = name[:31]
    base, i = name, 1
    while name.lower() in used:
        suffix = f"_{i}"
        name = base[: 31 - len(suffix)] + suffix
        i += 1
    used.add(name.lower())
    return name


def _unique_name(csv: Path, used: set[str]) -> str:
    """Table/sheet name: the clean file basename (already <short>_<subtype>),
    <=31 chars and unique. VSS snapshots are their own machines (their own .db),
    so no volume prefix is needed -- the basename is the table name."""
    return _unique(csv.stem, used)


_RE_VSS_DIR = re.compile(r"^VSS\d+$", re.IGNORECASE)


def _iter_csvs(csv_root: Path) -> list[Path]:
    """Every CSV under a machine's CSVs/, EXCEPT those inside a `VSS<n>` subfolder.
    VSS snapshots are consolidated as their own machines (own .db), so the live
    machine must not re-absorb a nested/stale VSS output and bloat its .db."""
    if not csv_root.is_dir():
        return []
    return [p for p in csv_root.rglob("*.csv")
            if not any(_RE_VSS_DIR.match(part) for part in p.relative_to(csv_root).parts)]


def count_inputs(machine: Machine) -> int:
    """Number of input files build() will process (CSV + JSON), for a progress total."""
    csv_root = machine.path / "CSVs"
    json_root = machine.path / "JSONs"
    n = len(_iter_csvs(csv_root))
    n += sum(1 for _ in json_root.glob("*.json")) if json_root.is_dir() else 0
    return n


def build(machine: Machine, on_step: Callable[[], None] | None = None,
          emit_db: bool = True, emit_xlsx: bool = True,
          db_indexes: bool = True, dropped: dict[str, int] | None = None,
          workers: int = 1, incr: _Incr | None = None,
          records: list[dict] | None = None) -> list[str]:
    """Build the machine's .db and/or .xlsx from every CSV and JSON (no size filtering).

    Named from `Machine.out_base`: `<machine>/<name>` for every unit but a memory
    one, whose outputs are written beside its image as `<unit folder>` (v0.7.89).

    `emit_db` / `emit_xlsx` select which outputs to produce (here both default on;
    a run passes the config's, where the .xlsx is off since v0.7.200). Each input
    is read once into its table, and each sheet is read back out of that table;
    the .xlsx pass dominates the time, so emit_xlsx=False is the big speed-up when
    you only need the queryable .db.

    `on_step` is pinged once per input file (the read/.db pass) and, when emit_xlsx,
    once per .xlsx sheet, so a caller can drive a two-phase per-machine progress bar.
    Steps = count_inputs(machine) [+ the sheets that fit Excel, when emit_xlsx].

    Each CSV is read once into its table, every value as written
    (`core/tableload.py`); its sheet, when the .xlsx is asked for, is read back
    out of the table in slices (xlsxwriter is opened up front in constant_memory
    mode and flushes rows as they are written), so no table is ever held whole.
    A line with more fields than its header is not in the table: how many, per
    table, go into `dropped` (AE-123).

    With `workers` > 1 the CSVs are loaded side by side, each by a worker into a
    database of its own, and copied into the `.db` in order (AE-129): loading is
    the cost, single-threaded the `csv` parse, and a host's few big tables
    (MFT, USN, the event logs) are what a run waits for.

    With `incr` (`build_unit`'s incremental rebuild) the `.db` is not rebuilt
    from scratch: the tables of unchanged inputs are kept, the others dropped
    and loaded again. `records` receives every table written or kept, with its
    input, for the marker.

    Once every table is in the .db it gets its indexes (`db_indexes`) and its views
    (`core/dbnav.py`): what a SQLite browser needs to work in it.

    Returns the outputs it could NOT produce, one line each. A locked `.db` or
    `.xlsx` is not an exception -- it degrades to the other output, or to none --
    and until v0.7.79 that left only a warning, which in a pool worker has no
    handlers to reach. The caller turns these into the run's verdict: an output
    nobody can open is not a complete run just because nothing raised."""
    not_built: list[str] = []
    if not emit_db and not emit_xlsx:
        return not_built
    csv_root = machine.path / "CSVs"
    json_root = machine.path / "JSONs"
    csv_candidates = sorted(_iter_csvs(csv_root))   # VSS<n> subfolders excluded (own machine)
    # LiveResponse JSON (live volume only; lr_ prefix tells it apart from disk data).
    json_candidates = sorted(json_root.glob("*.json")) if json_root.is_dir() else []
    if not csv_candidates and not json_candidates:
        return not_built            # nothing to consolidate is not a failure

    db_path = machine.out_base.with_name(machine.out_base.name + ".db")
    xlsx_path = machine.out_base.with_name(machine.out_base.name + ".xlsx")
    used: set[str] = set()
    db_written = 0
    xlsx_written = 0

    conn: sqlite3.Connection | None = None
    scratch: Path | None = None
    if records is None:
        records = []
    rels = {f: f"{machine.name}/{f.relative_to(machine.path).as_posix()}"
            for f in csv_candidates + json_candidates}
    keep = {f: incr.kept([rels[f]]) if incr is not None else None
            for f in csv_candidates + json_candidates}
    if emit_db and incr is not None:
        # Incremental (AE-129): the tables of unchanged inputs stay where they are.
        conn = sqlite3.connect(db_path)
    elif emit_db:
        # Rebuild from scratch so re-consolidation can't leave stale tables behind.
        try:
            db_path.unlink(missing_ok=True)
        except OSError as e:  # e.g. the .db is open in a viewer
            log.warning(f"[!] {db_path.name} is locked (open elsewhere?); not rebuilt: {e}")
            not_built.append(f"{db_path.name}: locked, not rebuilt ({e})")
            if not emit_xlsx:
                return not_built    # nothing else to produce
        else:
            conn = sqlite3.connect(db_path)
    if conn is None:
        # Every sheet is read out of a table, so an .xlsx-only build loads its
        # tables into a scratch database -- the merged path's way, now everyone's.
        scratch = db_path.with_name(f".{db_path.stem}.aeng-merge.db")
        try:
            scratch.unlink(missing_ok=True)
            conn = sqlite3.connect(scratch)
        except (OSError, sqlite3.Error) as e:
            log.warning(f"[!] {machine.name}: no scratch database for the .xlsx: {e}")
            not_built.append(f"{xlsx_path.name}: no scratch database to build it in ({e})")
            return not_built
    conn.executescript(_PRAGMA_FAST)
    stage = _stage_path(db_path)
    tableload.attach_stage(conn, stage)
    part_dir = _part_dir(machine)
    # constant_memory: xlsxwriter flushes each row as it is written, so a big sheet
    # (e.g. MFT) never holds the whole workbook in RAM.
    # The workbook is opened here, before any table is read. If last run's .xlsx is
    # open in Excel that raises, and letting it escape would abandon the .db half
    # built (connection open, no tables, file left on disk looking valid) -- so it
    # degrades to .db-only, the same way a locked .db degrades to .xlsx-only above.
    xls = None
    if emit_xlsx:
        try:
            xls = pd.ExcelWriter(xlsx_path, engine="xlsxwriter",
                                 engine_kwargs={"options": {"constant_memory": True}})
        except OSError as e:
            log.warning(f"[!] {xlsx_path.name} is locked (open in Excel?); "
                        f"writing the .db only: {e}")
            not_built.append(f"{xlsx_path.name}: locked, not written ({e})")
            if scratch is not None:
                tableload.detach_stage(conn, stage)
                conn.close()
                scratch.unlink(missing_ok=True)
                return not_built    # neither output can be produced

    def _sheet(name: str) -> None:
        """The table's sheet, read back out of it, when it fits Excel."""
        nonlocal xlsx_written
        if xls is not None and _sheet_from_table(conn, xls, name):
            xlsx_written += 1
            if on_step:        # xlsx-pass tick (once per sheet that fits)
                on_step()

    parts = None
    try:
        if incr is not None:
            _incr_prepare(conn, incr, {r["name"] for r in keep.values() if r})
        # CSVs: handler parsers no longer emit header-only CSVs (a 0-row result
        # writes no file), so an empty table here only comes from a parser that
        # still produces one. The .xlsx mirrors the .db except over-limit sheets.
        load = [f for f in csv_candidates if keep[f] is None]
        if workers > 1 and len(load) > 1:
            part_dir.mkdir(parents=True, exist_ok=True)
            parts = _parts(_csv_part, [(f, part_dir / f"part{i}.db")
                                       for i, f in enumerate(load)],
                           [f.name for f in load], min(workers, len(load)))
        for csv_file in csv_candidates:
            name = _unique_name(csv_file, used)
            if keep[csv_file] is not None:
                _keep_table(incr, keep[csv_file], name, records, dropped)
                db_written += 1
                if on_step:
                    on_step()
                continue
            if parts is None:
                shape = _load_csv(conn, name, csv_file, problems=not_built)
            else:
                part = next(parts)
                not_built.extend(part.problems)
                shape = part.shape
                if part.db is not None and not _take_part(conn, part.db, name,
                                                          csv_file.name, not_built):
                    shape = None
            if on_step:        # db-pass tick (once per input, read or not)
                on_step()
            if shape is None:
                used.discard(name.lower())
                continue
            db_written += 1
            if shape.skipped and dropped is not None:
                dropped[name] = dropped.get(name, 0) + shape.skipped
            records.append({"name": name, "inputs": [rels[csv_file]],
                            "dropped": shape.skipped})
            _sheet(name)
        # LiveResponse JSON: each artifact (and the suspicious findings) as a table.
        for jf in json_candidates:
            if keep[jf] is not None:
                _keep_table(incr, keep[jf], _unique(lr_table(jf.stem), used), records,
                            dropped)
                db_written += 1
                if on_step:
                    on_step()
                continue
            df = _read_json(jf)
            if on_step:
                on_step()
            if df is None:
                continue
            name = _unique(lr_table(jf.stem), used)
            wrote, _df = _to_db(conn, name, df)
            if not wrote:
                continue
            db_written += 1
            records.append({"name": name, "inputs": [rels[jf]], "dropped": 0})
            _sheet(name)
        if scratch is None and db_written:
            tableload.detach_stage(conn, stage)
            dbnav.finish(conn, indexes=db_indexes)
    finally:
        tableload.detach_stage(conn, stage)
        conn.close()
        if xls is not None:
            try:
                xls.close()    # ExcelWriter with no sheets still needs a clean close
            except Exception:  # noqa: BLE001
                pass
            if not xlsx_written:
                xlsx_path.unlink(missing_ok=True)   # don't leave an empty .xlsx
        if scratch is not None:
            scratch.unlink(missing_ok=True)
        if parts is not None:
            parts.close()
        shutil.rmtree(part_dir, ignore_errors=True)

    if scratch is None and db_written == 0:
        db_path.unlink(missing_ok=True)
    return not_built


def consolidate_machine(idx: int, machine: Machine, q=None,
                        emit_db: bool = True, emit_xlsx: bool = True,
                        db_indexes: bool = True) -> tuple[int, str | None]:
    """Pool worker (module-level so it is picklable for a process pool).

    Builds the configured outputs for one machine and, if `q` is given (a progress
    queue), pushes `(idx, True)` per step and a final `(idx, False)` when finished.
    Returns `(idx, error_or_None)`: failures come back as data rather than being
    logged, since this may run in a child process with no log handlers."""
    err: str | None = None
    try:
        build(machine, on_step=(lambda: q.put((idx, True))) if q is not None else None,
              emit_db=emit_db, emit_xlsx=emit_xlsx, db_indexes=db_indexes)
    except Exception as e:  # noqa: BLE001 - reported to the parent, never silently dropped
        err = f"{type(e).__name__}: {e}"
    if q is not None:
        q.put((idx, False))   # machine finished -> bar to 100%
    return idx, err


# --------------------------------------------------------------------------- #
# Merged consolidation: one .db per HOST instead of one per volume
# --------------------------------------------------------------------------- #
# A machine with ten shadow copies is eleven machines here, so the analyst gets
# eleven .db files each holding its own art_evtx_security -- and finding one logon
# means opening all eleven. Merging folds the same artifact across a host's
# volumes into ONE table, dropping the rows the volumes share and recording, per
# surviving row, which volumes carried it. The per-volume CSVs stay on disk
# untouched: this is a consolidated VIEW, not a rewrite of the evidence.

_VOL_COL = "_aeng_vol"          # per-row volume tag, only ever inside the staging table
_STAGE = "_aeng_stage"          # staging table, dropped as soon as its group is folded
_XLSX_CHUNK = 100_000           # rows per read_sql->to_excel hop (bounded memory)
_MAX_CANON_CASES = 500          # give up canonicalising `volumes` past this many combos
_PROV_SAMPLE = 50               # rows sampled per column when sniffing provenance


@dataclass
class Unit:
    """One consolidation output: either a single machine, or a host's volumes
    (live disk + shadow copies) folded into one .db/.xlsx/report.txt."""

    name: str                   # output basename (the host)
    path: Path                  # directory the outputs are written to
    members: list[Machine]      # contributing volumes, live first then VSS1..n
    labels: list[str] = field(default_factory=list)   # per-member volume label

    @property
    def primary(self) -> Machine:
        """The machine the unit is named and identified after (the live volume)."""
        return self.members[0]

    @property
    def merged(self) -> bool:
        return len(self.members) > 1

    def output(self, ext: str) -> Path:
        """The unit's `.db` / `.xlsx`: a merged host's in its collection folder,
        a single machine's wherever that machine says (`Machine.out_base`)."""
        base = self.path / self.name if self.merged else self.primary.out_base
        return base.with_name(base.name + ext)


_VSS_SUFFIX = re.compile(r"_VSS\d+$", re.IGNORECASE)


def _host_of(machine: Machine) -> str:
    """The host a machine belongs to: `HOST_VSS3` and `HOST` are the same host."""
    return _VSS_SUFFIX.sub("", machine.name) if machine.is_vss else machine.name


def _vss_ordinal(machine: Machine) -> int:
    mo = re.search(r"(\d+)$", machine.name)
    return int(mo.group(1)) if mo else 0


def _vol_label(machine: Machine) -> str:
    """Short label for the volume a machine represents: `C`, `VSS3`, `live`."""
    return machine.volumes[0].name if machine.volumes else machine.name


def _labels_for(machines: list[Machine]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in machines:
        base = label = _vol_label(m)
        i = 1
        while label in seen:                # two volumes claiming one name
            label = f"{base}#{i}"
            i += 1
        seen.add(label)
        out.append(label)
    return out


def plan_units(results, merge_vss: bool = True):
    """Group `[(machine, runs)]` into consolidation units.

    Without `merge_vss` -- or with no shadow copies parsed -- this is the identity:
    one unit per machine, byte-for-byte today's behaviour. With it, a host's live
    volume and its `VSS<n>` siblings become a single unit whose outputs land in the
    collection folder (the parent both share), so `<coll>/HOST.db` sits beside
    `C/` and `VSS1/` rather than inside either.

    Grouping is by (collection folder, host name): siblings on disk that the
    detector already named after the same host. A group merges ONLY if it holds a
    live volume AND at least one snapshot of it -- merging is a fold of volumes,
    never of acquisitions. Two separate machines can legitimately share both keys:
    a LiveResponse-only collection is rooted at the collection folder itself, and a
    loose EVTX drop renamed after the host it logged sits beside it, so both have
    the CASE ROOT as their parent and the same name. Folding those together would
    conflate two acquisitions and write the result at the top of the case.
    """
    def solo(m: Machine, runs):
        return (Unit(m.name, m.path, [m], [_vol_label(m)]), runs)

    if not merge_vss or not any(m.is_vss for m, _ in results):
        return [solo(m, runs) for m, runs in results]

    groups: dict[tuple[str, str], list] = {}
    units: list[tuple[Unit, list]] = []
    for m, runs in results:
        # A memory unit is renamed after the host its processes name, and it sits
        # beside that host's disk when both came in one acquisition folder -- the
        # two keys this grouping uses. It is a different acquisition, never a
        # volume of the disk, so it is never a candidate (v0.7.88).
        if m.collector == "memory":
            units.append(solo(m, runs))
            continue
        try:
            parent = str(m.path.parent.resolve()).lower()
        except OSError:                     # unreachable path: keep it ungrouped
            parent = str(m.path.parent).lower()
        groups.setdefault((parent, _host_of(m).lower()), []).append((m, runs))

    for members in groups.values():
        live = [x for x in members if not x[0].is_vss]
        vss = sorted((x for x in members if x[0].is_vss), key=lambda x: _vss_ordinal(x[0]))
        if not live or not vss:
            units += [solo(m, runs) for m, runs in members]
            continue
        ordered = [live[0], *vss]
        machines = [m for m, _ in ordered]
        runs = [r for _, rs in ordered for r in rs]
        primary = machines[0]
        units.append((Unit(primary.name, primary.path.parent, machines,
                           _labels_for(machines)), runs))
        # Anything else that merely shares the folder and the name is its own
        # acquisition and keeps its own outputs.
        units += [solo(m, r) for m, r in live[1:]]
    return units


def count_unit_inputs(unit: Unit) -> int:
    return sum(count_inputs(m) for m in unit.members)


def stale_outputs(unit: Unit) -> list[Path]:
    """Per-volume outputs a MERGED unit will no longer produce but that an earlier
    (unmerged) run may have left behind. Reported, never deleted: removing files
    from inside a case is the analyst's call, not the engine's.

    Also a memory unit's `.db`/`.xlsx` INSIDE its folder: v0.7.88 wrote them there,
    v0.7.89 writes them beside the image, and the old pair would otherwise sit on
    as a second database of the same image that nothing rebuilds."""
    if not unit.merged:
        m = unit.primary
        if m.outputs_at is None:
            return []
        old = (m.path / f"{m.name}.db", m.path / f"{m.name}.xlsx")
        current = {unit.output(".db"), unit.output(".xlsx")}
        return [p for p in old if p.is_file() and p not in current]
    out: list[Path] = []
    for m in unit.members:
        for p in (m.path / f"{m.name}.db", m.path / f"{m.name}.xlsx", m.path / "report.txt"):
            if p.is_file():
                out.append(p)
    return out


def write_stale_list(paths: list[Path], root: Path) -> Path | None:
    """Write the EXACT list of stale per-volume outputs to `<root>/stale-outputs.txt`.

    One absolute path per line and nothing else, so the list can be acted on as it
    stands (`Get-Content stale-outputs.txt | Remove-Item`) instead of rebuilt by
    hand from a count and one example. Rebuilding it by hand is precisely where it
    goes wrong: the same folders also hold the outputs this run DOES rebuild, and
    the two are told apart only by which volume directory they sit in -- a filter
    that is easy to write too broadly (catching a live machine's current
    report.txt) or too narrowly (missing the per-snapshot .db files, which are the
    ones holding the gigabytes).

    Nothing is deleted here; that stays the analyst's call. An empty list truncates
    a file an earlier run wrote, because its contents may already have been acted
    on and a list that no longer matches the disk is worse than no list at all.
    """
    dest = root / STALE_LIST
    if not paths:
        if dest.is_file():
            dest.write_text("", encoding="utf-8")
        return None
    dest.write_text("".join(f"{p}\n" for p in paths), encoding="utf-8")
    return dest


def _q(name: str) -> str:
    """A SQLite identifier, quoted."""
    return '"' + str(name).replace('"', '""') + '"'


def _volumes_col(cols: list[str]) -> str:
    """Name for the provenance column, stepped aside if the artifact already has
    one called `volumes` (a duplicate column name would fail the CREATE TABLE)."""
    taken = {c.lower() for c in cols}
    name = "volumes"
    i = 1
    while name.lower() in taken:
        name = f"aeng_volumes_{i}"
        i += 1
    return name


def _unit_groups(unit: Unit) -> tuple[dict[str, list[tuple[str, Path]]], dict[str, str]]:
    """Map every input file of every member to the artifact it belongs to.

    Keyed by the path RELATIVE to the volume's CSVs/ root (`EventLogs/
    art_evtx_security.csv`), not the basename: two different artifacts that happen to
    share a basename in different categories must not be folded into one table.
    Returns (key -> [(volume label, file)], key -> table basename).
    """
    groups: dict[str, list[tuple[str, Path]]] = {}
    names: dict[str, str] = {}
    for label, m in zip(unit.labels, unit.members):
        csv_root = m.path / "CSVs"
        for p in sorted(_iter_csvs(csv_root)):
            key = "csv:" + p.relative_to(csv_root).as_posix().lower()
            groups.setdefault(key, []).append((label, p))
            names.setdefault(key, p.stem)
        json_root = m.path / "JSONs"
        if json_root.is_dir():
            for p in sorted(json_root.glob("*.json")):
                key = "json:" + p.name.lower()
                groups.setdefault(key, []).append((label, p))
                names.setdefault(key, lr_table(p.stem))
    return groups, names


def _sniff_provenance(columns: list[str], sample: list[list], root: Path, label: str,
                      found: set[str]) -> None:
    """Flag columns whose values embed the volume's own location on disk.

    EZ-tools artifacts carry a `SourceFile` holding the full path of the file they
    parsed -- which differs per volume by construction, so leaving it in the
    grouping key would make every row unique and the merge a no-op (measured: a
    whole-row match found ZERO duplicates across eleven volumes until this column
    was excluded). Sniffed from the data instead of a column-name list, so a
    parser that names it differently is still caught: the first value of each
    column in the file's first rows.
    """
    root_s = str(root).lower()
    tag = f"\\{label}\\".lower()
    for i, col in enumerate(columns):
        if not col or col in found:
            continue
        v = next((r[i] for r in sample[:_PROV_SAMPLE]
                  if i < len(r) and r[i] not in ("", None)), None)
        if v is None:
            continue
        v = str(v).lower()
        if root_s in v or tag in v:
            found.add(col)


@dataclass
class _Staged:
    """One volume's copy of an artifact, in the staging database."""

    table: str
    columns: list[str]
    types: list[str]
    sample: list[list]
    skipped: int = 0


def _stage_source(conn: sqlite3.Connection, table: str, path: Path,
                  problems: list[str] | None = None) -> _Staged | None:
    """One volume's copy of an artifact into the staging database as `table`, or
    None when there is nothing to read. A CSV through `tableload`; a LiveResponse
    JSON through pandas, as `build` reads it, its columns TEXT."""
    if path.suffix.lower() == ".json":
        df = _read_json(path)
        if df is None:
            return None
        cols = [str(c) for c in df.columns]
        tableload.create(conn, table, cols, [tableload.TEXT] * len(cols), tableload.STAGE_DB)
        rows = [[None if v != v else (v if isinstance(v, str) else str(v))  # noqa: PLR0124
                 for v in r] for r in df.itertuples(index=False, name=None)]
        conn.executemany(f"INSERT INTO {tableload.STAGE_DB}.{_q(table)} VALUES "
                         f"({', '.join('?' * len(cols))})", rows)
        return _Staged(table, cols, [tableload.TEXT] * len(cols), rows[:_PROV_SAMPLE])
    shape = _load_csv(conn, table, path, into=tableload.STAGE_DB, typed=False,
                      problems=problems)
    if shape is None:
        return None
    return _Staged(table, shape.columns, shape.types, shape.sample, shape.skipped)


def _one_type(types: set[str]) -> str:
    """The type of a column the volumes judged as `types`: INTEGER or REAL only
    when every volume's values are that (`tableload.column_type`'s rule over all
    of them: integers next to floats are TEXT)."""
    if types in ({tableload.INTEGER}, {tableload.REAL}):
        return next(iter(types))
    return tableload.TEXT


def _fold_group(conn: sqlite3.Connection, name: str, sources: list[tuple[str, Path]],
                roots: dict[str, Path],
                problems: list[str] | None = None) -> tuple[int, dict[str, int], int]:
    """Stage every volume's copy of one artifact, then fold it into `name`.

    Deduplication happens IN SQLite: the volumes are appended to a staging table
    and collapsed with `GROUP BY <every non-provenance column>`, which is bounded
    by disk rather than by RAM (a Python set over 2.6M rows is not). The grouping
    key is the whole row on purpose -- an identifier key would be smaller, but a
    cleared log restarts its record IDs, and then two genuinely different events
    share one. Whole-row means the worst case is "a duplicate survives", never
    "an event is lost".

    A column takes the type every volume agrees on: one volume's text makes it
    TEXT. Every volume is staged as TEXT and typed once, here, from its text --
    so a value keeps its spelling whichever volume it came from.

    Returns (rows staged, rows staged per volume, lines dropped).
    """
    stage = tableload.STAGE_DB
    staged: list[tuple[str, _Staged, list[str]]] = []      # (label, source, its targets)
    cols: list[str] = []
    canon: dict[str, str] = {}
    types: dict[str, set[str]] = {}
    prov: set[str] = set()
    dropped = 0
    for k, (label, p) in enumerate(sources):
        src = _stage_source(conn, f"src_{k}", p, problems)
        if src is None:
            continue
        dropped += src.skipped
        # Union of the headers, first spelling wins; case-insensitive so a volume
        # that capitalises a column differently lands in the same one. A file
        # carrying both `Time` and `time` keeps the first ("" = not taken).
        targets: list[str] = []
        seen: set[str] = set()
        for c, t in zip(src.columns, src.types):
            key = c.lower()
            if key in seen:
                targets.append("")
                continue
            seen.add(key)
            if key not in canon:
                canon[key] = c
                cols.append(c)
            types.setdefault(canon[key], set()).add(t)
            targets.append(canon[key])
        _sniff_provenance(targets, src.sample, roots[label], label, prov)
        staged.append((label, src, targets))
    if not staged:
        return 0, {}, dropped

    col_types = [_one_type(types[c]) for c in cols]
    tableload.create(conn, _STAGE, cols + [_VOL_COL], col_types + [tableload.TEXT], stage)
    per_vol: dict[str, int] = {}
    total = 0
    for label, src, targets in staged:
        into = [t for t in targets if t]
        picks = [_q(c) for c, t in zip(src.columns, targets) if t]
        cur = conn.execute(
            f"INSERT INTO {stage}.{_q(_STAGE)} ({', '.join(_q(c) for c in into)}, "
            f"{_q(_VOL_COL)}) SELECT {', '.join(picks)}, ? FROM {stage}.{_q(src.table)}",
            (label,))
        n = max(cur.rowcount or 0, 0)
        per_vol[label] = per_vol.get(label, 0) + n
        total += n
        conn.execute(f"DROP TABLE {stage}.{_q(src.table)}")
    if not total:
        conn.execute(f"DROP TABLE IF EXISTS {stage}.{_q(_STAGE)}")
        return 0, {}, dropped

    grouped = [c for c in cols if c not in prov] or cols
    volcol = _volumes_col(cols)
    select = ", ".join(_q(c) if c in grouped else f"MAX({_q(c)})" for c in cols)
    tableload.create(conn, name, cols + [volcol], col_types + [tableload.TEXT])
    conn.execute(
        f"INSERT INTO {_q(name)} SELECT {select}, "
        f"group_concat(DISTINCT {_q(_VOL_COL)}) "
        f"FROM {stage}.{_q(_STAGE)} GROUP BY {', '.join(_q(c) for c in grouped)}"
    )
    conn.execute(f"DROP TABLE {stage}.{_q(_STAGE)}")
    return total, per_vol, dropped


def _write_single(conn: sqlite3.Connection, name: str, source: tuple[str, Path],
                  problems: list[str] | None = None) -> tuple[int, int]:
    """An artifact only ONE volume produced: written through unchanged, with a
    constant `volumes` column. (rows written, lines dropped)

    Deliberately NOT folded: there is nothing to merge, and collapsing a volume's
    own repeated rows is not this feature's job -- merging removes what the volumes
    duplicate of each other, never what an artifact legitimately repeats. This is
    also the path every LiveResponse JSON takes (it exists on the live volume only).
    """
    label, path = source
    if path.suffix.lower() == ".json":
        df = _read_json(path)
        if df is None:
            return 0, 0
        df[_volumes_col(list(df.columns))] = label
        wrote, df = _to_db(conn, name, df)
        return (len(df) if wrote else 0), 0
    try:
        cols = tableload.columns(path, _detect_sep(path))
    except Exception as e:  # noqa: BLE001 - as _load_csv says it
        log.warning(f"[!] {path.name}: unreadable, NOT in the .db/.xlsx "
                    f"({type(e).__name__}: {e})")
        if problems is not None:
            problems.append(f"{path.name}: unreadable, not in the .db "
                            f"({type(e).__name__}: {e})"[:300])
        return 0, 0
    if cols is None:
        return 0, 0
    shape = _load_csv(conn, name, path, extra={_volumes_col(cols): label},
                      problems=problems)
    if shape is None:
        return 0, 0
    return shape.rows, shape.skipped


def _merge_group(conn: sqlite3.Connection, name: str, sources: list[tuple[str, Path]],
                 roots: dict[str, Path], labels: list[str],
                 problems: list[str] | None) -> dict:
    """One artifact of a merged unit into table `name`: written through when one
    volume has it, folded when several do, then its `volumes` put in order. Its
    counts: rows staged, per volume, unique to each volume, lines dropped."""
    single = len(sources) == 1
    try:
        if single:                          # nothing to merge: written through
            staged, drop = _write_single(conn, name, sources[0], problems)
            return {"staged": staged, "per_vol": {sources[0][0]: staged},
                    "unique": {sources[0][0]: staged}, "drop": drop}
        staged, per_vol, drop = _fold_group(conn, name, sources, roots, problems)
    except Exception as e:  # noqa: BLE001
        # No longer the int-past-64-bits retry of the pandas loader: a column is
        # a number only when every value fits. What is left is a real failure,
        # and the table is not in the .db -- said.
        # Named by its input: in a worker the table is only `t`.
        what = sources[0][1].name
        log.warning(f"[!] merge: {what}: NOT in the .db ({type(e).__name__}: {e})")
        if problems is not None:
            problems.append(f"{what}: not in the .db ({type(e).__name__}: {e})"[:300])
        return {"staged": 0, "per_vol": {}, "unique": {}, "drop": 0}
    unique: dict[str, int] = {}
    if staged:                              # folded: normalise `volumes` and count
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({_q(name)})")]
        unique = _canonicalise_volumes(conn, name, cols[-1] if cols else "volumes", labels)
    return {"staged": staged, "per_vol": per_vol, "unique": unique, "drop": drop}


def _canonicalise_volumes(conn: sqlite3.Connection, name: str, volcol: str,
                          order: list[str]) -> dict[str, int]:
    """Put `volumes` in volume order and count what is unique to each volume.

    `group_concat` emits its members in scan order, so the same pair of volumes can
    come out as `C,VSS3` in one table and `VSS3,C` in the next. The distinct
    combinations are few, so they are rewritten in one pass with a CASE (never one
    UPDATE per combination, which would be one full scan each).

    Returns rows found in exactly one volume, per volume -- the number that tells
    the analyst which snapshot is worth opening.
    """
    rank = {v: i for i, v in enumerate(order)}
    try:
        combos = conn.execute(
            f"SELECT {_q(volcol)}, COUNT(*) FROM {_q(name)} GROUP BY 1").fetchall()
    except sqlite3.Error as e:
        log.debug(f"merge: {name}: volume stats unavailable: {e}")
        return {}
    unique: dict[str, int] = {}
    rewrite: list[tuple[str, str]] = []
    for raw, n in combos:
        parts = sorted({p for p in str(raw or "").split(",") if p},
                       key=lambda v: (rank.get(v, len(rank)), v))
        if len(parts) == 1:
            unique[parts[0]] = unique.get(parts[0], 0) + n
        fixed = ",".join(parts)
        if raw is not None and fixed != raw:
            rewrite.append((raw, fixed))
    if rewrite and len(rewrite) <= _MAX_CANON_CASES:
        cases = " ".join("WHEN ? THEN ?" for _ in rewrite)
        params = [x for pair in rewrite for x in pair]
        try:
            conn.execute(
                f"UPDATE {_q(name)} SET {_q(volcol)} = "
                f"CASE {_q(volcol)} {cases} ELSE {_q(volcol)} END", params)
            conn.commit()                   # an UPDATE opens a transaction; DDL later
        except sqlite3.Error as e:          # cosmetic only, never fatal
            log.debug(f"merge: {name}: could not order the volume column: {e}")
    return unique


def _sheet_from_table(conn: sqlite3.Connection, xls, name: str) -> bool:
    """Write a merged table to its .xlsx sheet, streaming it out of SQLite.

    The deduplicated table only exists in the .db, so the sheet has to be read back
    -- in chunks, because a table that fits Excel can still be a million rows and
    xlsxwriter is in constant_memory mode precisely so nothing is held whole."""
    try:
        n = conn.execute(f"SELECT COUNT(*) FROM {_q(name)}").fetchone()[0]
    except sqlite3.Error:
        return False
    if n > _XLSX_MAX_ROWS - 1:
        return False
    sql = f"SELECT * FROM {_q(name)}"
    try:
        ws = None
        row = 1                             # row 0 is the header
        for chunk in pd.read_sql_query(sql, conn, chunksize=_XLSX_CHUNK):
            if ws is None:
                if chunk.shape[1] > _XLSX_MAX_COLS:
                    return False
                ws = _sheet_open(xls, name, chunk.columns)
            row = _append_rows(ws, chunk, row)
        return ws is not None
    except Exception as e:  # noqa: BLE001
        log.debug(f"excel: sheet {name}: {e}")
        return False


def _empty_stats(unit: Unit) -> dict:
    return {"merged": unit.merged, "volumes": list(unit.labels),
            "artifacts": {}, "rows": {}, "unique": {}, "total_rows": 0,
            "merged_rows": 0, "tables": 0,
            # lines with more fields than their header, not in the .db, per table
            # (AE-123): the run's verdict says so, and report.txt names them
            "dropped": {},
            # outputs this unit could not produce without raising (locked file,
            # no scratch database) -- carried to the parent, which owns the
            # verdict and, in a process pool, the only working log handlers
            "not_built": []}


def _build_merged(unit: Unit, on_step: Callable[[], None] | None,
                  emit_db: bool, emit_xlsx: bool, db_indexes: bool = True,
                  workers: int = 1, incr: _Incr | None = None,
                  records: list[dict] | None = None) -> dict:
    """Fold a host's volumes into one .db/.xlsx. See `_fold_group` for the dedup."""
    stats = _empty_stats(unit)
    groups, names = _unit_groups(unit)
    if not groups:
        return stats
    roots = {label: m.path for label, m in zip(unit.labels, unit.members)}

    db_path = unit.output(".db")
    xlsx_path = unit.output(".xlsx")
    tmp_db: Path | None = None
    conn: sqlite3.Connection | None = None
    if records is None:
        records = []
    member = dict(zip(unit.labels, unit.members))
    keys = sorted(groups)
    rels = {k: sorted(f"{member[lb].name}/{p.relative_to(member[lb].path).as_posix()}"
                      for lb, p in groups[k]) for k in keys}
    keep = {k: incr.kept(rels[k]) if incr is not None else None for k in keys}
    if emit_db and incr is not None:
        # Incremental (AE-129): the tables of unchanged artifacts stay where they are.
        conn = sqlite3.connect(db_path)
    elif emit_db:
        try:
            db_path.unlink(missing_ok=True)     # rebuilt from scratch, no stale tables
        except OSError as e:
            log.warning(f"[!] {db_path.name} is locked (open elsewhere?); not rebuilt: {e}")
            stats["not_built"].append(f"{db_path.name}: locked, not rebuilt ({e})")
            if not emit_xlsx:
                return stats
        else:
            conn = sqlite3.connect(db_path)
    if conn is None:
        if not emit_xlsx:
            return stats
        # The deduplication IS a SQL GROUP BY, so an .xlsx-only merge still needs a
        # database to do it in -- a scratch one, removed on the way out.
        tmp_db = unit.path / f".{unit.name}.aeng-merge.db"
        try:
            tmp_db.unlink(missing_ok=True)
            conn = sqlite3.connect(tmp_db)
        except (OSError, sqlite3.Error) as e:
            log.warning(f"[!] {unit.name}: cannot merge without a scratch database: {e}")
            stats["not_built"].append(f"{xlsx_path.name}: no scratch database to "
                                      f"merge in ({e})")
            return stats
    conn.executescript(_PRAGMA_MERGE)
    stage = _stage_path(db_path)
    tableload.attach_stage(conn, stage)

    xls = None
    if emit_xlsx:
        try:
            xls = pd.ExcelWriter(xlsx_path, engine="xlsxwriter",
                                 engine_kwargs={"options": {"constant_memory": True}})
        except OSError as e:
            log.warning(f"[!] {xlsx_path.name} is locked (open in Excel?); "
                        f"writing the .db only: {e}")
            stats["not_built"].append(f"{xlsx_path.name}: locked, not written ({e})")
            if tmp_db is not None:          # the scratch db existed only for the .xlsx
                tableload.detach_stage(conn, stage)
                conn.close()
                tmp_db.unlink(missing_ok=True)
                return stats

    used: set[str] = set()
    db_written = xlsx_written = 0
    parts = None
    try:
        if incr is not None:
            _incr_prepare(conn, incr, {r["name"] for r in keep.values() if r})
        load = [k for k in keys if keep[k] is None]
        part_dir = _part_dir(unit.primary)
        if workers > 1 and len(load) > 1:
            part_dir.mkdir(parents=True, exist_ok=True)
            parts = _parts(_merge_part, [(groups[k], roots, list(unit.labels),
                                          part_dir / f"part{i}.db")
                                         for i, k in enumerate(load)],
                           [names[k] for k in load], min(workers, len(load)))
        for key in keys:
            sources = groups[key]
            name = _unique(names[key], used)
            rec = keep[key]
            if rec is not None:
                _keep_table(incr, rec, name, records, None)
                counts = rec["counts"]
            elif parts is None:
                counts = _merge_group(conn, name, sources, roots, list(unit.labels),
                                      stats["not_built"])
            else:
                part = next(parts)
                stats["not_built"].extend(part.problems)
                counts = part.merged or {"staged": 0, "per_vol": {}, "unique": {}, "drop": 0}
                if part.db is not None and not _take_part(
                        conn, part.db, name, sources[0][1].name, stats["not_built"]):
                    counts = {"staged": 0, "per_vol": {}, "unique": {},
                              "drop": counts["drop"]}
            staged, per_vol = counts["staged"], counts["per_vol"]
            unique, drop = counts["unique"], counts["drop"]
            if drop:
                stats["dropped"][name] = stats["dropped"].get(name, 0) + drop
            if on_step:
                for _ in sources:           # one db-pass tick per input file
                    on_step()
            if rec is not None:
                merged_rows = rec["merged_rows"]
            else:
                merged_rows = conn.execute(
                    f"SELECT COUNT(*) FROM {_q(name)}").fetchone()[0] if staged else 0
                # Every table in the .db is recorded -- one volume's header-only
                # artifact too -- so the next incremental build knows them all.
                if conn.execute("SELECT 1 FROM main.sqlite_master WHERE type='table' "
                                "AND name=?", (name,)).fetchone():
                    records.append({"name": name, "inputs": rels[key], "counts": counts,
                                    "merged_rows": merged_rows})
            if not staged:
                continue
            db_written += 1
            for label, n in per_vol.items():
                stats["rows"][label] = stats["rows"].get(label, 0) + n
                stats["artifacts"][label] = stats["artifacts"].get(label, 0) + 1
            stats["total_rows"] += staged
            for label, n in unique.items():
                stats["unique"][label] = stats["unique"].get(label, 0) + n
            stats["merged_rows"] += merged_rows
            if xls is not None:
                # Every table only exists in the .db: its sheet is streamed back
                # out of it.
                try:
                    if _sheet_from_table(conn, xls, name):
                        xlsx_written += 1
                except Exception as e:  # noqa: BLE001
                    log.debug(f"excel: sheet {name}: {e}")
                if on_step:                 # xlsx-pass tick (once per sheet)
                    on_step()
    finally:
        stats["tables"] = db_written
        tableload.detach_stage(conn, stage)
        if parts is not None:
            parts.close()
        shutil.rmtree(_part_dir(unit.primary), ignore_errors=True)
        try:
            conn.commit()
            # Staging is transient but its pages are not: dropping the table only
            # moves them to the free list, so the merged .db would keep the
            # high-water mark of the biggest artifact it ever staged (measured:
            # 214 MB of file for 94k surviving rows). VACUUM rewrites it down to
            # what is actually left -- cheap here, since that is the small part.
            # Not on an incremental build: it would rewrite the whole .db to
            # save the pages of the few tables it reloaded.
            if emit_db and tmp_db is None and db_written and incr is None:
                conn.execute("VACUUM")
        except sqlite3.Error as e:
            log.debug(f"merge: {unit.name}: {e}")
        if emit_db and tmp_db is None and db_written:
            # After the VACUUM, which would otherwise rewrite every index too --
            # and whether or not it worked: a VACUUM that found no room costs
            # file size, not the indexes and the views.
            dbnav.finish(conn, indexes=db_indexes)
        conn.close()
        if xls is not None:
            try:
                xls.close()
            except Exception:  # noqa: BLE001
                pass
            if not xlsx_written:
                xlsx_path.unlink(missing_ok=True)
        if tmp_db is not None:
            tmp_db.unlink(missing_ok=True)
        elif emit_db and db_written == 0:
            db_path.unlink(missing_ok=True)
    return stats


def _unit_inputs(unit: Unit) -> list[tuple[str, Path]]:
    """Every file a build of this unit would read, keyed by a path relative to the
    unit so a moved case folder does not look like a changed one."""
    out: list[tuple[str, Path]] = []
    for m in unit.members:
        for pth in _iter_csvs(m.path / "CSVs"):
            out.append((f"{m.name}/{pth.relative_to(m.path).as_posix()}", pth))
        jroot = m.path / "JSONs"
        if jroot.is_dir():
            for pth in sorted(jroot.glob("*.json")):
                out.append((f"{m.name}/{pth.relative_to(m.path).as_posix()}", pth))
    return sorted(out)


def _file_digest(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return "unreadable"
    return h.hexdigest()


def unit_fingerprint(unit: Unit, emit_db: bool, emit_xlsx: bool,
                     db_indexes: bool = True) -> tuple[str, dict[str, str]]:
    """Digest of everything a rebuild of this unit would depend on, plus the
    per-input digests so a re-run can say WHICH inputs moved.

    Content is hashed, not size+mtime. The cheap heuristic is what `make` uses and
    it is almost always right, but "almost" is the wrong standard when the output
    is a forensic deliverable: a parser rewriting a CSV to the same length inside
    the same mtime tick would leave the analyst reading a .db that silently does
    not contain it. Reading the inputs costs a fraction of consolidating them.
    """
    files = {rel: _file_digest(pth) for rel, pth in _unit_inputs(unit)}
    h = hashlib.sha1()
    h.update(repr(sorted(files.items())).encode("utf-8"))
    h.update(_code_digest(unit, emit_db, emit_xlsx, db_indexes).encode("utf-8"))
    return h.hexdigest()[:16], files


def _code_digest(unit: Unit, emit_db: bool, emit_xlsx: bool, db_indexes: bool) -> str:
    """The code that turns a unit's inputs into outputs, and the settings that
    change what is produced -- flipping emit_xlsx must rebuild, not report
    "unchanged". An incremental build keeps tables only while this holds."""
    h = hashlib.sha1()
    h.update(runner._handler_closure("artifact_engine.core.consolidate:build"))
    h.update(repr([unit.merged, emit_db, emit_xlsx, db_indexes,
                   [m.name for m in unit.members], list(unit.labels)]).encode("utf-8"))
    return h.hexdigest()[:16]


def _marker(unit: Unit) -> Path:
    return unit.path / f".{unit.name}.consolidated"


def unit_cache_state(unit: Unit, emit_db: bool, emit_xlsx: bool,
                     db_indexes: bool = True,
                     fingerprint: tuple[str, dict[str, str]] | None = None) -> tuple[bool, dict]:
    """(is_cached, detail). Cached means the fingerprint matches AND every output
    that was asked for is physically there -- deleting a .db must rebuild it, not
    be papered over by a marker that outlived the file it describes. `detail`
    carries the marker's `dropped` lines when it is cached."""
    digest, files = fingerprint or unit_fingerprint(unit, emit_db, emit_xlsx, db_indexes)
    detail = {"inputs": len(files), "added": 0, "changed": 0, "removed": 0}
    wanted = [unit.output(".db")] if emit_db else []
    if emit_xlsx:
        wanted.append(unit.output(".xlsx"))
    try:
        prev = jsonlib.loads(_marker(unit).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, detail
    old_files = prev.get("files", {}) if isinstance(prev, dict) else {}
    detail["added"] = len(set(files) - set(old_files))
    detail["removed"] = len(set(old_files) - set(files))
    detail["changed"] = sum(1 for k, v in files.items()
                            if k in old_files and old_files[k] != v)
    if prev.get("fingerprint") != digest:
        return False, detail
    if not all(p.is_file() for p in wanted):
        detail["missing_output"] = True
        return False, detail
    dropped = prev.get("dropped")
    detail["dropped"] = dropped if isinstance(dropped, dict) else {}
    tables = prev.get("tables")
    detail["tables"] = tables if isinstance(tables, list) else []
    return True, detail


def _db_stat(unit: Unit) -> list[int] | None:
    """Size and modification time of the unit's `.db`: an incremental build only
    builds on the `.db` the marker was written for, untouched since."""
    try:
        st = unit.output(".db").stat()
    except OSError:
        return None
    return [st.st_size, st.st_mtime_ns]


def _write_marker(unit: Unit, emit_db: bool, emit_xlsx: bool,
                  db_indexes: bool, fingerprint: tuple[str, dict[str, str]],
                  dropped: dict[str, int], code: str = "",
                  tables: list[dict] | None = None) -> None:
    """`fingerprint` is the one taken before the build read its inputs (AE-129:
    hashing them again afterwards was a second full read of every input, 7 s on
    a 15 GB unit). Taken first, it is the safe direction too: an input changed
    while the build ran no longer matches, and the next run rebuilds. `dropped`
    is kept so a run that finds the unit unchanged still says what is not in it.
    `code`, `tables` (each table, its inputs and counts) and the `.db`'s size and
    time are what the next build needs to reload only the tables whose inputs
    changed (`_incremental`)."""
    digest, files = fingerprint
    try:
        _marker(unit).write_text(jsonlib.dumps(
            {"fingerprint": digest, "engine": __version__,
             "built_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "emit_db": emit_db, "emit_xlsx": emit_xlsx, "db_indexes": db_indexes,
             "files": files, "dropped": dropped, "code": code,
             "tables": tables or [], "db_stat": _db_stat(unit) if emit_db else None},
            indent=0), encoding="utf-8")
    except OSError as e:
        log.debug(f"could not write {_marker(unit).name}: {e}")


def _incremental(unit: Unit, emit_db: bool, emit_xlsx: bool, code: str,
                 files: dict[str, str], prev: dict | None) -> _Incr | None:
    """What this build may keep of the last one, or None for a build in full.

    Only a `.db`-only build of the same code and settings, over the very `.db`
    the last marker was written for (its size and time unchanged), keeps
    anything: an .xlsx is one workbook and is written whole. A table is kept
    when its inputs are the same files with the same content; the rest of the
    checks -- the tables in the `.db` are the recorded ones, each kept table
    keeps its name -- run as the build goes (`_incr_prepare`, `_keep_table`)."""
    if not emit_db or emit_xlsx or not isinstance(prev, dict):
        return None
    tables, old = prev.get("tables"), prev.get("files")
    if (prev.get("code") != code or not isinstance(tables, list) or not tables
            or not isinstance(old, dict)):
        return None
    if prev.get("db_stat") is None or prev.get("db_stat") != _db_stat(unit):
        return None
    try:
        by_inputs = {tuple(r["inputs"]): r for r in tables if isinstance(r["name"], str)}
    except (KeyError, TypeError):
        return None
    same = {k for k, v in files.items() if old.get(k) == v and v != "unreadable"}
    return _Incr(by_inputs, same)


def _in_use(path: Path) -> bool:
    """Whether another program holds `path` open (a SQLite browser, Excel).

    A full build cannot delete such a `.db` and leaves it as it was, said as
    locked; an incremental one could still write into it, and one that then had
    to start over in full would leave it half rebuilt. So an open `.db` gets the
    full build's treatment. Asked by opening it with no sharing at all, which
    Windows refuses while any other handle is open; nothing is read or changed."""
    import os
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                wintypes.HANDLE]
    h = k32.CreateFileW(str(path), 0x80000000, 0, None, 3, 0x80, None)  # GENERIC_READ, OPEN_EXISTING
    if h is None or h == wintypes.HANDLE(-1).value:
        return True
    k32.CloseHandle(wintypes.HANDLE(h))
    return False


def _stats_from_tables(unit: Unit, tables: list) -> dict:
    """A merged unit's counts, summed from its marker's tables: what a unit found
    unchanged reports, as the build that wrote them did."""
    st = _empty_stats(unit)
    for r in tables:
        c = r.get("counts") if isinstance(r, dict) else None
        if not isinstance(c, dict):
            continue
        if c.get("drop"):
            st["dropped"][r["name"]] = st["dropped"].get(r["name"], 0) + c["drop"]
        if not c.get("staged"):
            continue
        st["tables"] += 1
        for label, n in c.get("per_vol", {}).items():
            st["rows"][label] = st["rows"].get(label, 0) + n
            st["artifacts"][label] = st["artifacts"].get(label, 0) + 1
        st["total_rows"] += c["staged"]
        for label, n in c.get("unique", {}).items():
            st["unique"][label] = st["unique"].get(label, 0) + n
        st["merged_rows"] += r.get("merged_rows", 0)
    return st


def build_unit(unit: Unit, on_step: Callable[[], None] | None = None,
               emit_db: bool = True, emit_xlsx: bool = True,
               force: bool = False, db_indexes: bool = True, workers: int = 1) -> dict:
    """Build the outputs for one unit: a plain machine, or a merged host.

    Skipped entirely when every input still hashes to what produced the existing
    outputs. Consolidation was ~29% of a measured 53-minute run and 99.9% of that
    sat in ONE unit, which does not change between runs unless its parsers did --
    so re-running the pipeline after touching one host was rebuilding every other
    host's database for nothing.

    When only some inputs changed, a `.db`-only build reloads only their tables
    and keeps the rest (AE-129, `_incremental`); anything it cannot vouch for
    makes it a build in full. `stats["reused"]` counts the tables kept.
    """
    if not emit_db and not emit_xlsx:
        return _empty_stats(unit)
    # Hashed once, before anything is read (AE-129): what the cache is checked
    # against and what the marker records.
    fingerprint = unit_fingerprint(unit, emit_db, emit_xlsx, db_indexes)
    if not force:
        cached, detail = unit_cache_state(unit, emit_db, emit_xlsx, db_indexes, fingerprint)
        if cached:
            st = (_stats_from_tables(unit, detail["tables"]) if unit.merged
                  else _empty_stats(unit))
            st["cached"], st["inputs"] = True, detail["inputs"]
            st["dropped"] = detail.get("dropped") or {}
            return st
    code = _code_digest(unit, emit_db, emit_xlsx, db_indexes)
    try:
        prev = jsonlib.loads(_marker(unit).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        prev = None
    # From here the outputs are being rewritten: a build that stops part way must
    # not leave a marker vouching for them.
    try:
        _marker(unit).unlink(missing_ok=True)
    except OSError as e:
        log.debug(f"could not remove {_marker(unit).name}: {e}")
    incr = None if force else _incremental(unit, emit_db, emit_xlsx, code,
                                           fingerprint[1], prev)
    if incr is not None and _in_use(unit.output(".db")):
        incr = None                     # the full build says it is locked, and keeps it
    while True:
        tables: list[dict] = []
        try:
            if not unit.merged:
                stats = _empty_stats(unit)
                stats["not_built"] = build(unit.primary, on_step=on_step, emit_db=emit_db,
                                           emit_xlsx=emit_xlsx, db_indexes=db_indexes,
                                           dropped=stats["dropped"], workers=workers,
                                           incr=incr, records=tables)
            else:
                stats = _build_merged(unit, on_step, emit_db, emit_xlsx, db_indexes,
                                      workers, incr=incr, records=tables)
            break
        except _Restart as e:
            log.info(f"    {unit.name}: building in full ({e})")
            incr = None
    stats["reused"] = incr.reused if incr is not None else 0
    if stats["not_built"]:
        # The marker means "these outputs were built from these inputs", and the
        # next run skips a marked unit. Writing it over an output that was never
        # produced -- a locked .db is still THERE, just stale -- turns one locked
        # file into a case that is never rebuilt and never says why.
        return stats
    _write_marker(unit, emit_db, emit_xlsx, db_indexes, fingerprint, stats["dropped"],
                  code, tables)
    return stats


def consolidate_unit(idx: int, unit: Unit, q=None, emit_db: bool = True,
                     emit_xlsx: bool = True, force: bool = False,
                     db_indexes: bool = True, workers: int = 1) -> tuple[int, str | None, dict]:
    """Pool worker for one unit (module-level so it is picklable).

    Returns `(idx, error_or_None, stats)`: like `consolidate_machine`, failures come
    back as data because this may run in a child process with no log handlers."""
    err: str | None = None
    stats = _empty_stats(unit)
    try:
        stats = build_unit(unit, on_step=(lambda: q.put((idx, True))) if q is not None else None,
                           emit_db=emit_db, emit_xlsx=emit_xlsx, force=force,
                           db_indexes=db_indexes, workers=workers)
    except Exception as e:  # noqa: BLE001 - reported to the parent, never silently dropped
        err = f"{type(e).__name__}: {e}"
    if q is not None:
        q.put((idx, False))   # unit finished -> bar to 100%
    return idx, err, stats
