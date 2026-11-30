r"""A CSV into a SQLite table, every value as written (AE-123, AE-129).

Consolidation used to read each CSV with pandas and write it with `to_sql`, and
two things came with that. The values changed: pandas' default NA list turned
`NULL`, `NA`, `N/A` and `None` into NULL, `0001` became 1 and `+0100` 100, an
integer column with one blank became REAL (`1234.0`), and `on_bad_lines="skip"`
dropped a line with more fields than the header without a word. And it was the
slow part of the run: on one real case consolidation took 457 s against 270 s
of parsing, a big CSV read twice by pandas to settle its column types.

Here a file is read ONCE with the `csv` module: its rows go into a staging table
as text while each column is judged, and one INSERT ... SELECT inside SQLite
gives every value its column's type. Nothing is reinterpreted:

- every cell is kept as its text; only an EMPTY cell is NULL. `True`/`False`
  stay those words (pandas stored 1/0: a query on `InUse = 1` is now
  `InUse = 'True'`);
- a column is INTEGER when every value in it is an integer written the way
  Python writes it back (`-12`, not `+12`, `012` or `-0`) and fits SQLite's 64
  bits; REAL when every value is a float written the way Python writes it back
  (`0.5`, `1e-05`; not `0.50`, `-0.0`, `nan` or `inf`); TEXT otherwise --
  integers next to floats too, since no SQLite type reads both back as written
  -- and when it is empty. So a value read back out of the table is the text
  that went in;
- a line with MORE fields than the header is not inserted, and is COUNTED: the
  caller says so (a line with fewer is padded with NULLs, as before);
- the header is named the way pandas named it, so no table changes its columns:
  an empty name is `Unnamed: <i>`, a repeated one `<name>.1`, `<name>.2`.

Encodings are tried in order (`utf-8` with or without its BOM, then `latin1`,
which decodes any byte): a file that fails as UTF-8 half-way is read again
from the start, never half in one encoding and half in another.
"""
from __future__ import annotations

import csv
import io
import math
import re
import sqlite3
import sys
from dataclasses import dataclass, field
from itertools import islice
from operator import itemgetter
from pathlib import Path

import pandas as pd

ENCODINGS = ("utf-8-sig", "latin1")
_INT = re.compile(r"(?:0|-?[1-9][0-9]*)\Z")
_I64 = (-(2 ** 63), 2 ** 63 - 1)

INTEGER, REAL, TEXT = "INTEGER", "REAL", "TEXT"

csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))


def _kind(v: str) -> int:
    """1 an integer as Python writes it, 2 a float as Python writes it, 4 text."""
    if _INT.match(v):
        # never int() past 20 characters: past 64 bits anyway, and past 4,300
        # digits Python refuses the conversion (a ValueError lost the table)
        return 1 if len(v) <= 20 and _I64[0] <= int(v) <= _I64[1] else 4
    c = v[:1]
    if c.isdigit() or (c == "-" and v[1:2].isdigit()):
        try:
            f = float(v)
        except ValueError:
            return 4
        # -0.0 round-trips in Python and not in SQLite, which keeps a whole
        # REAL as an integer and loses the sign
        return 2 if math.isfinite(f) and repr(f) == v and v != "-0.0" else 4
    return 4


def column_type(kinds: int) -> str:
    """The declared type for the kinds a column holds (bit set of `_kind`).
    Integers next to floats are TEXT: SQLite's NUMERIC keeps `1.0` as 1 and
    `1e+16` as 10000000000000000 (found by review), and REAL turns `5` into
    5.0 -- no numeric type reads both back as written."""
    if kinds == 1:
        return INTEGER
    if kinds == 2:
        return REAL
    return TEXT


def header_names(raw: list[str]) -> list[str]:
    """The header as pandas names it -- `Unnamed: <i>` for an empty name, a suffix
    for a repeated one, with a look-ahead that differs between its versions -- so
    a table keeps the columns it had. Asked of pandas itself, on the header line
    alone."""
    line = io.StringIO()
    csv.writer(line).writerow(raw)
    line.seek(0)
    return [str(c) for c in pd.read_csv(line, nrows=0, dtype=str).columns]


@dataclass
class Shape:
    """What pass 1 learned about a file: enough to create its table and read it again."""

    path: Path
    sep: str
    encoding: str
    columns: list[str]
    kinds: list[int]
    rows: int = 0
    skipped: int = 0                 # lines with more fields than the header
    sample: list[list[str]] = field(default_factory=list)   # the first rows, as text

    @property
    def types(self) -> list[str]:
        return [column_type(k) for k in self.kinds]


_SAMPLE = 50


def _open(path: Path, encoding: str):
    return open(path, encoding=encoding, newline="", errors="strict")


# A whole column of a batch is judged at once, by C loops over it: every value
# converted with `int` (or `float`) and written back with `str` (or `repr`), and
# the column is a number only when that gives back exactly what it read. One
# Python call per cell was most of the load (28.7 s of a 57 s USN table); a
# regex over the joined column was not much better (Python's `re` with a
# repeated group, ~27 MB/s). A column that mixes the two kinds, or fails in a
# way the bulk test cannot tell apart, is judged value by value.
_ROWS_PER_BATCH = 20_000


def _judge(values: tuple[str, ...]) -> int:
    """The kinds a column holds in one batch (bit set of `_kind`)."""
    vals = list(filter(None, values))
    if not vals:
        return 0
    try:
        ints = list(map(int, vals))
    except ValueError:
        pass
    else:
        if list(map(str, ints)) == vals and _I64[0] <= min(ints) and max(ints) <= _I64[1]:
            return 1
        return _each(vals)
    try:
        floats = list(map(float, vals))
    except ValueError:
        return 4                       # some value is no number at all
    if list(map(repr, floats)) == vals and all(map(math.isfinite, floats)) \
            and "-0.0" not in vals:
        return 2
    return _each(vals)                 # integers among floats, or a float as written


def _each(vals: list[str]) -> int:
    k = 0
    for v in set(vals):
        k |= _kind(v)
        if k & 4:
            break
    return k


def _judge_batch(batch: list[list[str]], kinds: list[int], undecided: list[int]) -> list[int]:
    """Fold one batch of rows into `kinds`; the columns still not known TEXT."""
    if len(undecided) == 1:
        i = undecided[0]
        cols = {i: tuple(r[i] for r in batch)}
    else:
        cols = dict(zip(undecided, zip(*map(itemgetter(*undecided), batch))))
    still = []
    for i in undecided:
        kinds[i] |= _judge(cols[i])
        if not kinds[i] & 4:
            still.append(i)
    return still


def _batches(rd, width: int, counts: dict | None = None):
    """The reader's rows in batches, every row `width` wide: blank lines dropped,
    a short row padded, a long one dropped (and counted in `counts["skipped"]`).
    Whole batches at a time -- the per-row Python a plain loop costs was as much
    as the CSV parsing itself."""
    while True:
        batch = list(islice(rd, _ROWS_PER_BATCH))
        if not batch:
            return
        if min(map(len, batch)) != width or max(map(len, batch)) != width:
            fixed = []
            for row in batch:
                n = len(row)
                if n == width:
                    fixed.append(row)
                elif n > width:
                    if counts is not None:
                        counts["skipped"] += 1
                elif n:
                    fixed.append(row + [""] * (width - n))
            batch = fixed
        if batch:
            yield batch


def _header(rd) -> list[str] | None:
    head = next(rd, None)
    while head is not None and not head:     # blank lines before the header
        head = next(rd, None)
    return head


def _reader(fh, sep: str, no_nul: bool):
    """A csv reader over `fh`. Python 3.10's refuses a line holding a NUL ("line
    contains NUL", gone in 3.11); `no_nul` reads such a file with its NULs
    removed, the one change made to any value, and only when it was needed."""
    if no_nul:
        return csv.reader((line.replace("\x00", "") for line in fh), delimiter=sep)
    return csv.reader(fh, delimiter=sep)


def columns(path: Path, sep: str) -> list[str] | None:
    """The header alone, named as `load` names it; None when there is none."""
    for enc in ENCODINGS:
        for no_nul in (False, True):
            try:
                with _open(path, enc) as fh:
                    head = _header(_reader(fh, sep, no_nul))
                return header_names(head) if head is not None else None
            except UnicodeDecodeError:
                break
            except csv.Error:
                continue
    return None


def q(name: str) -> str:
    """A SQLite identifier, quoted."""
    return '"' + str(name).replace('"', '""') + '"'


def create(conn: sqlite3.Connection, name: str, columns: list[str], types: list[str],
           into: str = "main") -> None:
    """Table `name` in schema `into`, each column declared with its type."""
    conn.execute(f"DROP TABLE IF EXISTS {into}.{q(name)}")
    conn.execute(f"CREATE TABLE {into}.{q(name)} ("
                 + ", ".join(f"{q(c)} {t}" for c, t in zip(columns, types)) + ")")


STAGE_DB = "aeng_stage"
_STAGE = "rows"


def attach_stage(conn: sqlite3.Connection, path: Path) -> None:
    """The database `load` stages rows in, attached to `conn` as `aeng_stage`: a
    file of its own beside the output, so the machine `.db` never holds the
    staged copy (dropped from it, its pages would stay in the file) and the
    system's temp folder never holds a copy of the case. `detach_stage` removes
    it."""
    if not any(r[1] == STAGE_DB for r in conn.execute("PRAGMA database_list")):
        Path(path).unlink(missing_ok=True)
        conn.execute(f"ATTACH DATABASE ? AS {STAGE_DB}", (str(path),))
        conn.execute(f"PRAGMA {STAGE_DB}.journal_mode=OFF")
        conn.execute(f"PRAGMA {STAGE_DB}.synchronous=OFF")


def detach_stage(conn: sqlite3.Connection, path: Path) -> None:
    """Detach the stage and remove its file. Committed first: SQLite refuses to
    detach inside an open transaction, and the file, still open, then outlived
    the build (found by a merged .xlsx-only test)."""
    try:
        if any(r[1] == STAGE_DB for r in conn.execute("PRAGMA database_list")):
            conn.commit()
            conn.execute(f"DETACH DATABASE {STAGE_DB}")
    except sqlite3.Error:
        pass
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        pass


def load(conn: sqlite3.Connection, name: str, path: Path, sep: str,
         extra: dict[str, str] | None = None, into: str = "main",
         typed: bool = True) -> Shape | None:
    """One CSV into table `name` (in schema `into`), read ONCE: every row goes
    into a staging table as text while its columns are judged, then one INSERT
    ... SELECT inside SQLite gives each value its column's type (an empty cell
    NULL). `extra` are constant TEXT columns appended (a merged table's volume).
    None when there is nothing to read; no table is created then. The stage must
    be attached (`attach_stage`). `typed=False` leaves every column TEXT (the
    shape still says what each column holds): a merged unit types the union of
    its volumes once, from the text, since a number SQLite has stored is
    written back as text in SQLite's spelling, not the file's (found by review:
    `0.30000000000000004` came back `0.3`).

    Read once because twice was the cost: the `csv` module's parse is the floor
    (10 s of a 1 GiB, 5.5 M-row table), and a second read for the inserts cost
    as much again; SQLite's own copy of the staged rows is a third of that."""
    extra = extra or {}
    stage = f"{STAGE_DB}.{q(_STAGE)}"
    last: Exception | None = None
    attempts = [(enc, no_nul) for enc in ENCODINGS for no_nul in (False, True)]
    for enc, no_nul in attempts:
        try:
            with _open(path, enc) as fh:
                rd = _reader(fh, sep, no_nul)
                head = _header(rd)
                if head is None:
                    return None
                width = len(head)
                kinds = [0] * width
                undecided = list(range(width))           # columns not yet known TEXT
                shape = Shape(path, sep, enc, header_names(head), kinds)
                counts = {"skipped": 0}
                conn.execute(f"DROP TABLE IF EXISTS {stage}")
                conn.execute(f"CREATE TABLE {stage} ("
                             + ", ".join(f"c{i}" for i in range(width)) + ")")
                sql = f"INSERT INTO {stage} VALUES ({', '.join('?' * width)})"
                for batch in _batches(rd, width, counts):
                    shape.rows += len(batch)
                    if len(shape.sample) < _SAMPLE:
                        shape.sample.extend(batch[:_SAMPLE - len(shape.sample)])
                    if undecided:
                        undecided = _judge_batch(batch, kinds, undecided)
                    conn.executemany(sql, batch)
                shape.skipped = counts["skipped"]
        except UnicodeDecodeError as e:
            last = e
            continue                     # the next encoding (both NUL attempts skip)
        except csv.Error as e:
            if no_nul or "NUL" not in str(e):
                raise
            last = e
            continue                     # the same encoding, its NULs removed
        cols = shape.columns + list(extra)
        types = shape.types if typed else [TEXT] * width
        create(conn, name, cols, types + [TEXT] * len(extra), into)
        select = ", ".join([f"NULLIF(c{i}, '')" for i in range(width)] + ["?"] * len(extra))
        conn.execute(f"INSERT INTO {into}.{q(name)} SELECT {select} FROM {stage}",
                     list(extra.values()))
        conn.execute(f"DROP TABLE {stage}")
        return shape
    raise last or ValueError("no encoding decoded it")
