r"""Look for a value in the raw bytes of every evidence file of a machine (AE-135).

`aeng sweep` searches what the parsers turned into tables, and a table holds only
the fields a parser knew to take. The value an analyst brings back from another
machine is often somewhere else in the same evidence: an address in an event's
free text that no column carries, a hostname in a log nobody parses, a path in a
registry value of a key outside every batch, an account in an application's own
database. With `--raw` the sweep also reads every evidence file of every machine
end to end, as ASCII/UTF-8 and as UTF-16LE (what Windows keeps its strings in --
EVTX, hives and $MFT names among them), with the boundary and case rules of the
memory search (`core/memgrep.py`): `10.0.0.5` is not a hit inside `10.0.0.50`.

WHAT IS A MACHINE'S EVIDENCE. The folder its database was built from -- the
machine folder, or a merged host's collection folder with its volume folders --
less what the engine wrote there (the `CSVs`/`JSONs`/`TXTs` trees, the unit's
`.db`/`.xlsx`, `run.json`, `report.txt` and the rest of a run's outputs), less the
folders of OTHER machines nested inside it (a VSS snapshot found as its own
machine) and of memory units (`--memory` reads those images).

WHAT IT CANNOT READ, said rather than hidden. A gzip file is inflated as it is
read (rotated Linux logs); any other compressed container -- a zip, a 7z, an
image in E01 -- is counted and passed over, because its bytes are not its text
and a search of them is a slow way to find nothing. Text a program kept encoded
or compressed inside a file (Windows 10's compressed prefetch, a browser's
Snappy-compressed cache) is not seen either. A file that cannot be opened makes
the machine NOT fully searched, like a database that cannot be opened.

A hit is one FILE: the first place each value occurs in it, with the text around
it, and how many times it occurs there in all. A value in thousands of files (a
domain controller's address in every log) lists `MAX_FILES` of them per machine
and counts the rest.
"""
from __future__ import annotations

import os
import stat
import zlib
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from artifact_engine.core import memgrep
from artifact_engine.core.extractor import FAILED_NOTE, MARKER
from artifact_engine.core.hashing import (
    _OUTPUT_DIRS,
    _OUTPUT_NAMES,
    _ROOT_OUTPUT_NAMES,
    _UNIT_OUTPUT_EXTS,
    _run_json_machine,
)
from artifact_engine.core.memory import POINTER as MEMORY_POINTER

# Files listed per value per machine; the rest are counted.
MAX_FILES = 100

# Read as compressed bytes, not as text: passed over and counted. gzip is not
# here -- it is inflated as it is read.
COMPRESSED = frozenset({".zip", ".7z", ".rar", ".bz2", ".xz", ".zst", ".lz4", ".cab",
                        ".e01", ".ex01", ".s01", ".l01", ".aff", ".aff4", ".tgz"})
_GZIP = frozenset({".gz"})
_GZIP_MAGIC = b"\x1f\x8b"
PARTIAL = "partial: "
_READ = 1 << 20                 # compressed bytes read at a time

# What a run writes in a machine's (or a volume's) folder, by name. The unit's own
# `<name>.db`/`.xlsx` and its markers are matched by the machine names below.
_RUN_OUTPUTS = frozenset({"run.json", "report.txt", "findings.csv", "web_metrics.html",
                          MARKER, FAILED_NOTE, *_OUTPUT_NAMES, *_ROOT_OUTPUT_NAMES})


@dataclass
class Machine:
    """Where one machine's evidence is: its folder, the folders inside it that are
    not its own (other machines'), the machine names whose outputs are not
    evidence, and files that are read elsewhere (memory images)."""

    base: Path
    others: set[Path]
    units: set[str]
    skip: set[Path] = field(default_factory=set)


@dataclass
class FileHit:
    needle: str
    file: Path
    encoding: str
    offset: int
    context: str
    count: int


@dataclass
class MachineRaw:
    """One machine's raw search: hits per file, and what was not searched."""

    hits: list[FileHit] = field(default_factory=list)
    unlisted: dict[str, int] = field(default_factory=dict)   # needle -> files not listed
    files: int = 0
    size: int = 0
    compressed: int = 0                                      # containers passed over
    partial: int = 0                                         # gzip cut short: read up to the break
    errors: list[str] = field(default_factory=list)          # files that could not be read


def _engine_name(name: str, units: set[str]) -> bool:
    """Whether a file name is one a run writes for one of `units` (lower-cased)."""
    low = name.lower()
    if low.startswith(".") and low.endswith(".consolidated"):
        return True
    stem, dot, ext = low.removeprefix("~$").rpartition(".")
    for scratch in (".aeng-merge", ".aeng-stage"):
        if stem.endswith(scratch):
            stem = stem.removeprefix(".").removesuffix(scratch)
    return bool(dot) and ext in _UNIT_OUTPUT_EXTS and stem in units


def evidence_files(base: Path, others: set[Path], units: set[str],
                   skip: set[Path] = frozenset()):
    """Every evidence file under `base`, as (path, size): the engine's outputs, the
    folders in `others` (other machines' and memory units') and linked folders
    are left out. Yields (None, why) for a folder that could not be listed."""
    stack = [base]
    while stack:
        here = stack.pop()
        try:
            entries = list(os.scandir(here))
        except OSError as e:
            yield None, f"{type(e).__name__}: {e}"
            continue
        run_folder = any(e.name == "run.json" for e in entries) or here == base
        names = units
        if run_folder:
            named = _run_json_machine(here / "run.json")
            names = units | {named.lower()} if named else units
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    attrs = getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0)
                    d = Path(e.path)
                    if (e.is_symlink() or attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT
                            or d in others or (d / MEMORY_POINTER).is_file()
                            or (run_folder and e.name in _OUTPUT_DIRS)):
                        continue
                    stack.append(d)
                elif e.is_file(follow_symlinks=False):
                    if run_folder and (e.name in _RUN_OUTPUTS or _engine_name(e.name, names)):
                        continue
                    if Path(e.path) in skip:
                        continue
                    yield Path(e.path), e.stat().st_size
            except OSError as err:
                yield None, f"{type(err).__name__}: {err}"


def _merge(into: dict, path: Path, part: memgrep.ImageResult) -> None:
    """A range's hits into the per-(needle, file) record: counts add, the first
    hit by offset stays."""
    for n, k in part.counts.items():
        if not k:
            continue
        rec = into.setdefault((n, path), [0, None])
        rec[0] += k
    for h in part.hits:
        rec = into[(h.needle, path)]
        if rec[1] is None or h.offset < rec[1].offset:
            rec[1] = h


def _scan_range(task):
    path, needles, lo, hi = task
    return path, memgrep._scan(path, needles, lo, hi)


_SALVAGE = 256          # compressed bytes fed at a time ahead of a damaged spot


def _salvage(d, data: bytes):
    """What `d` inflates from `data` before it meets the damage."""
    for i in range(0, len(data), _SALVAGE):
        try:
            piece = d.decompress(data[i:i + _SALVAGE])
        except zlib.error:
            return
        if piece:
            yield piece
        if d.eof:
            return


def _inflate(fh, size: int, state: dict):
    """The inflated text of a gzip stream, in pieces of at most `size` bytes.

    By hand rather than `gzip.open`: a read that meets a stream cut short raises
    and drops what it had already inflated, which for a rotation the collector
    copied while it was being written is most of the file. Here every piece is
    kept, and `state["partial"]` says the stream did not end where gzip says it
    must. Concatenated members (what `cat a.gz b.gz` and some rotators make) are
    read one after another. A piece never inflates past `size`, so a hostile file
    cannot inflate the whole archive into memory at once."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    pending = b""
    while True:
        if not pending:
            pending = fh.read(_READ)
            if not pending:
                break
        before = d.copy()
        try:
            piece = d.decompress(pending, size)
        except zlib.error:
            # Everything that call inflated is lost with the exception: up to a
            # read block of text before the damage. Fed again from the state
            # before it, a few bytes at a time, it gives back all but the last
            # `_SALVAGE` bytes of input ahead of the break.
            state["partial"] = True
            yield from _salvage(before, pending)
            return
        pending = d.unconsumed_tail
        if piece:
            yield piece
        if d.eof:
            # the next member may start in the next block read, or have its
            # first byte at the end of this one
            pending = d.unused_data
            if len(pending) < 2:
                pending += fh.read(_READ)
            if not pending:
                return
            if pending[:2] != _GZIP_MAGIC:
                if pending.strip(b"\x00"):
                    state["partial"] = True       # trailing bytes that are not gzip
                return
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    if not d.eof:
        state["partial"] = True


def _scan_gzip(task):
    """A gzip file, inflated piece by piece, every piece searched with the bytes of
    the one before it that a value and its context can straddle. Offsets are in the
    inflated text. A file that only LOOKS like gzip is searched as it is."""
    path, needles, _, _ = task
    pats = memgrep.patterns(needles)
    r = memgrep.reach(pats)
    out = memgrep.ImageResult(counts=dict.fromkeys(needles, 0))
    state = {"partial": False}
    try:
        with open(path, "rb") as fh:
            if fh.read(2) != _GZIP_MAGIC:
                return _scan_range((path, needles, 0, os.path.getsize(path)))
            fh.seek(0)
            buf = b""
            start = 0                   # stream offset of buf[0]
            owned = 0                   # hits from here on are not counted yet
            pieces = _inflate(fh, memgrep.CHUNK, state)
            while True:
                piece = next(pieces, b"")
                buf += piece
                end = start + len(buf)
                # A hit is owned by the piece that holds the value and its
                # context whole: all but the last `r` bytes, until the stream ends.
                hi = end if not piece else max(owned, end - r)
                part = memgrep.scan_buffer(buf, start, owned, hi, needles, pats)
                for n, k in part.counts.items():
                    out.counts[n] += k
                out.hits.extend(part.hits)
                if not piece:
                    break
                owned = hi
                keep = min(len(buf), 2 * r)
                buf = buf[-keep:]
                start = end - keep
    except OSError as e:
        out.error = f"{type(e).__name__}: {e}"
        return path, out
    if state["partial"]:
        # A rotation cut short is common: what inflated before the break was
        # searched, and the file is counted as read only that far.
        out.error = f"{PARTIAL}stream cut short"
    return path, out


def workers() -> int:
    """Processes for the search: CPU-bound per range (see `memgrep.workers_for`),
    capped so a laptop keeps a core and the buffers stay near a couple of GiB."""
    return max(1, min(12, (os.cpu_count() or 2) - 1))


def search(machines: dict[str, Machine], needles: list[str]) -> dict[str, MachineRaw]:
    """Every machine's evidence files, read whole."""
    needles = [n for n in needles if n]
    out = {label: MachineRaw() for label in machines}
    if not needles:
        return out
    tasks = []
    owner: dict[Path, str] = {}
    for label, m in machines.items():
        res = out[label]
        for path, size in evidence_files(m.base, m.others, m.units, m.skip):
            if path is None:
                res.errors.append(size)
                continue
            suffix = path.suffix.lower()
            if suffix in COMPRESSED:
                res.compressed += 1
                continue
            owner[path] = label
            res.files += 1
            res.size += size
            if suffix in _GZIP:
                tasks.append((_scan_gzip, (path, needles, 0, size)))
                continue
            for a in range(0, max(size, 1), memgrep.CHUNK):
                tasks.append((_scan_range, (path, needles, a, min(a + memgrep.CHUNK, size))))
    found: dict[str, dict] = {label: {} for label in machines}
    errored: set[Path] = set()

    def take(path, part):
        label = owner[path]
        if part.error.startswith(PARTIAL):
            out[label].partial += 1
            part.error = ""
        if part.error:
            if path not in errored:
                errored.add(path)
                out[label].errors.append(part.error)
            return
        _merge(found[label], path, part)

    if len(tasks) > 1 and workers() > 1:
        with ProcessPoolExecutor(max_workers=workers()) as pool:
            for path, part in pool.map(_run, tasks, chunksize=16):
                take(path, part)
    else:
        for t in tasks:
            take(*_run(t))
    for label, recs in found.items():
        res = out[label]
        per_needle: dict[str, int] = {}
        for (needle, path), (count, first) in sorted(
                recs.items(), key=lambda kv: (kv[0][0].lower(), -kv[1][0], str(kv[0][1]))):
            if path in errored or first is None:
                continue
            per_needle[needle] = per_needle.get(needle, 0) + 1
            if per_needle[needle] > MAX_FILES:
                res.unlisted[needle] = res.unlisted.get(needle, 0) + 1
                continue
            res.hits.append(FileHit(needle, path, first.encoding, first.offset,
                                    first.context, count))
    return out


def _run(task):
    fn, args = task
    return fn(args)
