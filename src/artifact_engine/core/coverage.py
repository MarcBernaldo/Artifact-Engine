"""What this machine could have shown, on the front page: the window, and the copies.

The findings section says what was flagged. This says what could have been
flagged AT ALL -- and it is printed first, because the two are read together or
neither is read correctly. A channel that holds ten days cannot report an
intrusion from three weeks ago, and its silence is indistinguishable from a quiet
host unless somebody says so on the same page.

The measuring is done by the parsers (`win_log_coverage` and, since v0.7.168,
`lin_log_coverage`, both writing `art_log_coverage`; on Linux the `rotations` rows of
`art_log_integrity` are printed under it); this only reads the tables back out of the
consolidated database and lays them out. A machine whose parser did not run has no table:
an absent measurement is never reported as full coverage. On a host whose logs the tool
is built to read (a KAPE or UAC acquisition, an evtx drop) the section then says the
window was NOT MEASURED (v0.7.189) -- silence there read as "nothing to say" on a Linux
host with no /var/log, the one case where the reader most needs telling.

The same page carries the other half of "what am I actually reading": the
collection's own copy of the disk (`art_collection`). Those paths are
dropped from `aeng sweep` by default, so the report is where an analyst finds out
they exist at all -- and how many entries sit under them.

And the third half of it (v0.7.85): the endpoint-security products whose logs
arrived and were NOT read (`art_av_products`). Most of the products the acquisition
collects have no reader here, so the detections table alone would read as a
clean machine on a host running any of them. What was not read belongs on the
same page as what was -- and so does the difference between a product with no
reader (a gap) and one whose reader ran and found nothing (a lead).
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from artifact_engine.core import sqlite_ro

# `art_log_coverage` is written by win_log_coverage and, since v0.7.168, by
# lin_log_coverage over the parsed Linux logs. lin_log_integrity's `rotations`
# rows answer the same question for the files /var/log kept, and are printed
# under it.
_TABLES = ("art_log_coverage", "art_log_integrity")

# Order the channels the way an analyst reads them: what is wrong, then what
# limits the window, then the rest.
_KIND_ORDER = {"full dump": 0, "absent": 1, "filtered dump": 2, "event log": 3}

_MAX_ROWS = 40


def _s(row: dict, key: str) -> str:
    """A row's value as text. Every column here arrives from SQLite, where an
    all-numeric CSV column comes back as an int and a missing one as None."""
    value = row.get(key)
    return "" if value is None else str(value)


def _rows(conn: sqlite3.Connection, table: str) -> list[dict]:
    cur = conn.execute(f'SELECT * FROM "{table}"')
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def read(db: Path) -> list[tuple[str, list[dict]]]:
    """(table name, rows) for every coverage table present, in `_TABLES` order."""
    return [(t, rows) for t in _TABLES if (rows := _read_table(db, t))]


def _windows_lines(rows: list[dict]) -> list[str]:
    """One line per channel: the span, then the verdict that qualifies it."""
    def key(r: dict) -> tuple:
        return (_KIND_ORDER.get(_s(r, "kind"), 4),
                _s(r, "suspicious") != "yes", _s(r, "channel"))

    channels = [r for r in rows if _s(r, "kind") in _KIND_ORDER]
    events = [r for r in rows if _s(r, "kind").startswith("event ")]
    if not channels and not events:
        return []

    width = max((len(_s(r, "channel")) for r in channels), default=8)
    width = min(max(width, 8), 52)

    out = []
    for r in sorted(channels, key=key)[:_MAX_ROWS]:
        # the days: the table has the second (AE-125), the window is read in days
        first, last = _s(r, "first_event_utc")[:10], _s(r, "last_event_utc")[:10]
        span = f"{first} .. {last}" if first and last else "-"
        total = _s(r, "span_days")
        seen = f"{_s(r, 'days_with_events')}/{total}d with events" if total else ""
        mark = "!" if _s(r, "suspicious") == "yes" else " "
        out.append(f"  {mark} {_s(r, 'channel')[:width]:<{width}}  "
                   f"{span:<25}  {seen}".rstrip())
        out.append(f"      {_s(r, 'verdict')}")
    if events:
        out.append("")
        for r in sorted(events, key=lambda e: _s(e, "kind")):
            mark = "!" if _s(r, "suspicious") == "yes" else " "
            out.append(f"  {mark} {_s(r, 'kind'):<10} {_s(r, 'channel'):<10} "
                       f"{_s(r, 'verdict')}".rstrip())
    return out


def _linux_lines(rows: list[dict]) -> list[str]:
    """The Linux table answers the same question in its `rotations` rows: how many
    archives /var/log kept, and the span they cover."""
    rot = [r for r in rows if _s(r, "status") == "rotations"]
    bad = [r for r in rows if _s(r, "suspicious") == "yes"]
    if not rot and not bad:
        return []
    out = []
    width = max((len(_s(r, "artifact")) for r in rot + bad), default=8)
    width = min(max(width, 8), 40)
    for r in sorted(rot, key=lambda e: _s(e, "artifact"))[:_MAX_ROWS]:
        out.append(f"    {_s(r, 'artifact'):<{width}}  {_s(r, 'detail')}".rstrip())
    for r in sorted(bad, key=lambda e: _s(e, "artifact"))[:_MAX_ROWS]:
        out.append(f"  ! {_s(r, 'artifact'):<{width}}  "
                   f"{_s(r, 'status')}: {_s(r, 'detail')}".rstrip())
    return out


# What a host is expected to have logs for: the acquisitions the log parsers read.
# Memory images, web and FortiGate drops have no event-log window to measure.
LOGGED_COLLECTORS = frozenset({"kape", "uac", "evtx"})


def render(tables: list[tuple[str, list[dict]]], expected: bool = False) -> list[str]:
    """The report.txt section. With no table: nothing, or -- when the host is one
    whose logs the tool reads (`expected`) -- a NOT MEASURED line, because a
    findings section over an unmeasured window reads as a quiet host.
    On Linux both tables can be there: what the parsed logs span, then the
    rotations /var/log kept and anything wrong with them."""
    body: list[str] = []
    for table, rows in tables:
        part = _windows_lines(rows) if table == "art_log_coverage" else _linux_lines(rows)
        if part and body:
            body.append("")
        body += part
    if not body:
        if not expected:
            return []
        return ["", "Log coverage: NOT MEASURED -- no event log or /var/log data was parsed",
                "  on this host, so nothing below says what its logs would have shown."]
    lines = ["", "Log coverage (how far back this host's logging reaches):", *body]
    lines.append("")
    lines.append("  A channel is only as good as the window it covers: silence outside")
    lines.append("  these ranges is absence of evidence, not evidence of absence.")
    return lines


# --------------------------------------------------------------------------- #
# The collection's own copy of the disk
# --------------------------------------------------------------------------- #
_COLLECTION_TABLE = "art_collection"

_KIND_TEXT = {
    "mirrored_tree": "a copy of this machine, hidden from `aeng sweep` by default",
    "os_upgrade": "the previous install: real evidence, never hidden",
    "tool_dir": "an operator's tool directory: not hidden",
}


def _read_table(db: Path, table: str) -> list[dict]:
    """One table's rows, or [] when the database or the table is not there --
    which is what a parser that did not run looks like from here, and is not the
    same thing as a parser that ran and found nothing to say."""
    if not db.is_file():
        return []
    try:
        conn = sqlite_ro.connect(db)
    except sqlite3.Error:
        return []
    try:
        conn.text_factory = lambda b: b.decode("utf-8", "replace")
        have = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if table not in have:
            return []
        return _rows(conn, table)
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def read_collection(db: Path) -> list[dict]:
    """The `art_collection` rows, or [] when the parser did not run."""
    return _read_table(db, _COLLECTION_TABLE)


# A path segment that names one instance among many: a snapshot number, a layer
# or task id (hex), a pod uid. Two paths that differ only there are one family.
_ID_SEG = re.compile(r"^(?:\d+|[0-9a-f]{12,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$",
                     re.IGNORECASE)


def _family(path: str) -> tuple[str, str]:
    """(family pattern, separator) for a collection path: id segments as `*`."""
    sep = "\\" if "\\" in path else "/"
    return sep.join("*" if _ID_SEG.match(s) else s for s in path.split(sep)), sep


def _collection_groups(rows: list[dict]) -> list[tuple[str, str, list[dict], int]]:
    """(kind, family, member rows, how many of them are nested) per family.

    A container host holds a rootfs per layer and per running task: 2,225 rows on
    one machine, two report lines each, and the report was four thousand lines of
    one fact. Rows whose paths differ only in an id segment are one family, and a
    tree found INSIDE a family's tree (its `usr`, its `usr/local`) belongs to that
    family rather than standing as one of its own. Whether `aeng sweep` hides a
    copy is part of the family, so one line never covers both."""
    fams: dict[tuple[str, str], list[dict]] = {}
    seps: dict[tuple[str, str], str] = {}
    for r in rows:
        fam, sep = _family(_s(r, "path"))
        key = (f"{_s(r, 'kind')}|{_s(r, 'exclude')}", fam)
        fams.setdefault(key, []).append(r)
        seps[key] = sep
    owner: dict[tuple[str, str], tuple[str, str]] = {}
    for key in sorted(fams, key=lambda k: (len(k[1]), k)):
        kind, fam = key
        top = next((o for o in owner.values() if o[0] == kind
                    and fam.startswith(o[1] + seps[o])), None)
        owner[key] = top or key
    out: dict[tuple[str, str], tuple[list[dict], int]] = {}
    for key, members in fams.items():
        top = owner[key]
        got, nested = out.get(top, ([], 0))
        out[top] = (got + members, nested + (len(members) if top != key else 0))
    return [(k[0].split("|")[0], k[1], m, n) for k, (m, n) in sorted(out.items())]


def render_collection(rows: list[dict]) -> list[str]:
    """The report.txt block. Printed only when there is something to say: unlike
    coverage, silence here means the machine was not collected onto itself, which
    is the ordinary case and needs no paragraph.

    One line per FAMILY of copies (v0.7.168), not per copy; the per-path rows
    stay in `art_collection`."""
    if not rows:
        return []
    out = ["", "Collection artifacts (paths that are copies, not host activity):"]
    for kind, fam, members, nested in _collection_groups(rows):
        mark = "-" if _s(members[0], "exclude") == "yes" else " "
        firsts = [_s(r, "first_created_utc") for r in members if _s(r, "first_created_utc")]
        lasts = [_s(r, "last_created_utc") for r in members if _s(r, "last_created_utc")]
        window = (f"  written {min(firsts)[:19]} .. {max(lasts)[:19]}"
                  if firsts and lasts else "")
        top = min(members, key=lambda e: _s(e, "path"))
        if len(members) == 1:
            out.append(f"  {mark} {_s(top, 'path')}  ({_s(top, 'entries')} entries){window}")
        else:
            own = len(members) - nested
            inside = f", {nested} more nested inside them" if nested else ""
            out.append(f"  {mark} {fam}  ({own} tree(s){inside}; "
                       f"{sum(_i(r, 'entries') for r in members)} entries){window}")
        out.append(f"      {_KIND_TEXT.get(kind, kind)}. {_s(top, 'evidence')}")
    out.append("")
    out.append("  Rows marked `-` are dropped from `aeng sweep`; it always reports how")
    out.append("  many it dropped, and `--include-collection` searches them anyway.")
    return out


_AV_TABLE = "art_av_products"

# Column width for the product name. A product whose name is longer is printed
# in full and pushes its own line right, rather than being cut: the name is the
# one thing on the line the analyst searches the acquisition for.
_AV_NAME = 28


def _i(row: dict, key: str) -> int:
    """A row's value as a count. SQLite hands an all-numeric CSV column back as
    an int and a column that was never written as None."""
    try:
        return int(row.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def read_av(db: Path) -> list[dict]:
    """The `art_av_products` rows, or [] when the parser did not run."""
    return _read_table(db, _AV_TABLE)


def render_av(rows: list[dict]) -> list[str]:
    """The report.txt block: every endpoint-security product found on this
    machine, and how much of it was read.

    One line per PRODUCT, not per path: a product keeps its logs in up to nine
    directories and nine lines of the same answer is not a front page. The
    per-path counts stay in `art_av_products.csv`.

    THREE OUTCOMES, KEPT APART. `!` is a gap: no reader exists for that product,
    and nothing above came from it. `?` is a lead: a reader ran over its files
    and produced no row, which is either a clean product or a layout the reader
    does not know -- and reporting that as "no reader" is what stops anyone
    looking at the reader. An unmarked line was read. A product directory that
    exists and is empty says so, rather than being described as files sitting in
    the acquisition.

    Printed whenever there is a product at all, including when everything was
    read -- unlike the collection block, silence here would be ambiguous between
    "no endpoint product on this host" and "the parser did not run", and those
    two lead an analyst to opposite conclusions."""
    if not rows:
        return []
    agg: dict[str, dict] = {}
    for r in rows:
        a = agg.setdefault(_s(r, "product"), {
            "paths": 0, "files": 0, "read": 0, "rows": 0, "raw": 0,
            "reader": False, "first": "", "last": ""})
        a["paths"] += 1
        a["files"] += _i(r, "files")
        a["read"] += _i(r, "files_read")
        a["rows"] += _i(r, "rows")
        a["raw"] += _i(r, "raw_only")
        a["reader"] = a["reader"] or bool(_s(r, "reader"))
        first, last = _s(r, "first_modified_utc"), _s(r, "last_modified_utc")
        if first and (not a["first"] or first < a["first"]):
            a["first"] = first
        if last and last > a["last"]:
            a["last"] = last
    out = ["", "Endpoint-security products on this machine:"]
    marks: dict[str, int] = {"!": 0, "?": 0}
    for name in sorted(agg):
        a = agg[name]
        if a["rows"]:
            mark = " "
            said = f"{a['rows']} detection(s) read"
            if a["raw"]:
                said += f" ({a['raw']} line(s) the reader could not decompose)"
        elif not a["files"]:
            mark = " "
            said = "present, no files in it"
        elif not a["reader"]:
            mark = "!"
            said = "no reader: nothing above came from these"
        else:
            mark = "?"
            said = "a reader ran over these and produced no row"
        marks[mark] = marks.get(mark, 0) + 1
        window = (f"  {a['first'][:19]} .. {a['last'][:19]}"
                  if a["first"] and a["last"] else "")
        out.append(f"  {mark} {name:<{_AV_NAME}} {a['paths']} path(s), "
                   f"{a['files']:>5} file(s), {a['read']} read   {said}{window}")
    out.append("")
    if marks["!"]:
        out.append(f"  `!` -- this engine has no reader for that product"
                   f" ({marks['!']} of {len(agg)} found here). The files ARE in the")
        out.append("  acquisition, at the paths in art_av_products.csv, and nothing above was")
        out.append("  parsed from them: read them with the vendor's own tooling.")
    if marks["?"]:
        out.append(f"  `?` -- a reader DID run and found nothing"
                   f" ({marks['?']} product(s)): either the product logged no")
        out.append("  detection, or it logged one in a layout this reader does not know.")
        out.append("  Worth half a minute in the files themselves before believing it.")
    if not marks["!"] and not marks["?"]:
        out.append("  Every product found here was read. The per-path counts, and the files")
        out.append("  each reader did not open, are in art_av_products.csv.")
    out.append("  Windows Defender is not in this list: it has parsers of its own.")
    return out
