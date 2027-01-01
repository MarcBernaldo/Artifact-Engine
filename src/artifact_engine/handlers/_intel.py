"""What a machine holds that a threat list can know: hashes, addresses, domains, URLs.

`Collector` gathers them from the engine's own tables with where, when and by whom
each was seen; `win_threat_intel` and `lin_threat_intel` say which tables. `write`
asks the local abuse.ch index (`core/threat_intel.py`), with no network.

Only what the machine DID is collected: an address it connected to or that logged
in, a URL it opened or ran. The clients of a web server are not: internet scanners
are infected machines too, and every public site would carry pages of them.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path

from artifact_engine.core import threat_intel as ti
from artifact_engine.core.runner import HandlerSkip
from artifact_engine.handlers._execution import utc
from artifact_engine.handlers._lincommon import write_csv
from artifact_engine.handlers._tables import find_table

TABLE = "alert_threat_intel.csv"
HEADER = ["indicator", "type", "source", "malware", "threat", "confidence", "vt_percent",
          "first_seen_utc", "last_seen_utc", "count", "seen_in", "path", "user",
          "destination_port", "listed_ports", "listed_first_utc", "listed_last_utc",
          "listings", "reference"]

_URL = re.compile(r"""(?:https?|ftp)://[^\s"'`<>|\\^{}()\[\],;]+""", re.IGNORECASE)
_HASH_COLUMNS = ("sha256", "sha1", "md5", "hash")
_PATH_COLUMNS = ("path", "fullpath")
_TEXT_CHARS = 500


@dataclass
class Seen:
    count: int = 0
    first: str = ""
    last: str = ""
    tables: set[str] = field(default_factory=set)
    path: str = ""
    user: str = ""
    port: str = ""
    hashes: set[str] = field(default_factory=set)      # every hash of the same file


def rows(csvs: Path, table: str):
    """A table's rows with lower-case column names; none when it was not parsed."""
    path = find_table(csvs, table)
    if path is None:
        return
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.reader(line.replace("\0", "") for line in fh)
        names = [n.lower() for n in next(reader, [])]
        for cells in reader:
            yield dict(zip(names, cells))


class Collector:
    def __init__(self) -> None:
        self.seen: dict[tuple[str, str], Seen] = {}

    def _add(self, kind: str, value: str, table: str, when: str, path: str, user: str,
             port: str = "") -> Seen | None:
        if not value:
            return None
        s = self.seen.setdefault((kind, value), Seen())
        s.count += 1
        s.tables.add(table)
        when = utc(when)
        if when:
            s.first = min(s.first or when, when)
            s.last = max(s.last, when)
        s.path = s.path or str(path or "")[:_TEXT_CHARS]
        s.user = s.user or str(user or "")
        s.port = s.port or str(port or "")
        return s

    def file(self, hashes, table: str, when: str = "", path: str = "", user: str = "") -> None:
        """One file by all its hashes, so it is one row whichever of them is listed."""
        known = sorted({h for h in map(ti.norm_hash, hashes) if h}, key=len, reverse=True)
        if known and (s := self._add("hash", known[0], table, when, path, user)):
            s.hashes.update(known)

    def ip(self, value, table: str, when: str = "", path: str = "", user: str = "",
           port: str = "") -> None:
        self._add("ip", ti.norm_ip(value), table, when, path, user, port)

    def domain(self, value, table: str, when: str = "", path: str = "", user: str = "") -> None:
        self._add("domain", ti.norm_domain(value), table, when, path, user)

    def url(self, value, table: str, when: str = "", path: str = "", user: str = "") -> None:
        """A URL, and the host in it."""
        url, host, port = ti.split_url(value)
        self._add("url", url, table, when, path, user)
        if ip := ti.norm_ip(host):
            self._add("ip", ip, table, when, path or url, user, str(port))
        else:
            self._add("domain", ti.norm_domain(host), table, when, path or url, user)

    def text(self, value, table: str, when: str = "", user: str = "") -> None:
        """Every URL inside a command line or a script."""
        value = str(value or "")
        for m in _URL.finditer(value):
            self.url(m.group().rstrip(".:"), table, when,
                     value[max(0, m.start() - 200):m.end() + 100].strip(), user)

    def hash_table(self, csvs: Path, table: str, when: str = "") -> None:
        """A table with one file per row, whichever hashes it records."""
        for r in rows(csvs, table):
            self.file((r.get(c) for c in _HASH_COLUMNS), table, r.get(when) or "",
                      next((r[c] for c in _PATH_COLUMNS if r.get(c)), ""), r.get("user") or "")

    def connections(self, csvs: Path, table: str) -> None:
        for r in rows(csvs, table):
            self.ip(r.get("remote_ip"), table,
                    r.get("socket_created_utc") or r.get("start_utc") or "",
                    r.get("path") or r.get("process") or "", r.get("user") or "",
                    r.get("remote_port") or "")


def _listings(index: ti.Index, kind: str, value: str, s: Seen) -> list[ti.Listing]:
    found: dict[str, ti.Listing] = {}
    for v in sorted(s.hashes, key=len, reverse=True) if kind == "hash" else (value,):
        for hit in index.lookup(kind, v):
            found.setdefault(hit.source, hit)
    return list(found.values())


def write(ctx, c: Collector, index: ti.Index) -> None:
    """`alert_threat_intel.csv`: one row per value and list that holds it."""
    out = []
    for (kind, value), s in c.seen.items():
        for hit in _listings(index, kind, value, s):
            out.append([value, kind, hit.source, hit.malware, hit.threat, hit.confidence,
                        hit.vt_percent, s.first, s.last, s.count, ", ".join(sorted(s.tables)),
                        s.path, s.user, s.port, hit.ports, hit.first_seen, hit.last_seen,
                        hit.entries, hit.reference])
    # A file is the surest match, then the exact URL; an address changes hands. Within
    # a type, the list's own rating: MalwareBazaar also holds clean files somebody
    # sent in, with neither a name nor a percentage, and those go last.
    order = {"hash": 0, "url": 1, "domain": 2, "ip": 3}
    write_csv(ctx.out, TABLE, HEADER, sorted(
        out, key=lambda r: (order[r[1]], -(r[5] or r[6] or 0), not r[3], r[0], r[2])))


def run(ctx, collect) -> None:
    index = ti.open_index(ctx.assets)
    if index is None:
        raise HandlerSkip("no abuse.ch list on this computer (abusech_key: see docs/GUIDE.md)")
    try:
        write(ctx, collect(ctx), index)
    finally:
        index.close()
