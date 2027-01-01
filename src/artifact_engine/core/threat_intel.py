"""The abuse.ch lists as one local index: known malware, C2 servers and malicious URLs.

MalwareBazaar (hashes), ThreatFox (C2 addresses, domains, URLs and hashes) and
URLhaus (URLs that served malware) publish their whole database as a file, for
whoever holds a free key. `aeng run` (when they are a day old) and `aeng update`
download those files with the analyst's `abusech_key` and build
`assets/threat_intel/index.db`; `alert_threat_intel` matches a case against it.
Nothing about a case is ever sent anywhere.

WHAT IS ON DISK. The lists are parsed in memory and never written. The index holds
the first eight bytes of each hash and of the SHA1 of each address, domain and URL,
with the malware name, the dates and the list's own entry number: no malicious URL or
domain stands in it as text, which is what an antivirus or an EDR would read as one.
Eight bytes are enough: with two million entries and a hundred thousand values asked,
a chance match is about one in a hundred million.

ENTRIES ARE KEPT. ThreatFox withdraws an entry after six months and URLhaus lists
only what is active or from the last 90 days, while a case can be older than either.
Each update is therefore merged into the index, and an entry carries the dates its
list gave it.

The server gives each file four times a day, cut downloads included, and asks for the
whole lists once and the recent ones after. So MalwareBazaar (over 200 MB) and
ThreatFox are read whole once, and by their last 48 hours when the index was updated
in the last 46; a list merged less than six hours ago is not asked for again.
They are read whole again every 30 days, because MalwareBazaar names many files and
gives them their percentage after listing them.
URLhaus has no short list (its recent one is the larger), so it is always read whole.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import os
import re
import shutil
import sqlite3
import time
import zipfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from artifact_engine.core import sqlite_ro
from artifact_engine.logging_setup import get_logger

log = get_logger()

FOLDER = "threat_intel"
INDEX = "index.db"
KEY_PAGE = "https://auth.abuse.ch/"

BAZAAR, THREATFOX, URLHAUS = "MalwareBazaar", "ThreatFox", "URLhaus"
_EXPORTS = {
    BAZAAR: "https://mb-api.abuse.ch/v2/files/exports/{key}/",
    THREATFOX: "https://threatfox-api.abuse.ch/v2/files/exports/{key}/",
    URLHAUS: "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/",
}
_PAGES = {
    BAZAAR: "https://bazaar.abuse.ch/sample/{}/",
    THREATFOX: "https://threatfox.abuse.ch/ioc/{}/",
    URLHAUS: "https://urlhaus.abuse.ch/url/{}/",
}
FULL, RECENT = "full.csv.zip", "recent.csv"
# `recent.csv` covers 48 hours; two of them are left as margin.
_RECENT_COVERS = timedelta(hours=46)
_TOO_SOON = timedelta(hours=6)
_A_DAY = timedelta(hours=24)          # a run refreshes an index older than this
_WHOLE_EVERY = timedelta(days=30)

_CHUNK = 2 << 20
_CONNECTIONS = 8
_TRIES = 4
_AGENT = {"User-Agent": "artifact-engine"}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS malware (id INTEGER PRIMARY KEY, name TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS sample (id INTEGER PRIMARY KEY, sha256 BLOB, malware INTEGER,
                                   first_seen TEXT, vt_percent REAL);
CREATE TABLE IF NOT EXISTS hash (id INTEGER PRIMARY KEY, sample INTEGER);
CREATE TABLE IF NOT EXISTS listing (source TEXT, entry INTEGER, kind TEXT, key INTEGER,
                                    malware INTEGER, threat TEXT, confidence INTEGER,
                                    first_seen TEXT, last_seen TEXT, port INTEGER,
                                    PRIMARY KEY (source, entry, kind)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS listing_key ON listing (key);
"""


class FetchError(Exception):
    """A list that could not be downloaded or read. Its text never holds the key."""


# --------------------------------------------------------------------------- #
# Values, as both sides write them
# --------------------------------------------------------------------------- #
_HEX = re.compile(r"[0-9a-f]+")
_HASH_CHARS = (32, 40, 64)            # MD5, SHA1, SHA256
# The empty file, which every machine has and says nothing.
_EMPTY = {h(b"").hexdigest() for h in (hashlib.md5, hashlib.sha1, hashlib.sha256)}
_DEFAULT_PORT = {"http": 80, "https": 443, "ftp": 21}


def norm_hash(value) -> str:
    """A hash in lower case, or "" when it is not one. Amcache's four leading
    zeros before a SHA1 are dropped."""
    v = str(value or "").strip().lower()
    if len(v) == 44 and v.startswith("0000"):
        v = v[4:]
    if len(v) not in _HASH_CHARS or not _HEX.fullmatch(v) or not v.strip("0") or v in _EMPTY:
        return ""
    return v


def norm_ip(value) -> str:
    """A public address as `ipaddress` writes it, or ""."""
    v = str(value or "").strip().strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return ""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return str(ip) if ip.is_global else ""


def norm_domain(value) -> str:
    v = str(value or "").strip().strip(".").lower()
    if "." not in v or len(v) > 253 or re.search(r"[^a-z0-9._-]", v):
        return ""
    return "" if re.fullmatch(r"[\d.]+", v) else v


def split_url(value) -> tuple[str, str, int]:
    """(the URL normalised, its host, its port); ("", "", 0) when it is not one.

    Scheme and host in lower case, no fragment, no default port, `/` for an empty
    path: the differences between a list's spelling and a browser's."""
    try:
        u = urlsplit(str(value or "").strip())
        host, port = (u.hostname or "").rstrip("."), u.port
    except ValueError:
        return "", "", 0
    scheme = u.scheme.lower()
    if scheme not in _DEFAULT_PORT or not host:
        return "", "", 0
    default = _DEFAULT_PORT[scheme]
    where = f"[{host}]" if ":" in host else host
    if port and port != default:
        where += f":{port}"
    query = f"?{u.query}" if u.query else ""
    return f"{scheme}://{where}{u.path or '/'}{query}", host, port or default


def _signed(raw: bytes) -> int:
    return int.from_bytes(raw[:8], "big", signed=True)


def key_of(kind: str, value: str) -> int:
    """The number a normalised value is filed under."""
    if kind == "hash":
        return _signed(bytes.fromhex(value))
    return _signed(hashlib.sha1(f"{kind}:{value}".encode("utf-8", "replace")).digest())


# --------------------------------------------------------------------------- #
# Reading a list
# --------------------------------------------------------------------------- #
@dataclass
class _Table:
    updated: str                 # the list's own "Last updated", UTC
    rows: Iterator[dict]


def _clean(value: str) -> str:
    v = (value or "").strip()
    return "" if v.lower() in ("n/a", "none", "") else v


def _utc(value: str) -> str:
    m = re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", _clean(value))
    return m.group() if m else ""


def _number(value: str, kind=int):
    try:
        return kind(_clean(value).rstrip("%"))
    except ValueError:
        return None


def read_table(text: io.TextIOBase, needed: tuple[str, ...]) -> _Table:
    """An abuse.ch CSV: comment lines, the last of them the column names.

    A list that lost a column is refused, not read as one with empty values."""
    updated, names, first = "", [], ""
    for line in text:
        if not line.startswith("#"):
            first = line
            break
        if m := re.search(r"Last updated: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", line):
            updated = m.group(1)
        cells = [c.strip() for c in next(csv.reader([line.lstrip("# ")], skipinitialspace=True), [])]
        if len(cells) > 3:
            names = cells
    missing = [c for c in needed if c not in names]
    if missing or not updated:
        raise FetchError("the list is not in the expected format"
                         + (f" (no {', '.join(missing)})" if missing else " (no date)"))

    def rows() -> Iterator[dict]:
        def lines():
            yield first
            for line in text:
                if not line.startswith("#"):
                    yield line.replace("\0", "")
        for cells in csv.reader(lines(), skipinitialspace=True):
            if len(cells) == len(names):
                yield dict(zip(names, cells))
    return _Table(updated, rows())


def _open_text(data: bytes) -> io.TextIOBase:
    if data[:2] == b"PK":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            return io.TextIOWrapper(zf.open(zf.namelist()[0]), encoding="utf-8",
                                    errors="replace", newline="")
        except (zipfile.BadZipFile, IndexError) as e:
            raise FetchError(f"the archive cannot be read: {e}") from None
    return io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="replace", newline="")


# --------------------------------------------------------------------------- #
# Writing the index
# --------------------------------------------------------------------------- #
class _Writer:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        conn.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + _SCHEMA)
        self.names = {n: i for i, n in conn.execute("SELECT id, name FROM malware")}

    def malware(self, name: str) -> int | None:
        name = _clean(name)[:200]
        if not name:
            return None
        if name not in self.names:
            self.names[name] = self.conn.execute(
                "INSERT INTO malware (name) VALUES (?)", (name,)).lastrowid
        return self.names[name]

    def bazaar(self, rows) -> None:
        samples, hashes = [], []
        for r in rows:
            sha256 = norm_hash(r["sha256_hash"])
            if len(sha256) != 64:
                continue
            sid = key_of("hash", sha256)
            samples.append((sid, bytes.fromhex(sha256), self.malware(r["signature"]),
                            _utc(r["first_seen_utc"]), _number(r["vtpercent"], float)))
            hashes += [(key_of("hash", h), sid)
                       for h in (sha256, norm_hash(r["sha1_hash"]), norm_hash(r["md5_hash"])) if h]
            if len(samples) >= 50_000:
                self._samples(samples, hashes)
        self._samples(samples, hashes)

    def _samples(self, samples: list, hashes: list) -> None:
        # The recent list has no percentage yet: it does not take away a known one.
        self.conn.executemany(
            "INSERT INTO sample VALUES (?,?,?,?,?) ON CONFLICT (id) DO UPDATE SET "
            "malware = COALESCE(excluded.malware, malware), "
            "vt_percent = COALESCE(excluded.vt_percent, vt_percent)", samples)
        self.conn.executemany("INSERT OR REPLACE INTO hash VALUES (?,?)", hashes)
        samples.clear()
        hashes.clear()

    def _listings(self, rows) -> None:
        self.conn.executemany("INSERT OR REPLACE INTO listing VALUES (?,?,?,?,?,?,?,?,?,?)", rows)

    def threatfox(self, rows) -> None:
        def out():
            for r in rows:
                entry, value, port = _number(r["ioc_id"]), r["ioc_value"].strip(), None
                if entry is None:
                    continue
                kind = r["ioc_type"].strip().lower()
                if kind == "ip:port":
                    host, _, p = value.rpartition(":")
                    kind, value, port = "ip", norm_ip(host), _number(p)
                elif kind == "domain":
                    value = norm_domain(value)
                elif kind == "url":
                    value = split_url(value)[0]
                elif kind.endswith("_hash"):
                    kind, value = "hash", norm_hash(value)
                else:
                    continue                    # a mail address, a phone number...
                if value:
                    yield (THREATFOX, entry, kind, key_of(kind, value),
                           self.malware(r["malware_printable"]), _clean(r["threat_type"]),
                           _number(r["confidence_level"]), _utc(r["first_seen_utc"]),
                           _utc(r["last_seen_utc"]), port)
        self._listings(out())

    def urlhaus(self, rows) -> None:
        def out():
            for r in rows:
                entry = _number(r["id"])
                url, host, port = split_url(r["url"])
                if entry is None or not url:
                    continue
                rest = (self.malware(r["tags"]), _clean(r["threat"]), None,
                        _utc(r["dateadded"]), _utc(r["last_online"]))
                yield (URLHAUS, entry, "url", key_of("url", url), *rest, port)
                # A URL on a bare address puts the address itself on the list. One on
                # a name does not: half of them are files on GitHub or Discord.
                if ip := norm_ip(host):
                    yield (URLHAUS, entry, "ip", key_of("ip", ip), *rest, port)
        self._listings(out())


_NEEDED = {
    BAZAAR: ("first_seen_utc", "sha256_hash", "md5_hash", "sha1_hash", "signature", "vtpercent"),
    THREATFOX: ("first_seen_utc", "ioc_id", "ioc_value", "ioc_type", "threat_type",
                "malware_printable", "last_seen_utc", "confidence_level"),
    URLHAUS: ("id", "dateadded", "url", "last_online", "threat", "tags"),
}


_WHOLE = "whole "          # before a list's name in `meta`: the date of its last whole copy


def add_list(conn: sqlite3.Connection, source: str, data: bytes, whole: bool = False) -> str:
    """Merge one downloaded list into the index. Returns the list's own date."""
    table = read_table(_open_text(data), _NEEDED[source])
    writer = _Writer(conn)
    try:
        {BAZAAR: writer.bazaar, THREATFOX: writer.threatfox,
         URLHAUS: writer.urlhaus}[source](table.rows)
    except (zipfile.BadZipFile, EOFError, csv.Error, OSError) as e:
        conn.rollback()
        raise FetchError(f"the list cannot be read to the end: {e}") from None
    conn.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)",
                     [(n, table.updated) for n in (source, _WHOLE + source)[:1 + whole]])
    conn.commit()
    return table.updated


# --------------------------------------------------------------------------- #
# Downloading
# --------------------------------------------------------------------------- #
class _Remote:
    """One file on the server, read by ranges.

    The server sends 100-300 KB/s to a connection and cuts many of them half way, so
    a piece goes on from the last byte it got; only a try that brings nothing counts
    as failed."""

    def __init__(self, url: str):
        self.url, self.tag, self.size = url, None, 0

    def read(self, start: int, end: int) -> bytes:
        """The bytes from `start` to `end`, not included (the whole file when the
        server gives no ranges)."""
        import requests

        got, left, why = bytearray(), _TRIES, ""
        while start + len(got) < end:
            before = len(got)
            try:
                with requests.get(self.url, stream=True, timeout=(15, 30), headers={
                        **_AGENT, "Range": f"bytes={start + before}-{end - 1}"}) as r:
                    if r.status_code in (401, 403):
                        raise FetchError(f"the key was refused; check abusech_key ({KEY_PAGE})")
                    if r.status_code == 429:
                        raise FetchError("today's download limit for this list is reached; "
                                         "it can be asked for again after 00:00 UTC")
                    if r.status_code >= 500:
                        why = f"HTTP {r.status_code}"
                    elif r.status_code == 200 and not start:
                        got.clear()
                        for part in r.iter_content(1 << 16):
                            got += part
                        self.size = len(got)
                        return bytes(got)
                    elif r.status_code != 206:
                        raise FetchError(f"HTTP {r.status_code}")
                    else:
                        tag, total = r.headers.get("ETag"), r.headers.get("Content-Range", "")
                        size = int(total.rpartition("/")[2])
                        if self.size and (tag, size) != (self.tag, self.size):
                            raise FetchError("the list changed while it was being downloaded; "
                                             "try again")
                        self.tag, self.size, end = tag, size, min(end, size)
                        for part in r.iter_content(1 << 16):
                            got += part
            except (requests.RequestException, ValueError) as e:
                why = type(e).__name__             # never its text: it holds the URL
            left = _TRIES if len(got) > before else left - 1
            if not left:
                raise FetchError(f"no answer ({why or 'empty'})")
            if start + len(got) < end and len(got) == before:
                time.sleep(2)
        return bytes(got)


def download(url: str) -> bytes:
    """One file, its pieces in parallel when it is large."""
    remote = _Remote(url)
    parts = [remote.read(0, _CHUNK)]
    got, size, shown = len(parts[0]), remote.size, 0
    with ThreadPoolExecutor(_CONNECTIONS) as pool:
        work = [pool.submit(remote.read, at, min(at + _CHUNK, size))
                for at in range(got, size, _CHUNK)]
        try:
            for piece in work:
                parts.append(piece.result())
                got += len(parts[-1])
                if got * 4 // size > shown and size > 20 * _CHUNK:
                    shown = got * 4 // size
                    log.info(f"    {shown * 25}%")
        except FetchError:
            pool.shutdown(wait=False, cancel_futures=True)     # the rest is for nothing
            raise
    if got != size:
        raise FetchError("the download is incomplete")
    return b"".join(parts)


@dataclass
class Update:
    failed: dict[str, str] = field(default_factory=dict)      # source -> why
    dates: dict[str, str] = field(default_factory=dict)       # source -> the list's date
    hashes: int = 0
    others: int = 0


def _wanted(source: str, have: str, whole: str, now: datetime) -> str:
    """Which file of a list to ask for, given the dates of the last one merged and of
    the last whole one; "" when it is new enough."""
    def age(stamp: str) -> timedelta:
        return now - datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    if not have or not whole:
        return FULL
    if age(have) < _TOO_SOON:
        return ""
    short = source != URLHAUS and age(have) < _RECENT_COVERS and age(whole) < _WHOLE_EVERY
    return RECENT if short else FULL


def due(assets: Path) -> bool:
    """Whether `aeng run` should refresh the index before it parses: a list is missing
    or more than a day old."""
    index = Path(assets) / FOLDER / INDEX
    if not index.is_file():
        return True
    try:
        with closing(sqlite_ro.connect(index)) as conn:
            have = dict(conn.execute("SELECT name, value FROM meta"))
    except sqlite3.Error:
        return True
    old = (datetime.now(timezone.utc) - _A_DAY).strftime("%Y-%m-%d %H:%M:%S")
    return any(have.get(source, "") < old for source in _EXPORTS)


def _abandoned(work: Path) -> bool:
    """A working copy a killed run left: no refresh takes a day."""
    try:
        return time.time() - work.stat().st_mtime > _A_DAY.total_seconds()
    except OSError:
        return False


def _remove(files: list[Path]) -> None:
    for f in files:
        try:
            f.unlink(missing_ok=True)
        except OSError:                 # in use; removed by a later refresh
            pass


def update(assets: Path, key: str) -> Update:
    """Download the three lists and merge them. A list that fails is named and
    leaves what the index held of it; the index is replaced whole or not at all."""
    folder = Path(assets) / FOLDER
    # Its own copy to work on: two runs may refresh at once, and the last one wins.
    index, work = folder / INDEX, folder / f"{INDEX}.{os.getpid()}.new"
    _remove([p for p in folder.glob("index.db.*new") if p == work or _abandoned(p)])
    done = Update()
    try:
        folder.mkdir(parents=True, exist_ok=True)
        if index.is_file():
            shutil.copyfile(index, work)
        with closing(sqlite3.connect(work)) as conn:
            _Writer(conn)                               # creates the tables
            have = dict(conn.execute("SELECT name, value FROM meta"))
            now = datetime.now(timezone.utc)
            for source, base in _EXPORTS.items():
                name = _wanted(source, have.get(source, ""), have.get(_WHOLE + source, ""), now)
                if not name:
                    log.info(f"[=] {source} was updated less than six hours ago")
                    continue
                if source == BAZAAR and name == FULL:
                    log.info("[+] downloading the whole MalwareBazaar list (over 200 MB, some "
                             "minutes; later updates are small)")
                else:
                    log.info(f"[+] downloading {source}")
                try:
                    data = download(base.format(key=key) + name)
                    done.dates[source] = add_list(conn, source, data, whole=name == FULL)
                except FetchError as e:
                    done.failed[source] = str(e)
                    log.warning(f"[!] {source}: {e}")
            done.hashes = conn.execute("SELECT COUNT(*) FROM sample").fetchone()[0]
            done.others = conn.execute("SELECT COUNT(*) FROM listing").fetchone()[0]
        if done.dates:
            os.replace(work, index)
    except (OSError, sqlite3.Error) as e:
        why = f"the index could not be written: {e}"
        done.failed = {s: done.failed.get(s, why) for s in _EXPORTS}
        done.dates = {}
        log.warning(f"[!] abuse.ch: {why}")
    finally:
        _remove([work])
    return done


# --------------------------------------------------------------------------- #
# Asking the index
# --------------------------------------------------------------------------- #
@dataclass
class Listing:
    """What one list says about one value, its entries joined."""

    source: str
    malware: str = ""
    threat: str = ""
    confidence: int | None = None      # ThreatFox's own, 0-100
    vt_percent: float | None = None    # MalwareBazaar's own
    first_seen: str = ""
    last_seen: str = ""
    ports: str = ""
    entries: int = 1
    reference: str = ""


class Index:
    def __init__(self, path: Path):
        self.conn = sqlite_ro.connect(path)
        self.names = dict(self.conn.execute("SELECT id, name FROM malware"))

    def close(self) -> None:
        self.conn.close()

    def lookup(self, kind: str, value: str) -> list[Listing]:
        """Every list that holds a normalised value, one entry per list."""
        key, out = key_of(kind, value), []
        if kind == "hash":
            row = self.conn.execute(
                "SELECT s.sha256, s.malware, s.first_seen, s.vt_percent FROM hash h "
                "JOIN sample s ON s.id = h.sample WHERE h.id = ?", (key,)).fetchone()
            if row:
                out.append(Listing(BAZAAR, self.names.get(row[1], ""), vt_percent=row[3],
                                   first_seen=row[2], reference=_PAGES[BAZAAR].format(row[0].hex())))
        found: dict[str, list] = {}
        for r in self.conn.execute(
                "SELECT source, entry, malware, threat, confidence, first_seen, last_seen, port "
                "FROM listing WHERE key = ? AND kind = ? ORDER BY first_seen DESC, entry DESC",
                (key, kind)):
            found.setdefault(r[0], []).append(r)
        for source, rows in found.items():
            def joined(at: int, rows=rows) -> str:
                seen = dict.fromkeys(str(r[at]) for r in rows if r[at] not in (None, ""))
                return ", ".join(list(seen)[:5])
            names = dict.fromkeys(self.names.get(r[2], "") for r in rows)
            names.pop("", None)
            out.append(Listing(
                source, " / ".join(list(names)[:3]), joined(3),
                max((r[4] for r in rows if r[4] is not None), default=None),
                first_seen=min((r[5] for r in rows if r[5]), default=""),
                last_seen=max((r[6] or r[5] or "" for r in rows), default=""),
                ports=joined(7), entries=len(rows),
                reference=_PAGES[source].format(rows[0][1])))
        return out


def open_index(assets: Path) -> Index | None:
    path = Path(assets) / FOLDER / INDEX
    return Index(path) if path.is_file() else None
