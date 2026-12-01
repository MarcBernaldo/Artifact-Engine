"""One table of the host's processes, each with the sockets it holds.

Every source that sees live sockets -- Velociraptor's LiveResponse, UAC's live
response, a memory image -- writes its connections and its processes in two
tables that the analyst then joins by PID in their head, per row. This module
is the join, written once: each socket with the owning process's path, command
line, user and hashes, its parent's name and command line, and the remote
address's scope and origin. The same columns from every source, so one table
name (`art_process_network`) reads the same on a Windows host, a Linux host and a
memory image (v0.7.98).

It is the host's process table too (v0.7.162): a process that holds no socket
is one row with the socket columns empty, so the process list and the socket
list are not written again anywhere else.

A socket whose PID is in no process table is kept: an exited owner, or a hidden
one, is itself worth seeing. Its `process` is then the name the socket table
itself gives (`owner`), when it gives one; the other process columns stay empty.

Callers give `procs` as {pid: {...}} with any of the keys in _PROC_KEYS and
`conns` as dicts with the keys in _CONN_KEYS plus `pid` and, optionally,
`owner` (the process name the socket table carries).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from artifact_engine.core import netclass

TABLE = "art_process_network.csv"

_PROC_KEYS = ("process", "path", "command_line", "user", "elevated", "md5", "sha1", "sha256",
              "signature", "signer", "start_utc", "start_local")
_CONN_KEYS = ("proto", "state", "local_ip", "local_port", "remote_ip", "remote_port",
              "socket_created_utc")

HEADER = ["pid", *_PROC_KEYS, "ppid", "parent", "parent_command_line", *_CONN_KEYS,
          "remote_scope", "country", "origin", "asn", "source"]

# Addresses that name no peer: a listener's wildcard, or an unconnected socket.
_NO_PEER = {"", "*", "0.0.0.0", "::", "[::]", "0:0:0:0:0:0:0:0"}

# Most interesting first: what talks to the internet, then the organisation's
# own ranges, then the rest; the processes that hold no socket last.
_SCOPE_ORDER = {netclass.PUBLIC: 0, netclass.INTERNAL: 1, netclass.PRIVATE: 2, "": 3}
_NO_SOCKET = 4


def _pid(v) -> str:
    try:
        return str(int(str(v).strip()))
    except (TypeError, ValueError):
        return ""


_TIME = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|UTC|[+-]\d\d:?\d\d)?$")


def _cell(v) -> str:
    return "" if v is None else v


def _utc(v) -> str:
    """A `_utc` value in the one shape every `_utc` column has, `YYYY-MM-DD HH:MM:SS`
    (AE-125): the sources write RFC 3339 (`...T...Z`, Velociraptor), Volatility's
    `... .ffffff UTC` or that shape already. An offset is applied; a value that is
    not a time is kept as written."""
    s = str(v or "").strip()
    m = _TIME.match(s)
    if not m:
        return s
    day, clock, off = m.groups()
    if off in (None, "Z", "UTC"):
        return f"{day} {clock}"
    try:   # any fraction left out: 3.10's fromisoformat takes no 7-digit one
        d = datetime.fromisoformat(f"{day}T{clock}{off[:3]}:{off[-2:]}")
    except ValueError:
        return s
    return d.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _time(key: str, v) -> str:
    return _utc(v) if key.endswith("_utc") else _cell(v)


def rows(procs: dict, conns: list[dict], source: str, nc=netclass.EMPTY,
         geo=None) -> list[list]:
    """The joined rows, most interesting first: one per socket, and one per
    process that holds none."""
    by_pid = {_pid(k): v for k, v in procs.items() if _pid(k)}
    out: list[tuple] = []

    def row(pid: str, p: dict, c: dict, scope: str, geo_cols: tuple) -> list:
        ppid = _pid(p.get("ppid"))
        parent = by_pid.get(ppid) or {}
        return [pid, *(_time(k, p.get(k, "")) for k in _PROC_KEYS), ppid,
                parent.get("process", "") or "", parent.get("command_line", "") or "",
                *(_time(k, c.get(k, "")) for k in _CONN_KEYS), scope, *geo_cols, source]

    holding: set[str] = set()
    for c in conns:
        pid = _pid(c.get("pid"))
        holding.add(pid)
        p = by_pid.get(pid) or {}
        remote = str(c.get("remote_ip") or "").strip()
        peer = remote not in _NO_PEER
        scope = nc.scope(remote) if peer else ""
        country = origin = asn = ""
        if peer and scope == netclass.PUBLIC and geo is not None:
            country, origin, asn = geo.lookup(remote)
        p = {**p, "process": p.get("process") or c.get("owner") or ""}
        out.append((_SCOPE_ORDER.get(scope, 3), int(pid) if pid else -1,
                    row(pid, p, c, scope, (country, origin, asn))))
    for pid, p in by_pid.items():
        if pid not in holding:
            out.append((_NO_SOCKET, int(pid), row(pid, p, {}, "", ("", "", ""))))
    out.sort(key=lambda x: (x[0], x[1]))
    return [r for _, _, r in out]
