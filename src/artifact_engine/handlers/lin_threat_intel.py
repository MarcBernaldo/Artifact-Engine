"""Handler: what a Linux machine, or a firewall's log, holds that a threat list knows.
Output: alert_threat_intel.csv

Collects, with `_intel.Collector`: the executables UAC hashed and the ones rescued
from /proc; the addresses a process was connected to, that logged in over SSH, or that
a FortiGate logged as a destination; the URLs in shell history and scheduled commands.
All of it is matched on this computer (`_intel.write`).
"""

from __future__ import annotations

from pathlib import Path

from artifact_engine.handlers import _intel
from artifact_engine.handlers._tables import machine_root


def collect(ctx) -> _intel.Collector:
    c = _intel.Collector()
    csvs = machine_root(Path(ctx.out)) / "CSVs"
    c.hash_table(csvs, "art_executable_hashes")
    c.hash_table(csvs, "art_recovered_exe")
    for table in ("art_process_network", "art_linmem_process_network"):
        c.hash_table(csvs, table, "start_utc")
        c.connections(csvs, table)
    for r in _intel.rows(csvs, "art_log_auth"):
        if r.get("event") == "ssh_accepted":
            c.ip(r.get("source_ip"), "art_log_auth", r.get("timestamp_utc") or "", "ssh login",
                 r.get("user") or "")
    for r in _intel.rows(csvs, "art_fortigate"):
        c.ip(r.get("destination_ip"), "art_fortigate", r.get("timestamp_utc") or "",
             f"from {r.get('source_ip') or '?'}", r.get("user") or "",
             r.get("destination_port") or "")
    for table, column in (("art_shell_history", "command_line"), ("art_log_cron", "detail"),
                          ("art_tasks_linux", "command_line")):
        for r in _intel.rows(csvs, table):
            c.text(r.get(column), table, r.get("timestamp_utc") or "", r.get("user") or "")
    return c


def run(ctx) -> None:
    _intel.run(ctx, collect)
