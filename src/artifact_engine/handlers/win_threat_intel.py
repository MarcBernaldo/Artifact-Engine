"""Handler: what a Windows machine holds that a threat list knows.
Output: alert_threat_intel.csv

Collects, with `_intel.Collector`: the files Amcache, Sysmon and the live response
hashed; the addresses a process was connected to, or that logged in from outside; the
URLs and domains in browser history, BITS jobs, the DNS cache, scripts, command lines,
services and tasks. All of it is matched on this computer (`_intel.write`).
"""

from __future__ import annotations

import re
from pathlib import Path

from artifact_engine.handlers import _intel
from artifact_engine.handlers._execution import event_data
from artifact_engine.handlers._tables import machine_root
from artifact_engine.handlers.win_liveresponse_velociraptor import (
    _artifact_key,
    _find_results,
    _read_jsonl,
)
from artifact_engine.handlers.win_remote_access_domains import _BROWSING

_HASH = re.compile(r"(?:MD5|SHA1|SHA256)=([0-9A-Fa-f]{32,64})")
# Sysmon events that hash a file, and the field that names it: process start, driver
# and module load, file stream, deleted file kept and not, executable written.
_HASHED = {"1": "Image", "6": "ImageLoaded", "7": "ImageLoaded", "15": "TargetFilename",
           "23": "TargetFilename", "26": "TargetFilename", "29": "TargetFilename"}


def _sysmon(c: _intel.Collector, csvs: Path) -> None:
    t = "art_evtx_sysmon"
    for r in _intel.rows(csvs, t):
        event, when = r.get("eventid"), r.get("timecreated") or ""
        if event not in _HASHED and event not in ("3", "22"):
            continue
        d = event_data(r.get("payload") or "")
        user = d.get("User") or ""
        if event == "3":
            if (d.get("Initiated") or "true").lower() == "true":
                c.ip(d.get("DestinationIp"), t, when, d.get("Image"), user, d.get("DestinationPort"))
        elif event == "22":
            c.domain(d.get("QueryName"), t, when, d.get("Image"), user)
        else:
            c.file(_HASH.findall(f"{d.get('Hashes') or ''},{d.get('Hash') or ''}"), t, when,
                   d.get(_HASHED[event]), user)
            c.text(d.get("CommandLine"), t, when, user)


def _security(c: _intel.Collector, csvs: Path) -> None:
    t = "art_evtx_security"
    for r in _intel.rows(csvs, t):
        event = r.get("eventid")
        if event not in ("4624", "4688"):
            continue
        payload = r.get("payload") or ""
        if event == "4688" and "://" not in payload:
            continue
        d, when = event_data(payload), r.get("timecreated") or ""
        if event == "4688":
            c.text(d.get("CommandLine"), t, when, d.get("SubjectUserName") or "")
        else:
            c.ip(d.get("IpAddress"), t, when, f"logon type {d.get('LogonType') or '?'}",
                 d.get("TargetUserName") or "")


def _browser(c: _intel.Collector, csvs: Path) -> None:
    t = "art_browser_hindsight"
    for r in _intel.rows(csvs, t):
        kind, when, user = r.get("type") or "", r.get("timestamp_utc") or "", r.get("user") or ""
        if kind not in _BROWSING:
            continue
        c.url(r.get("url"), t, when, user=user)
        if kind.startswith("download"):
            saved = r.get("value") or ""
            if r.get("tab_url") != r.get("url"):
                c.url(r.get("tab_url"), t, when, saved, user)
            c.file([r.get("hash")], t, when, saved, user)


def _dns_cache(c: _intel.Collector, ctx) -> None:
    if str(ctx.volume).upper().startswith("VSS"):
        return                                   # LiveResponse is the live host's
    results = _find_results(ctx)
    for f in results.glob("*.json") if results else ():
        if _artifact_key(f) == "Windows.System.DNSCache":
            for rec in _read_jsonl(f):
                c.domain(rec.get("Name"), "dns_cache")


def collect(ctx) -> _intel.Collector:
    c = _intel.Collector()
    csvs = machine_root(Path(ctx.out)) / "CSVs"
    for table in ("art_amcache_associated_files", "art_amcache_unassociated_files"):
        c.hash_table(csvs, table, "filekeylastwritetimestamp")
    c.hash_table(csvs, "art_mem_amcache")
    for table in ("art_process_network", "art_mem_process_network"):
        c.hash_table(csvs, table, "start_utc")
        c.connections(csvs, table)
    _sysmon(c, csvs)
    _security(c, csvs)
    _browser(c, csvs)
    _dns_cache(c, ctx)
    for r in _intel.rows(csvs, "art_bits_jobs"):
        c.url(r.get("url"), "art_bits_jobs", path=r.get("path") or "", user=r.get("user") or "")
    for table, column, when, user in (
            ("art_consolehost", "command_line", "", "user"),
            ("art_service_installs", "path", "timestamp_utc", "runas"),
            ("art_task_installs", "action", "registered_utc", "registered_by")):
        for r in _intel.rows(csvs, table):
            c.text(r.get(column), table, r.get(when) or "", r.get(user) or "")
    for r in _intel.rows(csvs, "art_evtx_powershell_scripts"):
        if "://" in (r.get("payload") or ""):
            c.text(event_data(r["payload"]).get("ScriptBlockText"), "art_evtx_powershell_scripts",
                   r.get("timecreated") or "")
    return c


def run(ctx) -> None:
    _intel.run(ctx, collect)
