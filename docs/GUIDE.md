# Artifact-Engine user guide

How to install the engine, process a case and read what it produces. For how
it works inside, see [ARCHITECTURE.md](ARCHITECTURE.md); for every parser, where
it reads from and what table it writes, open [atlas.html](atlas.html).

- [1. Install](#1-install)
- [2. Prepare a case](#2-prepare-a-case)
- [3. Run it](#3-run-it)
- [4. Read the results](#4-read-the-results)
- [5. Search the whole case](#5-search-the-whole-case)
- [6. Memory images](#6-memory-images)
- [7. Detections](#7-detections)
- [8. Configuration](#8-configuration)
- [9. Use it from an AI assistant (MCP)](#9-use-it-from-an-ai-assistant-mcp)
- [10. Troubleshooting](#10-troubleshooting)
- [11. Add a parser](#11-add-a-parser)

---

## 1. Install

The engine runs on Windows. It needs Python 3.10 or newer (3.13 recommended, see
[Troubleshooting](#10-troubleshooting)) and git.

```powershell
git clone https://github.com/MarcBernaldo/Artifact-Engine.git
cd Artifact-Engine
pip install -e .
aeng setup
```

- `pip install -e .` installs from the clone. Keep it that way: `aeng update`
  updates the tool by updating this clone.
- `aeng setup` downloads the external tools (EZ Tools, Hayabusa, ...), the offline
  lookup data (IP country/ASN, Tor exit list), the YARA rules and the lists of
  attacker tool names, and writes a starting `config.yaml`. Anything it cannot get is reported, and the
  engine works without it (for example, the country column shows `?`).
- The EZ Tools need the **.NET 10 runtime**:
  `winget install Microsoft.DotNet.Runtime.10`. `setup` and `run` tell you if it is
  missing.
- For memory images also install Volatility 3: `pip install -e ".[memory]"`.
- If `aeng` is not on PATH, use `python -m artifact_engine` instead.

**Right-click menu.** Double-click `INSTALL.bat` (no admin needed) to add an
*Artifact-Engine* entry to the folder right-click menu: right-click a case folder
and pick it to run `aeng run` on it. On Windows 11 it is under *Show more options*.
`UNINSTALL.bat` removes it.

**Keep it current.**

```powershell
aeng update --check    # show what is out of date, change nothing
aeng update            # update the engine, detection rules and lookup data
aeng update --tools    # also re-download the parser binaries (large)
```

`update` refuses to touch the engine if the clone has local changes. Do not run it
while a case is being processed. After an update, re-run a case with `--force` to
use the new tools and rules (see [Run it](#3-run-it)).

---

## 2. Prepare a case

A case is one folder. Put in it what you received, as it arrived:

```
C:\Cases\my-case\
  HOST-01_kape.zip              <- a KAPE collection (Windows)
  HOST-01_velociraptor.zip      <- a Velociraptor live response (Windows)
  web-01_uac.tar.gz             <- a UAC collection (Linux)
  HOST-02.raw                   <- a memory image
  weblogs-www.example.com\      <- loose logs (see below)
```

The engine never changes what you delivered. It hashes every original first
(`traces.txt` / `traces.csv`, the chain-of-custody record), then extracts the
archives beside them, finds the machines inside and works on those.

**Archives still arriving.** An archive is only opened once it has fully
arrived. Either deliver a `<archive>.sha256` beside it (it is opened once the hash
matches), or set `settle_seconds` so the engine waits until the file stops
changing. An archive not ready yet is left for the next run, and the run says so.

### Loose logs

Logs that come on their own go in a folder at the case root named after their
kind: `<kind>` or `<kind>-<label>`. Each folder becomes a machine of its own.
Zipped exports inside are unpacked.

| Folder name | Put in it | What you get |
|---|---|---|
| `weblogs-<label>` | Apache/nginx access logs, any file names, rotated or zipped | A request timeline, web attack detections (`alert_web`) and the `web_metrics.html` panel |
| `fortigate-<label>` | FortiGate/FortiOS `key=value` logs (syslog or a FortiAnalyzer CSV export) | One flagged traffic/event timeline |
| `evtx-<label>` | Windows event logs (`.evtx`) of **one** host | The full event-log analysis, as from a collection. The machine is renamed to the host its events name, and joins the lateral-movement graph |

For `evtx` folders: keep the original channel file names (`Security.evtx`,
`Microsoft-Windows-Sysmon%4Operational.evtx`, ...) and use one folder per host.
The engine moves the logs into `<folder>\Windows\System32\winevt\Logs\`
(as hard links, or as copies checked byte for byte where linking is refused);
nothing is lost.

### Memory images

A memory image (`.raw`, `.mem`, `.vmem`, `.lime`, `.dmp`, `.mddramimage`) in the top
two levels of the case is analysed as a machine of its own. See
[Memory images](#6-memory-images).

---

## 3. Run it

```powershell
aeng run -p "C:\Cases\my-case"
```

The run goes through these stages, printing a `[+]` line as each starts:

| Stage | What it does |
|---|---|
| Integrity | SHA-256 of every original -> `traces.txt`, `traces.csv` |
| Extraction | Unpack the archives (nested ones too) |
| Detection | Find the machines and their OS |
| Parsing | Run the parsers in parallel, one progress bar per machine |
| Consolidation | One `<machine>.db` per machine, plus `report.txt` |
| Lateral movement | `lateral_movement.csv` / `.html` across all machines |

**Running it again is cheap.** A parser that already ran, and whose code and
input have not changed, is not run again (`cached` in the summary). A machine's
`.db` is not rebuilt when none of its inputs changed, and when only some did,
only those tables are reloaded. So after a crash or an interruption, just run the
same command again.

Options:

| Option | Effect |
|---|---|
| `--force` | Re-run every parser and rebuild every `.db`. Use it after `aeng update`, to get the new tools' and rules' results. |
| `-v` | Verbose output. |
| `-c <file>` | Use this configuration file only. |

Other commands:

| Command | What it does |
|---|---|
| `aeng lateral -p <case>` | Rebuild only the lateral-movement graph, from the existing results. |
| `aeng sweep -p <case> -q <value>` | Search a value across every machine ([section 5](#5-search-the-whole-case)). |
| `aeng list-parsers`, `aeng list-profiles` | What the engine can parse, and the system types it recognises. |
| `aeng -V` | The version. |

### Did it finish properly? Exit codes

| Code | Meaning |
|---|---|
| `0` | Complete. |
| `2` | It ran, but **the result is incomplete**. `run-summary.txt` says why. |
| `1` | It could not do its job (for `run`: the custody record `traces.csv` is unusable; for `setup`: a tool it could not make ready). |
| `130` | Interrupted. |

A run is incomplete (`2`) when any of these happened:

- a parser failed;
- an archive did not extract whole, or has not finished arriving;
- a machine's `.db` could not be built (for example, it was open in another program);
- no machine was found at all;
- an original could not be hashed (`NOT HASHED` in `traces.txt`; the next run tries again);
- something was left out: the lateral output, a memory image, a parser, an event log;
- lines of a parser's output did not reach the `.db` (listed under `NOT IN THE .db`
  in `report.txt`);
- the run summary itself could not be written.

Pay attention to **truncated archives**: nothing fails, the parsers just find
less, so the machine looks quiet. The run names them at the end and exits `2`.
An archive whose only problem is a file that was being written during the
collection (a lock file, a log) is listed as `damaged_acquisitions` but does not
make the run incomplete.

### Words used in the summary

| Word | Meaning |
|---|---|
| `ok` | The parser ran in this run and finished. |
| `cached` | It already ran in an earlier run and nothing it depends on changed; its tables are there. Counts as done. |
| `skipped` | This machine does not have what the parser reads (for example, a Linux parser on Windows). Not an error. |
| `error` | The parser failed. The run is incomplete; the summary has the error. |
| `partial` | An archive that did not extract whole: part of its content is missing (usually truncated). The run is incomplete. |
| `waiting` | An archive that has not finished arriving; it is left for the next run (listed under `waiting_acquisitions` in `run-summary.json`). The run is incomplete. |
| `damaged` | An archive that extracted whole, but one of its files changed while it was being collected. Reported, not an error. |
| `incomplete` | The run's verdict when something above went wrong (exit code `2`). |

---

## 4. Read the results

### Where to start

1. **`run-summary.txt`** at the case root: every machine, how its run went, and
   why the run is incomplete if it is.
2. **`report.txt`** of each machine, beside its `.db`: what was found on it.
3. **`<machine>.db`**: every table, to look into the details.
4. **`lateral_movement.html`** at the case root: who logged on where.

### What is where

```
C:\Cases\my-case\
  traces.txt, traces.csv        chain of custody (hashes of the originals)
  run-summary.txt / .json       the run's verdict, per machine
  lateral_movement.csv / .html  logons across machines
  stale-outputs.txt             old outputs no longer produced (see below)
  HOST-01_kape\...\HOST-01\
    HOST-01.db                  every table of the machine (SQLite)
    HOST-01.xlsx                the same tables in Excel (only with emit_xlsx: true)
    report.txt                  coverage and findings
    findings.csv                the findings, one per row (up to 500 per table and level)
    CSVs\<Category>\*.csv       each parser's output, by category
    JSONs\                      Velociraptor live response files
```

Table names tell you what they hold: `art_<source>` is an artifact (`art_mft`,
`art_evtx_security`, `art_shell_history`), `alert_<source>` is a table of
detections (`alert_hayabusa`, `alert_yara`, `alert_web`). Live response files become
`art_lr_<file>`.

### report.txt

- **Log coverage** comes first: for each event log channel (Windows) or log file
  (Linux), the period the evidence covers and whether it has gaps. Read it before
  the findings: a log that covers ten days cannot show what happened a month ago.
- **Findings**: every row a parser flagged or gave a severity to, most severe
  first, each with its `table` and `rowid` so you can open the full row:
  `SELECT * FROM <table> WHERE rowid = <n>`. `findings.csv` has the same list
  (up to 500 rows per table and level).
- It also names the tables it does **not** check for findings (such as the MFT
  and the raw event-log channels), so a short list is not mistaken for a clean
  machine.

### Working in the .db

Open `<machine>.db` in any SQLite browser (for example DB Browser for SQLite). Besides
the tables it has three views:

| View | What it holds |
|---|---|
| `v_alerts` | Every finding of the machine, most severe first, with the `source_table` and `source_rowid` of the full row. |
| `v_logons` | Every logon, newest first: Windows 4624/4625/4648 with the logon type in words, or a Linux host's wtmp/btmp/lastlog. |
| `v_timeline` | Everything dated, oldest first, in UTC: alerts, logons, program executions, service installs, scheduled tasks, downloads, shell commands... |

Use `v_timeline` to find the moment, then go to the big tables (MFT, USN journal,
event logs). Those are indexed on their time columns and on the column you
usually search by (`EventId` in the event logs, `FileName` in the MFT, `Name` in
the USN journal, `source_ip` in web logs), so an exact value (`= 'cmd.exe'`) or a
time range (`BETWEEN ... AND ...`) answers at once. A "contains" search
(`LIKE '%text%'`, or plain text in a browser's filter box) reads the whole table
and is slower.

Some queries to start with:

```sql
-- The most serious findings
SELECT priority, level, rule, timestamp, summary, source_table, source_rowid
FROM v_alerts LIMIT 50;

-- The full row behind a finding
SELECT * FROM alert_hayabusa WHERE rowid = 123;

-- What happened in one hour
SELECT time_utc, kind, summary FROM v_timeline
WHERE time_utc BETWEEN '2026-05-19 10:00' AND '2026-05-19 11:00';

-- Remote logons (RDP) and where they came from
SELECT timestamp_utc, user, source_address, result FROM v_logons
WHERE logon LIKE 'remote interactive%';

-- Failed logons per source address
SELECT source_address, COUNT(*) AS attempts FROM v_logons
WHERE result = 'failed' GROUP BY source_address ORDER BY attempts DESC;

-- Every table and its row count is in the browser's table list; or:
SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name;
```

Timestamp columns say their time zone: `_utc`, `_local`, or no suffix when the
value carries its own offset.

### The lateral-movement graph

`lateral_movement.html` opens in any browser, offline. It draws who authenticated
where and how (RDP, SMB, SSH, Kerberos, explicit credentials, failed logons), and
lists **pivot chains**: a user who lands on a host and moves on from it. You can
search by user or host, filter by logon type and by success or failure, pick days
in the calendar and play the timeline. `lateral_movement.csv` is the same data as
one table. See [LATERAL_MOVEMENT.md](LATERAL_MOVEMENT.md).

### Web servers

A web server's machine folder also gets `web_metrics.html`: requests per day,
the flagged IPs and why, 404 scanning, 401/403 clusters, and the top paths,
methods, user agents and queries. Clicking a value filters the rest. See
[WEB_METRICS.md](WEB_METRICS.md).

### Shadow copies (VSS)

With `avoid_vss: false`, each shadow copy of a disk is parsed too. With
`merge_vss: true` (the default) a host's disk and all its shadow copies go into
**one** `.db`, where each row is kept once and a `volumes` column says where it
was seen; `report.txt` shows how much each shadow copy added that the others do
not have. With `merge_vss: false` each shadow copy gets its own `.db`.

If you switch an existing case between the two, the old outputs stay. The
engine never deletes them; it lists their paths in `stale-outputs.txt` at the
case root. To delete them:

```powershell
Get-Content "C:\Cases\my-case\stale-outputs.txt" | Remove-Item -Force
```

---

## 5. Search the whole case

When one machine gives you an indicator (an IP, an account, a hash, a file name),
`sweep` looks for it in every machine of the case, without re-parsing anything:

```powershell
aeng sweep -p "C:\Cases\my-case" -q 10.0.0.5 -q bad.exe
aeng sweep -p "C:\Cases\my-case" --ioc-file iocs.txt --csv sweep.csv
```

- `-q <value>`: a value to look for; repeat it for several.
- `--ioc-file <file>`: one value per line. Quotes, trailing commas and `#` lines
  are ignored, so a pasted spreadsheet column works.
- `--csv <file>`: write the whole result: the hits, the values found nowhere,
  and the machines that could not be searched.
- `-v`: also print the text around each hit.

Matches are case-insensitive and whole-value: `10.0.0.5` does not match
`10.0.0.50`. The sweep exits `2` if a machine could not be searched, so "no hits"
is never reported over a database it could not open.

Two options search beyond the tables. Both are slower and find more:

| Option | Searches | A hit is |
|---|---|---|
| `--raw` | every evidence file of every machine, byte by byte, as text and UTF-16 (gzip files are unpacked; other archives are skipped and counted) | a file and the offset of the first match |
| `--memory` | every memory image, byte by byte | an offset in the image, with the text around it, to open in a hex viewer |

`--raw` finds what no parser turned into a column: an address in an event's
free text, a host name in a log nobody parses. Expect tens of seconds per case.

If the collector saved its output on the same disk it was collecting, every
artifact appears twice; the sweep hides the copy and says how many rows it hid.
`--include-collection` shows them.

---

## 6. Memory images

A memory image is analysed with Volatility 3 (install it with
`pip install -e ".[memory]"`). The image is never moved or changed; its results
go beside it:

```
C:\Cases\my-case\
  HOST-02.raw              the image
  HOST-02_memory.db        its tables
  HOST-02_memory\          per-plugin CSVs and report.txt
```

Windows images run 45 plugins, Linux images 32. Start with:

| Table | What it holds |
|---|---|
| `alert_mem` | Every memory alert, most severe first: hidden processes, system processes with the wrong parent or path, attack-shaped command lines, code injection, hollowed processes, and more. A plugin that did not run is listed too. |
| `alert_mem_yara` | YARA rules matched in each process's memory. |
| `alert_mem_sigma` | SigmaHQ process-creation rules matched against each process. |
| `art_mem_processes` | One row per process: parent, path, command line, account, connections, and why it was flagged. |
| `art_mem_process_network` | One row per network connection with its process (the same columns as a live response's `art_process_network_lr`). |

Linux images have `art_linmem_*` and `alert_linmem_*` tables (including
`art_linmem_bash`, the bash history recovered from memory); there is no `alert_mem` for Linux yet.

The first image of a new Windows build downloads its symbols from Microsoft. A
Linux image needs its kernel's symbol table: the engine downloads it from a public
index when it has it; otherwise `art_linmem_info` fails and says so, and you
build one with `dwarf2json` and put it in Volatility's `symbols/linux` folder.

If an image is detected as the wrong OS, rename the `memory.linux` file in its
unit folder to `memory.windows` (or the other way round) and run again.

---

## 7. Detections

Detections land in each machine's `CSVs\Detections\` and in its `.db` as
`alert_*` tables, most severe first.

- **Windows**: Hayabusa (Sigma over the event logs); SigmaHQ rules over the
  engine's own tables (`alert_win_sigma`); YARA; remote-access and tunnel tools
  (`alert_rmm`), misused Windows binaries (`alert_lolbas`), vulnerable drivers
  (`alert_byovd`), named attacker tools (`alert_suspicious_tools`,
  `alert_suspicious_commands`); exfiltration command lines
  (`alert_exfil_commands`); remote-access domains in browser history and DNS
  cache (`alert_remote_access_domains`); registry persistence.
- **Linux**: YARA; Sigma over auditd, syslog, shell history and processes;
  GTFOBins abuse in shell history; webshells in web roots.
- **Web**: `alert_web` (SigmaHQ web rules plus your own patterns), per rule and
  source IP, with the IP's country and whether it is Tor or hosting.
- **Live response**: flags over processes, connections, services and tasks.
- **Threat lists**, with your own free key: known malware, C2 servers and
  malicious URLs (`alert_threat_intel`). See [below](#threat-lists-with-your-own-key).

To add your own (web patterns, tool names, remote-access tools, Sigma rules), see
[CUSTOM_DETECTIONS.md](CUSTOM_DETECTIONS.md).

---

## 8. Configuration

`aeng setup` writes `config.yaml` beside the tool. A `config.local.yaml` next to
it overrides it key by key (for settings of this computer only). A `config.yaml`
in the folder you run from also overrides it, except when that folder is the case.
`-c <file>` uses that file alone. The run log prints which files it used and the
main settings.

Every key is optional. A wrong value stops the command and says which.

| Key | Default | What it does |
|---|---|---|
| `max_workers` | CPU count, up to 32 | How many things run in parallel. |
| `emit_db` | `true` | Build each machine's `.db`. |
| `emit_xlsx` | `false` | Also build an Excel `.xlsx` (slow; the `.db` has the same tables). |
| `db_indexes` | `true` | Index the big tables for fast searches (the `.db` grows about 25%). |
| `avoid_vss` | `true` | `false` also parses each shadow copy (slower). |
| `merge_vss` | `true` | Put a host's disk and its shadow copies in one `.db` ([details](#shadow-copies-vss)). |
| `parse_processes` | `true` | Use processes for parallel work. `false` uses threads only: less memory, and the fix for the Python 3.10 crash below. |
| `internal_networks` | empty | Address ranges your organisation owns (`- 203.0.113.0/24`), so they are not reported as coming from the internet. |
| `extract_depth` | `3` | How many levels of archives inside archives to unpack. |
| `settle_seconds` | `0` | How long an archive without a `.sha256` must stay unchanged before it is opened. Use minutes when the run starts while files may still be copying. |
| `traces_include_drops` | `true` | Also hash the files in loose-log folders for the custody record. |
| `abusech_key` | empty | Your own key for the [threat lists](#threat-lists-with-your-own-key). Put it in `config.local.yaml`. |
| `tools_dir`, `assets_dir` | inside the tool | Where the downloaded tools and lookup data live (about 550 MB), if you want them on another disk. |
| `sigma_rules_repo`, `sigma_disk_repo`, `sigma_disk_branch` | the project's repositories | Where `aeng update` gets extra Sigma rules from. `""` turns one off. |

### Threat lists with your own key

Optional. Without a key the engine works the same and `alert_threat_intel` does not appear.

abuse.ch publishes three lists of what its community reports:

| List | What it holds | What it is compared with |
|---|---|---|
| [MalwareBazaar](https://bazaar.abuse.ch/) | Malware files, by hash | Files that were run, downloaded or hashed by the collector |
| [ThreatFox](https://threatfox.abuse.ch/) | Addresses, domains and URLs of C2 servers, and some hashes | Connections, logins, browsing, DNS, scripts and command lines, and the same files |
| [URLhaus](https://urlhaus.abuse.ch/) | URLs that served malware | Browsing, downloads, scripts and command lines; an address also by its connections |

The lists are downloaded and compared on your computer: **nothing about the case is
sent**. One free account gives the key for the three: [auth.abuse.ch](https://auth.abuse.ch/).
It is free for non-profit use; commercial use may need a paid plan
([terms](https://abuse.ch/terms-of-use/)).

1. Create `config.local.yaml` in the engine's folder, next to `config.yaml` (git
   ignores it, so a key is never published):

   ```yaml
   abusech_key: "your key"
   ```

2. Process the case, or process it again: only what is new runs. There is nothing
   else to launch.

   ```powershell
   aeng run -p "C:\Cases\my-case"
   ```

**Downloads.** Each run refreshes the lists when they are a day old. The first one
downloads the whole MalwareBazaar list, over 200 MB and some minutes; within 46 hours of
the last one it brings only what is new. `aeng update` refreshes the lists too.
ThreatFox forgets what is older than six months and your copy does not, so the sooner
you start, the better it serves old cases. It takes about 350 MB of disk. Without
internet the run uses the lists it has.

**Reading `alert_threat_intel`.** One row per value and list that has it. The engine
gives no severity of its own: `confidence` (0-100) is ThreatFox's and `vt_percent`
(share of antivirus engines that detected the file) is MalwareBazaar's; URLhaus rates
nothing, so both are empty.

- A **hash** is that exact file. Amcache hashes only the first 31 MB of a file, so a
  larger one never matches by it.
- A hash with no `malware` and no `vt_percent` is a file somebody sent to
  MalwareBazaar and nobody has rated. Clean system files are among them: check it
  before calling it malware.
- An **address** changes hands. Compare `listed_first_utc` and `listed_last_utc` with
  `first_seen_utc` and `last_seen_utc`, and `destination_port` with `listed_ports`:
  an address listed a year after the case says little.
- `seen_in` names the tables to look at, and `reference` opens the entry on its site.
- No row is not a clean machine: the lists hold what somebody reported.

The visitors of a web server and failed logins are not matched: internet scanners are
infected machines too, and every public site would fill with them.

---

## 9. Use it from an AI assistant (MCP)

`aeng mcp` lets an assistant (Claude Code, Claude Desktop, or a local model in LM
Studio or another MCP client) read your cases and start runs. It can list cases,
machines and tables, run read-only queries, read findings and reports, sweep
values, read the lateral-movement timeline, and start `run` or `lateral`.

It only sees the folders you give it with `--root`, it can only read the
databases, and it returns at most 200 rows per call. **Whatever it reads goes to
the model behind it**: with a cloud model that is the provider; with a local model
it stays on your computer.

Install it in a separate virtual environment, from the same clone:

```powershell
cd <repo>
python -m venv .venv-mcp
.venv-mcp\Scripts\python -m pip install -e ".[mcp,memory]"
```

Register it in Claude Code:

```powershell
claude mcp add artifact-engine -- "<repo>\.venv-mcp\Scripts\python.exe" -m artifact_engine mcp --root "C:\Cases"
```

Other clients take the same command in their `mcpServers` JSON:

```json
{
  "mcpServers": {
    "artifact-engine": {
      "command": "<repo>\\.venv-mcp\\Scripts\\python.exe",
      "args": ["-m", "artifact_engine", "mcp", "--root", "C:\\Cases"]
    }
  }
}
```

With a local model, choose one that handles tool calls well; a 7-14B model is
fine for focused questions.

---

## 10. Troubleshooting

**The run ends with code 2.** Read `run-summary.txt`: it lists every reason. Fix
what it names and run the same command again; only the missing parts are redone.

**A `.db` was not rebuilt ("locked").** It was open in another program (a SQLite
browser, Excel). Close it and run again.

**The run disappears with no error.** On Python 3.10 for Windows the interpreter
itself can crash during a run (no traceback, the prompt just comes back). Install
a newer Python (3.13 is tested) and reinstall the engine with it. If you must
stay on 3.10, set `parse_processes: false` and raise `max_workers`. Then run again
**without** `--force`: everything already done is kept.

**Results did not change after `aeng update`.** Run the case with `--force`.

**Will my antivirus or EDR complain about the threat lists?** It should not: they are
read in memory and never written to disk. What is stored
(`assets/threat_intel/index.db`) holds numbers computed from each hash, address and
URL, with no malicious URL or file in it. A network sensor may still log the
connection to `abuse.ch`, which is a known security service. The YARA rules that
`aeng update` downloads are another matter: some antivirus block those files, and the
update names them.

**A parser is skipped.** That machine does not have the artifact it reads.

**A parser ends in error because a tool is missing.** The tool or library it needs
(LECmd, JLECmd, RECmd, Hayabusa, Hindsight, YARA, Volatility, ...) is not
installed **and** the machine has files for it, so they went unread. Without such
files (a `Users` folder with no `.lnk`, a machine with no browser profile) the
same parser is skipped instead, and the run stays complete. Either way,
`aeng setup` installs what is missing (Volatility comes with
`pip install -e ".[memory]"`).

**Reporting a bug.** Issues are public, so replace real host names, users, IPs,
domains and paths with placeholders (`HOST-01`, `jdoe`, `10.0.0.5`,
`example.local`) before pasting. Include the phase the run was in, `aeng -V`, the
Python and Windows version, and the relevant lines of `run-summary.txt`.

---

## 11. Add a parser

A parser is a YAML file in `src/artifact_engine/data/parsers/<os>/`. One that runs
an external tool whose CSV is the table:

```yaml
id: my_parser
os: windows
category: execution
requires: ["Windows/prefetch"]
tool:
  binary: PECmd.exe
  source: { url: "https://download.ericzimmermanstools.com/net/PECmd.zip", unpack: true }
command: ["{binary}", "-d", "{evidence}/Windows/prefetch", "--csv", "{out}"]
```

One whose logic is Python:

```yaml
id: my_handler
os: linux
category: shell
handler: "artifact_engine.handlers.my_module:run"
```

Then regenerate the parser map with `python -m artifact_engine.core.atlas`. The
manifest format and the handler API are in [ARCHITECTURE.md](ARCHITECTURE.md).

If a tool parser `requires` a folder most machines have, and its tool reads only
some files in it, add those files to `core/toolinputs.py`. Then a machine without
them is skipped when the tool is missing, rather than ending in error. A handler
does the same itself: it looks for its evidence first, raises `HandlerSkip` when
there is none, and only then an ordinary exception if its tool is missing.
