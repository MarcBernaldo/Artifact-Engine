# Changelog

One entry per release, newest first. The detail of each change is in its commit
messages; open work is in [docs/BACKLOG.md](docs/BACKLOG.md).

## Unreleased

## v0.7.224 — 2027-01-01

Known malware, C2 servers and malicious URLs, with your own free key (AE-140).
How to set it: [Threat lists with your own key](docs/GUIDE.md#threat-lists-with-your-own-key).

- **New: `alert_threat_intel`.** With `abusech_key` in `config.local.yaml`, `aeng run`
  matches each machine's hashes, connections, logins, browsing, scripts and command
  lines against MalwareBazaar, ThreatFox and URLhaus, on this computer: nothing about a
  case is sent. `confidence` and `vt_percent` are the lists' own ratings; the engine
  adds none.
- `aeng run` downloads the lists when they are a day old, and `aeng update` refreshes
  them too. Without internet the run uses the ones it has.
- The lists are never written to disk as downloaded: the local index holds numbers
  computed from each value, so an antivirus finds no malicious URL in it.
- A configuration file that is not valid YAML is reported by its line number, without
  quoting the line: it may hold a key.
- Without the key the new parser is skipped and nothing else changes.
- Re-parsed: the four Sigma parsers (`alert_log_sigma`, `alert_web`,
  `alert_mem_sigma`, `alert_win_sigma`), which read the configuration module.

## v0.7.223 — 2026-12-30

The process, route and ip6tables listings of UAC 3.4 and later are read
([issue 10](https://github.com/MarcBernaldo/Artifact-Engine/issues/10)).

- **Fixed: processes from UAC 3.4.0 and later.** It renamed its two `ps` listings
  and put the user before the PID; the engine looked for the old names and said
  nothing. `art_process_network` had no user, start time or command line, the
  exfiltration commands and the Sigma rules saw no running process, and no
  process had its container. Both forms are read now.
- **Fixed: routes and IPv6 firewall rules from UAC 3.5.0 and later.** `art_routes`
  reads every routing table, IPv6 included, and has two new columns, `type`
  (`unicast`, `local`, `unreachable`...) and `table`. ip6tables rules, now in files
  of their own, are rows of `art_firewall_rules` with `ip6tables` as `tool`.
- **Fixed, any UAC version:** ip6tables rules whose `opt` column is blank were
  dropped, and each next hop of a multipath route had `nexthop` as destination.
- The parent process comes from `ps` when `/proc/<pid>/status` was not collected.
- A collection with a process folder and no `ps` listing the engine reads is a
  warning.
- Re-parsed: the five Linux parsers that read those files.

## v0.7.222 — 2026-12-30

A parser with evidence and no tool is an error, also when it is a handler (AE-138),
and one browser table instead of two.

- **Changed: Hindsight, YARA, Volatility, Hayabusa and RECmd's registry activity
  end in error when their tool or library is missing and the machine has
  evidence for them.** They were skipped, and the run reported itself complete
  with browser profiles, memory images, event logs or hives unread. With no such
  evidence they are still skipped. YARA now looks for something to scan before
  compiling its rules.
- **Changed: `art_browser` is off.** `art_browser_hindsight` records the same
  history and downloads, so `art_browser_history` and `art_browser_downloads` were
  a second copy. Its handler stays in the repository (`data/disabled_parsers/`);
  its tables are removed from cases parsed before. The remote-access domains
  alert reads Hindsight's table: visits and downloads from every store it
  recovers, and for a download both its address and the page it was started on.
  The timeline's downloads read it too, with the file's path on disk.
- Re-parsed: the parsers of those handlers and the remote-access domains alert.

## v0.7.221 — 2026-12-08

A missing tool is an error only when there was something for it to read (AE-136).

- Some parsers that run an external tool (LNK, Jump Lists, UserAssist, RunMRU,
  Prefetch, Recycle Bin) start on any machine with a `Users`, prefetch or Recycle
  Bin folder. With their tool not installed they ended in error even when the
  folder held nothing for it, and the run reported errors with nothing missed.
  They are now skipped in that case, and remain an error when the files are there.
- The end-to-end case has a `Users` folder again, with jdoe's PowerShell history,
  and checks those four are skipped with no tool installed.
- Nothing is re-parsed.

## v0.7.220 — 2026-12-07

A test that runs the whole pipeline over an invented case (AE-058), and the race
it found on Python 3.10.

- **Fixed: a parser could end in error on Python 3.10 for no reason in the
  evidence.** A handler that looked for another parser's table, a UAC
  live_response folder or its own files walked the machine folder with `rglob`,
  into the engine's output, where the parsers running alongside create and remove
  their `.work_*` folders. On 3.10 a folder removed mid-walk raised, and the
  parser (the Sigma and execution hunts, the Linux exfil and memory findings, and
  others) ended in error; the next run usually passed. These walks now skip the
  engine's output and any folder that is gone. Most handler parsers (82 of 95
  modules import a changed helper) run again once.

- `tests/synthetic_case.py` builds a case with a UAC archive of a Linux web server
  and a KAPE folder of a Windows workstation: an SSH brute force that worked, a
  scanner, a wiped shell history, a second UID 0 account and a hidden scheduled
  task. Every name and address is invented.
- `tests/test_end_to_end.py` runs `aeng run` over it twice with no downloaded tool,
  as CI does, and checks the original hashed and untouched, no parser error, each
  finding in its table, the panels and the graph written, and nothing re-parsed
  the second time. On 3.10 it failed one run in two until the fix above.
- The guide said a missing tool always makes a parser skip; a parser whose
  manifest runs the tool directly ends in error (`binary not found`). Said so.
- AE-117 measured and dropped: re-running the skips costs about 8 s on a memory
  case and under 1 s on a disk case; caching them risks hiding a missing tool.

## v0.7.219 — 2026-12-02

The documentation says what a reader needs and stops. No code changed.

- `ARCHITECTURE.md` from about 17,000 words to 5,000: how each piece works and the
  traps to avoid; the history is in the commit messages.
- `LATERAL_MOVEMENT.md`, `WEB_METRICS.md` and `CUSTOM_DETECTIONS.md` rewritten as
  guides: what the page or list shows, how to use it, how to read it, and a short
  note for contributors.
- Fixed on the way: the graph's registry RDP reason is `rdp_outbound`; editing a
  list does not stop `aeng update` from refreshing rules, only the engine; the
  generated LOL catalogs are not replaced by an update.

## v0.7.218 — 2026-12-02

The longest functions cut into parts that can be read and tested (AE-115). No
change in what a run does or writes.

- `scheduler.run_all` (377 lines) is the order of its steps: the pass plans the
  tasks and accounts the cached ones, the dispatch feeds the pools, the heartbeat
  names the slow tasks.
- `run-summary.txt` is rendered from the summary itself, so the two files cannot
  disagree.
- One way to open and close a build's outputs (the `.db`, a scratch database, the
  `.xlsx`, and what a locked one degrades to) for a machine and a merged host,
  and one SQLite identifier quote instead of five copies.
- Every unit is consolidated again once (the consolidation code changed); nothing
  is re-parsed.

## v0.7.217 — 2026-12-02

`docs/ARCHITECTURE.md` says how the engine works today (AE-057).

- The version history and the old measurements are out (they are in the commit
  messages); 25,700 words are 17,400.
- Phase 0, extraction, the run verdict and the consolidation cache are together
  under the pipeline (§2); the shared detection pieces under §13; every Sigma
  engine, Windows tables and memory included, under §14; `sweep --raw` beside the
  MCP server (§10a).
- No code changes.

## v0.7.216 — 2026-12-01

One name and one shape per concept in the engine tables (AE-125). **Columns
renamed: queries that use the old names need the new ones.**

- **Rows that were flagged and never reported.** `art_shell_history`,
  `art_consolehost`, `art_app_history` and `art_fortigate` marked rows in a
  `flag` column that `report.txt`'s Findings, `findings.csv` and `v_alerts` never
  read. They now write `suspicious` (`yes` or empty) and the label in `reason`,
  like every other parser, so those rows reach the report. A FortiGate SSL-VPN
  session keeps its label but is not a finding (one per session).
- `hits` is `count` in `alert_web`, `alert_hayabusa`, `alert_remote_access_domains`
  and `alert_mem_yara`, as in the Sigma, exfiltration and lateral tables.
- `alert_win_sigma` and `alert_log_sigma`: `first_seen`/`last_seen` are
  `first_seen_utc`/`last_seen_utc`. In `alert_log_sigma` they were each source's
  time as written (an auditd epoch, a syslog line's yearless local time, `ps`'s
  local start) compared as text; every time is UTC now (through the host's zone,
  empty without one) and first/last are the earliest and latest match.
- One shape for times: `art_log_coverage`'s first and last event, and every
  `_utc` column of the process-network tables, are `YYYY-MM-DD HH:MM:SS` UTC
  (they mixed days, `...T...Z` and `... UTC`); UAC's `start_local` and
  `art_reg_installed.install_date` are sortable dates too.
- The parsers concerned re-run once on upgrade.

## v0.7.215 — 2026-12-01

- Consolidation is faster (AE-129):
  - A machine's tables load side by side in worker processes and are copied
    into its `.db` in order, so the `.db` is the same. Measured on two real
    units: 195 s -> 118 s and 418 s -> 292 s. `parse_processes: false` keeps
    the load serial.
  - When only some of a machine's inputs changed (a parser re-ran), a
    `.db`-only build reloads only those tables and keeps the rest, giving the
    `.db` a full build gives. Measured on a real 78-table unit: 104 s in full,
    2 s when one small input changed. Anything it cannot vouch for (an `.xlsx`,
    `--force`, other code or settings, a `.db` changed or open in another
    program) is a full build.
- Fixes found on the way:
  - Two inputs whose names differ only in case (`Foo.csv`, `foo.csv`) were one
    table, the second dropping the first. Table names are now unique without
    case, as SQLite compares them.
  - A merged unit found unchanged wrote its `report.txt` with every volume
    count at zero; it now reports the counts it was built with.
  - A consolidation that stopped part way could leave its marker behind and
    be taken for a finished one by the next run; the marker now goes first.
- Documentation (AE-056): the README is a short introduction, and
  [docs/GUIDE.md](docs/GUIDE.md) is the user guide: preparing a case, the
  outputs and where to start, SQL queries to start with, the summary's words,
  `sweep`, memory images, detections, configuration, the MCP server and
  troubleshooting. The third-party table moved to `docs/THIRD_PARTY.md`.
- Every unit's `.db` is rebuilt once on upgrade (no parser re-runs).

## v0.7.214 — 2026-11-30

- CI's lint failed on v0.7.213: a docstring line of `core/asset_state.py` past
  the 110-character limit, which ruff 0.17 (what CI installs) reports and the
  local 0.16 did not. Rewrapped; no behaviour changes.

## v0.7.213 — 2026-11-30

- The `.db` keeps every value as written (AE-123): a CSV is read once with the
  `csv` module (`core/tableload.py`) instead of pandas, and nothing is
  reinterpreted. Only an empty cell is NULL: `NA`, `NULL`, `None` stay words.
  A column is INTEGER or REAL only when every value reads back as written, so
  `0001`, `+0100`, `1.50` and `-0.0` keep their spelling and an integer column
  with a blank stays INTEGER (it became REAL, `1234.0`). **`True`/`False` stay
  words: pandas stored 1/0, so a query on `InUse = 1` is now `InUse = 'True'`.**
  - A line with more fields than its CSV's header has no column to go to. It
    was dropped without a word; now it is counted, `report.txt` names the table
    under `NOT IN THE .db`, and the run is `incomplete`. An unreadable CSV
    makes it `incomplete` too (it was a warning a pool worker sent nowhere).
  - Measured on the 39 local machines of four real cases: the same tables,
    columns and rows as before, no line dropped; what changed is booleans and
    NA words. Speed level with pandas (45 s against 47 s on 1.4 GiB); the
    inputs of a unit are hashed once per build instead of twice (AE-129).
  - Every `.db` is rebuilt once on upgrade (no parser re-runs), and its
    booleans change as above.
- Changing `internal_networks` re-runs the 13 parsers that read the ranges, and
  what depends on them (AE-128): their tables kept the old classification while
  the lateral graph used the new. An empty setting changes nothing, and no
  parser re-runs on upgrade.
- README: the three Sigma settings in the configuration table, `-V`, `sweep -v`,
  `install-menu --force`, and that a case parsed before `aeng update` needs
  `--force` to use the new tools and Hayabusa rules (AE-126).

## v0.7.212 — 2026-11-30

- `aeng sweep --raw` also reads every evidence file of every machine byte by
  byte, as ASCII/UTF-8 and UTF-16LE, ignoring case, on value boundaries
  (`core/rawgrep.py`, AE-135): what no parser turned into a column -- an address
  in an event's free text, a hostname in a log nobody parses, a path in a
  registry value outside every batch.
  - The evidence is the folder each machine's `.db` was built from, less the
    engine's outputs and the folders of other machines and memory units.
  - A hit is one file (table `raw_file`, column `<file> @0x<first offset>
    <encoding>`) with how many times the value occurs there; `--csv` gained a
    trailing `count` column and `raw_skipped` / `raw_partial` rows; a value in
    more than 100 files of a machine lists 100 and counts the rest.
  - gzip is inflated as it is read, member after member; one cut short or
    damaged is searched up to the break and said. Other compressed containers
    (zip, 7z, xz, E01...) are counted and passed over. A file that could not be
    read leaves its machine not fully searched (exit 2).
  - Measured on four real cases: 16-18 GiB in 20-25 s with the disk cache warm.
    With addresses from each machine's tables asked of the others in a KAPE
    case, two of its machines carried three that no table of theirs holds.
- `aeng sweep` and the MCP tools search a machine detected at the case root, and
  a live volume merged with its snapshots in `<root>/C`, `<root>/VSS1`: a root
  `.db` was always taken for the case's own state (AE-132). The volume databases
  an earlier unmerged run left beside a merged unit are no longer searched
  beside it (each hit was told twice, and the MCP tools opened the stale one).
- `art_usn` carries each record's folder (`ParentPath`): MFTECmd is given the
  volume's `$MFT` when it was collected (AE-124). It was empty in every row.
  Measured: 17 s -> 30 s on a 0.5 GiB $MFT, 2 s -> 72 s on a 4.7 GiB one.
  `art_usn` is re-parsed once.

## v0.7.211 — 2026-11-26

- `art_reg_persistence` is read by RECmd with the engine's own batch,
  `assets/recmd/Persistence.reb`: 209 keys, curated from RECmd's RegistryASEPs,
  DFIRBatch and Kroll batches plus what they lack (AppCert DLLs, netsh helpers,
  time providers, print processors, COR_PROFILER, WER debuggers, AMSI providers,
  Office test, UAC-bypass class hijacks, hidden accounts, portproxy, the DNS
  plugin, NTDS extension points, StartupApproved). Before, python-registry read
  15 locations. Transaction logs are replayed; SYSTEM is the control set in use.
  - Every value is listed (250-800 rows a host, 5-24 before), with `user` and
    `key_last_write_utc`. `suspicious` needs no list of a version's defaults:
    a command from a staging folder or with a cradle, a DLL outside Windows and
    Program Files, a fixed location off its default, a value where Windows has
    none.
  - Measured on 4 clean builds, 4 real hosts and the museum: every row the old
    scan wrote is still there; no new flag on the real hosts; on the museum the
    simulator's IFEO debugger (cmd.exe), logon script and Run entries.
  - Left out, as noise that names no program: the HKLM COM catalog (~140,000
    values a host), SafeBoot lists, GP extensions, SvcHost groups, KnownDLLs,
    shell-extension CLSIDs, SharedDLLs, the per-user Active Setup markers and
    per-user COM servers outside staging folders (3,782 on one host). Services,
    tasks and RunMRU keep their own tables.
  - `alert_win_sigma` reads an Active Setup StubPath as a command only when it
    is flagged: Windows' own fired the regsvr32 rule.
- New `art_browser_hindsight`: every artifact Hindsight (RyanDFIR/hindsight
  v2026.11, pinned by sha256, fetched by `aeng setup`) reads from the Chromium
  browsers and Firefox, in one table: history, downloads, cookies, autofill,
  logins, bookmarks, preferences, site settings, sessions, Local Storage,
  IndexedDB, extensions, sync data. 1,700-7,800 rows on the local hosts with
  browsers, 5-8 s each; every URL `art_browser` lists is in it.

## v0.7.210 — 2026-11-26

- `case.db` and `case.html` are no longer written at the case root, and
  `run-summary` loses its `findings_per_host` block (schema 7). Each machine's `.db`
  and `report.txt` are unchanged. One an earlier version left is named on every run,
  left as it was, and kept out of the custody record and of `sweep`; it is known by
  its content, read as plain bytes, so a delivered file of that name is hashed as an
  original (only the `.tmp` a killed run left, which can be empty, goes by its name).
- `sweep` and the MCP server search a machine named `case` below the case root:
  its `case.db` was skipped by name at any depth. An old case database a level
  down, in a folder that holds several cases, is still left out, by its content.

## v0.7.209 — 2026-11-21

- `alert_win_sigma` reads more of what the disk already holds, as Sysmon would
  have written it:
  - Amcache's version resource (`OriginalFileName`, `Description`, `Product`,
    `Company`, `FileVersion`): 48 process rules that need one of them
    (renamed binaries above all) could never match before.
  - Three more saved command lines as processes: the Run dialog history (parent
    explorer.exe; a share, URL or folder typed there is not a process), the
    autostart command values (Run keys, Winlogon, logon script, IFEO debugger,
    cmd AutoRun, Active Setup) and the automatic jump list entries with
    arguments.
  - The process command line on each connection (3 network rules).
- Windows rules that can match: 1452 -> 1503 of 1668.
- A saved `.msc` command runs as mmc.exe, the program Windows starts.
- Measured (counts only): RDP connections from jump lists on 2 of 4 real hosts;
  on the museum, Mimikatz and Base64 PowerShell in Run keys. Measured and left
  out: shortcut arguments (Windows' own shortcuts), PowerShell script rules over
  the console history (repeat the process rules), alternate data streams and
  Amcache drivers (no match), image_load and pipe_created over the memory DLL
  and handle lists (no match on 7 images).

## v0.7.208 — 2026-11-19

- Sigma Linux phase. `aeng update` mirrors the fork's `rules/linux` into
  `assets/sigma_disk_linux/` and `alert_log_sigma` reads it (else the bundled
  copy), less its not-adaptable list.
- The Linux file_event rules run over the bodyfile and the network_connection
  rules over the live response's sockets; none of those 13 could match before.
  On 4 UAC hosts the three that only ask that a file be there (sudoers, cron,
  profile.d) fired on every host and are listed in the fork, with 4 that need a
  field those tables lack.
- A Windows port rule (`DestinationPort: 4444`) can now match a netstat
  connection: the port was text and SQLite never found it equal to the number.
- A Linux or web entry in the fork's not-adaptable list no longer re-runs
  `alert_win_sigma` and `alert_mem_sigma`, and a change to `lin_sigma` no longer
  re-runs every Sigma parser (`_run_rule` moved to `core/sigma_engine.py`).

## v0.7.207 — 2026-11-19

- Sigma phase 5 (process rules) closed. Amcache and ShimCache say a file was
  there, not that it ran: a program a clean System32 or SysWOW64 ships is no
  longer a process from them in `alert_win_sigma`, so "Execution of Hostname",
  "Local Accounts Discovery" and the WinRM session host stop firing on every
  host (4 real hosts: 3, 2 and 2 -> 0). Prefetch keeps those programs.
- `alert_mem_sigma` runs the fork's process_creation rules, the copy
  `alert_win_sigma` reads (1198 today), instead of the snapshot bundled on
  2026-10-10 (1184); without the fork, the snapshot as before.

## v0.7.206 — 2026-11-18

- A tool that times out no longer leaves part of its tree running. The tree was
  read in one process snapshot, and on a loaded host a venv launcher's
  interpreter was creating the next launcher at that moment: it outlived the
  kill with Volatility's scratch file open (6 of 50 timeouts with the CPU
  saturated). Snapshots now repeat until one shows nobody new (at most 8), and once more
  after the launcher is killed; 0 of 120 under the same load.

## v0.7.205 — 2026-11-18

- A release no longer re-runs parsers whose code did not change. The fingerprint
  closure held `artifact_engine/__init__.py` for anything importing from the
  package itself, so every version bump re-ran 82 of the 168 handlers (every
  memory parser, Volatility included) and rebuilt every unit's consolidation. The
  package's `__version__` line is left out of the digest; the rest of it counts.
  A memory case with the version changed: 441 tasks to run before, 115 after
  (the 328 others cached). This release re-parses those once more, then no more.
- The run's verdict is one pure function, `report.run_status`, instead of an
  expression inside `build_run_summary`.

## v0.7.204 — 2026-11-14

- `alert_win_sigma` no longer runs every file rule over what the broadest one
  needs. One gate for all of them let in a quarter of a $MFT on a host with many
  files under Windows\Temp, and the other 96 rules, that need under 1% each,
  read all of it. From the first batch on, the rules whose own gate lets in more
  than 1% read their rows apart. A 1.7 GiB $MFT: 281 s to 148 s, the rules 184 s
  to 38 s (one rule 60 s to 0.6 s); the output of two real machines is identical.

## v0.7.203 — 2026-11-14

Measured costs of the engine itself: the parse pass, extraction, the phases.

- The parse pass hashes each set of asset lists once, not once per task, and
  answers a missing `requires` artifact in the parent instead of handing the task
  to a worker to say so. 30 synthetic machines with nothing to parse: 31.2 s to
  1.7 s, 2,100 tasks dispatched to 270. The pass log counts the missing artifacts
  apart from the cached tasks.
- `run-summary.json` says how long each phase took (`phase_seconds`; "Time per
  phase" in the `.txt`). A key added: `schema_version` stays 6.
- Extraction makes a member's folder once, keys an ASCII name at once, drops a
  tarball's member records as it reads them and looks at a name before it stats
  it: 100,000 members, tar 86 s to 73 s and its peak memory 62 to 24 MiB.

## v0.7.202 — 2026-11-13

The rest of the 2026-11-12 code review: the verdict, the configuration, shadow copies.

- What a run did not cover makes it `incomplete` and is listed (`not_covered`,
  run-summary schema 6): a lateral output not written, a memory image left out or
  not detected, a parser or profile manifest dropped, an event log left unstaged.
  Each was one log line under a `complete`. `aeng sweep --csv` and `aeng lateral`
  exit 2 when they cannot write the files they exist to write.
- The configuration is checked: a missing `-c` file, a flag that is not true or
  false, a number that is empty, not whole or out of range (`extract_depth: 0`), or
  a file that is not YAML stops the command with exit 1; an unknown key is warned
  about. The working directory is not read for config, parsers or profiles when it
  is the case folder or inside it. `max_workers` is capped at 61 on Windows, where
  the process pool refuses more. The run log names every setting.
- A shadow copy is a `VSS<n>` folder beside a Windows volume: an acquisition or a
  memory image in a folder merely named VSS-something is detected again, and with
  two volumes a snapshot is attached once, not to both.

## v0.7.201 — 2026-11-13

Correctness: custody, extraction and the run's verdict (code review of 2026-11-12).

- A `traces.csv` that cannot be used as the custody index (empty, no `rel_path`
  column after a re-save with another separator, undecodable), or a `traces.txt`
  without it, stops `aeng run` with exit 1 and nothing written; it used to be read
  as empty and both files were rewritten. A locked index no longer leaves an
  unindexed section, and an index ending mid-line gets its row on a line of its own.
- An original phase 0 cannot read, or a folder it cannot list, is a `NOT HASHED`
  line in `traces.txt`, tried again by the next run, and makes the run incomplete
  (`not_hashed`, run-summary schema 5); it used to abort the phase or be skipped.
- A run's `run-summary.json` is never the previous run's: an `incomplete` stub
  naming the phase replaces it from the start and stays if the run dies. A
  consolidation worker that fails is a broken unit, a parse task that raises is
  that task's error; neither ends the run.
- Extraction: a note says a tree is in progress before its first member, so a
  killed extraction is neither hashed as originals nor adopted; markers are written
  atomically and an empty one is `partial`. A folder the engine did not make, or a
  file, at the destination is never written into or cleared. Archives folding to
  one destination are not extracted together. A cancelled 7-Zip raises instead of
  leaving a `warnings` marker, and no tool can wait on stdin (a password prompt).
  Size limits hold on every path (bytes and free space; the ratio alone is a
  warning), a member that folds onto a folder is dropped and reported instead of
  failing the acquisition, and a second run opens the same drop containers.
- An EVTX drop removes a dropped log only when its bytes are the staged ones: a
  second export of a channel with the same size was deleted.
- `report.txt` reads an alert table with no rating and no flag as findings (AE-006).
- A machine `.db` under a folder whose name has `#` or `%` is read as itself, not
  as an empty database.
- `procs.py` changed, so every case re-parses on its next run.

## v0.7.200 — 2026-11-13

- `case.html` at the case root says which host to open first: every host with
  its findings per level, most severe first, links to its `report.txt` and `.db`,
  and its fifteen most severe findings. `run-summary` carries the same counts
  (`findings_per_host`).
- `case.db` at the case root: every host's alerts and timeline, and each alert
  table of every host as one table, with a `host` column, so a question about
  the whole case is one query.
- The machine `.db` has a third view, `v_timeline`: alerts, logons, prefetch
  runs, Amcache programs, service and task installs, downloads, shell history,
  sudo, cron and package installs in one UTC order.
- The `.xlsx` is off unless asked for (`emit_xlsx: true`): the analyst works in
  the `.db`, and the `.xlsx` pass dominated consolidation.

## v0.7.199 — 2026-11-13

- The machine `.db` is built to be worked in a SQLite browser (`core/dbnav.py`):
  its tables of 100,000 rows or more are indexed on their time columns and on the
  column they are asked by (`EventId`, the MFT's `FileName`, the USN's `Name`, the
  web log's `source_ip`), and it holds two views, `v_alerts` (every finding of the
  machine, most severe first, with the table and rowid of the full row) and
  `v_logons` (Windows and Linux logons in one shape, the logon type as a word).
  Measured on four real hosts: 20 to 29% more `.db` and 10 to 77 s more
  consolidation; a question by hour over 17 million rows went from 4 s to none.
  `db_indexes: false` leaves the indexes out. Every case is consolidated again on
  its next run, without re-parsing.
- `scripts/check.py` runs before a push what CI runs after it (ruff, the suite on
  this Python and on 3.10), and with `--real` the engine over the real cases,
  printing only counts. CONTRIBUTING.md describes the loop.

## v0.7.198 — 2026-11-10

- `alert_web` reads SigmaHQ's web rules from the fork: `aeng update` mirrors its
  `rules/web` into `assets/sigma_disk_web`, with the web lines of its
  `not-adaptable.txt`, and the bundled copy is only the fallback. The one rule the
  fork added on the real web case repeated `scanner_ua`, which gains the five
  User-Agents only that rule had (commix, wfuzz, recon-ng, ffuf's own UA, GIS AppSec).
- `alert_win_sigma` reads Windows 7 prefetch paths (`\DEVICE\HARDDISKVOLUMEn\`) with
  their drive, so System32 programs no longer trip the "outside System32" rules.

## v0.7.197 — 2026-11-08

- `alert_win_sigma` runs the process rules over the command lines the host kept:
  every PowerShell console history line, scheduled task and service ImagePath
  becomes a process row with `CommandLine`, the `Image` it starts (its first word;
  a cmdlet, alias or expression in a history line runs in powershell.exe, which is
  then the parent of a program a history line starts) and the account. The
  command-line rules -- most of process_creation -- had only the live process list
  to match. The PowerShell and Sysmon event logs stay hayabusa's. The leading path
  is expanded as Windows runs it (`%SystemRoot%`, `\SystemRoot\`, `system32\...`,
  `%ProgramData%`, ...: unexpanded, every service was a "system file outside
  System32"), a bare name resolves to System32 when the volume or a clean install
  holds it there (the fork's `aeng/system32_names.txt`, mirrored by `aeng update`),
  and a script runs in its host (wscript.exe, cmd.exe). Real case: 3 new process
  alerts over four hosts, all findings.

## v0.7.196 — 2026-11-08

- `alert_win_sigma` names a connection: a netstat row gets `DestinationHostname`
  from the live response's DNS cache (the address an A/AAAA record resolved to; the
  alias a CNAME leads from wins, being the name the program asked for). The domain
  rules of network_connection (tunnels, file-sharing and messaging APIs) could not
  match before: the field was always empty.

## v0.7.195 — 2026-11-08

- `alert_win_sigma` reads every value of every hive (SYSTEM, SOFTWARE, SAM,
  SECURITY, each user's NTUSER.DAT and UsrClass.dat) with python-registry, Details
  written as Sysmon writes them, instead of the RECmd batch tables: those held a few
  hundred SOFTWARE values and no Run key, so the registry rules were blind, not
  quiet. The tables are still read when no hive is. Measured on the four hosts of
  a real case: 0.5-1.2 million values per host, a few seconds to walk.
- Over a hive's state a rule written for a change event fires on Windows' defaults.
  Two files of the fork, mirrored by `aeng update` into `assets/sigma_disk/aeng/`,
  take that out: `registry_baseline.tsv`, the values a clean install holds and a
  rule matches (built from VanillaWindowsRegistryHives: Win10/11 22H2, Server
  2019/2022), dropped before the rules run; and `not-adaptable.txt`, rules that are
  not run. New registry alerts per real host: about 35 without them, 6-10 with.

## v0.7.194 — 2026-11-08

- `alert_win_sigma` reads its rules from a fork of SigmaHQ where they are adapted to
  the engine's own tables: new config keys `sigma_disk_repo` (default
  github.com/MarcBernaldo/sigma) and `sigma_disk_branch` (default `aeng`). `aeng
  update` mirrors its Windows process, file, registry and network rules (a shallow
  sparse clone) into `assets/sigma_disk/`; `""` turns it off and the parser reads
  SigmaHQ's bundled and hayabusa copies as before. Hayabusa keeps the originals for
  the EVTX. The branch starts as SigmaHQ itself: same alerts on the real case, now
  with SigmaHQ's own rule ids.

## v0.7.193 — 2026-11-08

- `alert_yara` and `alert_yara_linux` gain a first column `level`, from the matching
  rule's `score` (75 and up high, the threshold `alert_mem` uses; 40 medium; below,
  low), so disk matches sit in their tier on the report's front page. A rule with
  no score (the bundled ones) leaves it empty and its match stays flagged.
- The memory YARA scan re-runs once on the next run of a parsed case: it shares
  the rule-loading module, whose code changed.

## v0.7.192 — 2026-11-08

- `alert_win_sigma` is faster: a rule that needs a field the disk tables never fill
  (a process `Image` on an MFT/USN file event, say) is dropped before the prefilter
  instead of letting most of the MFT through it. Same rows on the real case, 1.2-2x
  faster per host.
- `suspicious_tools.txt` names the SigmaHQ HackTool binaries it missed (Impacket's
  Windows builds, winPEAS builds, the potato family, wce, PCHunter, UACMe, htran/lcx,
  hashcat...). They reach `alert_suspicious_tools` and the command-line hunts.

## v0.7.191 — 2026-11-08

- New table `alert_win_sigma` (alerts only, the Linux Sigma header): SigmaHQ Windows
  rules over the engine's own tables -- process_creation over Prefetch, Amcache,
  ShimCache and the LiveResponse process list; file_event/file_delete over the MFT
  and the USN journal; registry rules over the RECmd tables; network_connection over
  the process-network table. Not EVTX (hayabusa) and not memory (`alert_mem_sigma`).
- Calibrated on a real case (about 100 rows down to 50 over four hosts): paths
  without their folder are not evaluated, USN folders come from the MFT, WinSxS,
  Windows\servicing and the collector's copy are skipped, and over registry state a
  rule must need the value, not only the key.
- Sigma `|re` rules now match in every Sigma parser. SQLite has no REGEXP, so they
  had silently matched nothing (7 Linux rules, 44 Windows process rules).

## v0.7.190 — 2026-11-07

- Extra Sigma rules from a git repository: new config key `sigma_rules_repo`,
  by default the public artifact-engine-sigma repository (`""` turns it off).
- `aeng update` mirrors its `rules/` into `assets/sigma_custom/` and hayabusa's
  `rules/aeng_custom/`, withdrawn rules included, and reports new, withdrawn and
  edited files. A failed git call keeps the last rules; an empty
  `sigma_rules_repo` removes them.
- The Linux, web and memory Sigma passes and hayabusa read those rules; a change
  re-runs only those parsers on cases already parsed.

## v0.7.189 — 2026-11-07

- A re-run no longer records `web_metrics.html` as a new original in
  `traces.txt` when the machine was detected at the case root.
- `report.txt` says `Log coverage: NOT MEASURED` for a KAPE, UAC or evtx host
  whose logs could not be measured (a Linux host with no `/var/log`), instead
  of printing nothing above a quiet findings section.
- v0.7.188's entry said two case identifiers were replaced; it was three.

## v0.7.188 — 2026-11-05

- `docs/BACKLOG.md` is the single work list (ids, states, dated notes); it
  replaces `docs/IMPROVEMENTS-BACKLOG.md`.
- Two identifiers from real cases left in a test and in a documentation example
  replaced with placeholders.

## v0.7.187 — 2026-11-05

- Every table is an alert (`alert_`, every row a finding) or an artifact
  (`art_`); the manifest key `kind: alert|artifact` replaces
  `alert: detect|flag|context`, and a test holds kind and prefix together.
- Twelve tables renamed to `alert_` (the hayabusa timeline and the Volatility
  checks that list only hits); `alert_collection` is now `art_collection`. Old
  tables are retired from parsed cases on the next run.
- The atlas lists Alerts and Artifacts in two tables; every parser and profile
  description rewritten in plain English, alerts with their fields and artifacts
  with what they flag.
