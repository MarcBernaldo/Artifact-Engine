# Backlog

The single list of work for Artifact Engine: every task from the chat, a
background session or an automation goes here before it starts. No case data:
describe a problem by its shape, never by a host, user, address or path from a
case.

**States:** `pendiente` · `en_curso` · `bloqueada` (say on what) · `aplazada` ·
`hecha` · `descartada`.
**Rules:** a new task is written down before work starts; a task cut short records
the exact point it stopped; a finished task is closed with its result in one line
and moves to *Closed*. Informational questions with no change are not recorded.
Closed entries older than the last few releases are dropped: git holds them.

Format: `### AE-NNN · state · title`, then dated notes (`- YYYY-MM-DD: ...`).

## Open

### Correctness

### AE-125 · hecha · One name and one type per concept in the engine tables
- 2026-11-22: column census of the 72 engine tables in the 46 local `.db` (names
  and types only): no retired name, every name snake_case. Left to unify:
  - `flag` (art_shell_history, art_consolehost, art_app_history, art_fortigate) is a
    second name for `suspicious`, and `findings.finding_columns` reads only
    `suspicious`: those flagged rows never reach report.txt, findings.csv or
    v_alerts. Rename to `suspicious` (the reason in its own column) and add `flag`
    to `RETIRED` in tests/test_field_names.py.
  - Matches: `count` (alert_win_sigma, alert_log_sigma, alert_exfil_commands,
    alert_suspicious_commands) against `hits` (alert_web, alert_hayabusa,
    alert_remote_access_domains).
  - `first_seen`/`last_seen` with no basis in alert_win_sigma and alert_log_sigma
    (no offset in the value; the other alert tables say `_utc`); alert_log_sigma
    mixes yearless syslog stamps and ISO dates in one column.
  - art_log_syslog has `program` (the syslog tag) beside `process`.
  - art_reg_installed.install_date is a YYYYMMDD number (INTEGER on some hosts, REAL
    on others).
- Types: one engine column gets different SQLite types on different hosts in 37
  tables (REAL where it is empty there, INTEGER or REAL with blanks): pandas'
  inference. Declare them from the §5 vocabulary (ids, ports, counts INTEGER; times
  and the rest TEXT), so every host's `.db` has one schema.
- Time values: most `_utc` columns are `YYYY-MM-DD HH:MM:SS`, but
  art_process_network.start_utc mixes that with `...T...` in one column (text order
  puts them wrong), its start_local is ctime text, and art_log_coverage mixes dates
  with datetimes. One ISO shape per `_utc` column.
- Cost: the renames re-parse their parsers; the types are consolidation (one rebuild
  with AE-123).
- 2026-12-01: done in v0.7.216: `flag` -> `suspicious`+`reason`, `hits` -> `count`,
  the Sigma `{first,last}_seen_utc` (alert_log_sigma all UTC), install_date as a
  date, one shape per `_utc` column in coverage and the process tables. Kept on
  purpose: art_log_syslog's `program` (the syslog tag) and `process` (the journal's
  comm) are two different things. Left: declaring every column's type from the
  §5 vocabulary -- since AE-123 a column is INTEGER or REAL only when every value
  is one, so a host where a column is empty gets TEXT; SQLite compares across
  them, so it is a schema nicety, not a wrong answer.

### AE-006 · hecha · Alert tables the report's Findings leave out
- 2026-11-11: found while building `v_alerts` (AE-045). `findings.py` reads a
  `suspicious` or a `level`/`severity` column, and six `alert_` tables carry
  neither (`alert_rmm`, `alert_lolbas`, `alert_suspicious_tools`,
  `alert_suspicious_commands`, `alert_remote_access_domains`, `alert_mem_yara`):
  report.txt lists them among the tables it does not cover and `findings.csv`
  has none of their rows, though every row of an `alert_` table is a finding.
  `v_alerts` already includes them as `flagged`. Decide: the report reads an
  `alert_` table with neither column whole, or those parsers write a `level`.
- 2026-11-13: done in v0.7.201: every row of an alert_ table with neither column is `flagged`.

### Code review of 2026-11-12 (AE-100 to AE-110)

Asked by the user: is the code of the main processes correct, and where can it
be faster or cleaner. Two fresh-context reviewers read custody/extraction and
CLI/reporting; the scheduler, the runner and the consolidation were read and
measured in the session. Every entry was reproduced on synthetic files or traced
in the code; none is fixed. Order: custody and evidence first.

### AE-100 · hecha · A custody record that cannot be indexed is overwritten
- 2026-11-12: `hashing.generate_traces` opens `traces.txt` and `traces.csv` for
  append only when the csv index gave rows (`append=bool(known)`). An index that
  cannot be read -- re-saved by a spreadsheet with another separator or a BOM,
  deleted, locked -- makes both files start again and the earlier deliveries are
  gone. Decide append from the files existing; with a record and no usable index,
  stop loudly or append a section that says so.
- 2026-11-13: done in v0.7.201 (CustodyError, exit 1; the index opened before the record is written).

### AE-101 · hecha · The extractor writes into, and clears, a destination it did not create
- 2026-11-12: three shapes of one fault, a destination this engine does not own.
  - A folder already at the destination name, unmarked and never parsed, is
    extracted into; when the native reader fails, the 7-Zip retry clears it,
    files of the analyst included (phase 0 had just recorded them).
  - A destination name that is a FILE (`x.log` beside `x.log.zip`) raises out of
    `_extract_one`: the run aborts, the pool is not shut down.
  - Two archives folding to one destination (`logs.zip`, `logs.tar`) are
    submitted together on a first run and come out spliced, both `ok`.
- Fix: clear only what the engine created (AE-103's note); every exception of
  one archive is that archive's failed result; group a level by destination
  before submitting.
- 2026-11-13: done in v0.7.201 (phase 1 and 1c group by destination).

### AE-102 · hecha · A 7-Zip that was killed, or waits for a password, leaves a `warnings` marker
- 2026-11-12: exit code 1 is read as "read to the end, with complaints", and a
  killed process exits 1: Ctrl+C during a 7-Zip extraction marks a half tree
  `warnings`, and no later run names it. 7-Zip also inherits stdin with no
  timeout, so a password-protected archive waits for a password nobody is asked
  for. Fix: `stdin=DEVNULL` in `procs.run`; cancellation reported by `procs.run`
  and never followed by a marker; code 1 with no detail is `partial`.
- 2026-11-13: done in v0.7.201 (procs.Cancelled, also for Volatility's own launcher).

### AE-103 · hecha · Nothing on disk says an extraction is in progress
- 2026-11-12: a process killed mid-extraction leaves a tree with no marker and
  no note; the next phase 0 hashes its files as originals (the v0.7.49 defect by
  another door). An empty marker reads as `ok`, a cut one as not partial, and a
  marker that could not be written is logged at debug. Fix: write the failed
  note as "in progress" before the first member and remove it on success; marker
  through a temp file and `os.replace`; an empty or unknown status is `partial`.
- 2026-11-13: done in v0.7.201.

### AE-104 · hecha · An original that cannot be hashed aborts phase 0 or is left out in silence
- 2026-11-12: a locked file raises out of `generate_traces` with nothing written
  for the files that did hash; a directory that cannot be listed is skipped by
  `os.walk` without a line. Fix: a `NOT HASHED: <reason>` row per file, `onerror`
  on the walk, both into the run's verdict.
- 2026-11-13: done in v0.7.201 (schema 5, `not_hashed`).

### AE-105 · hecha · An EVTX drop deletes a log it never staged
- 2026-11-12: `detector.prepare_evtx_drops` removes the dropped file when a file
  of the same name and SIZE is already staged, and event logs grow in fixed
  chunks, so a second export of one channel often matches. Remove the source only
  when this call staged it or both are one inode; otherwise warn, leave it.
- 2026-11-13: done in v0.7.201 (same inode or the same bytes).

### AE-106 · hecha · Extraction guards that hold on one path only
- 2026-11-12:
  - The zip-bomb refusal is caught by the generic retry and 7-Zip extracts the
    archive in full; a tar has no bound at all. A dedicated exception that is not
    retried, bytes written counted against a total and the free space; decide
    whether the ratio fails or warns.
  - A file whose name folds onto a directory fails the whole acquisition instead
    of being dropped and reported: claim directories too.
  - A second run opens containers inside trees a first run extracted (the drop
    walk does not stop at the marker), so two runs parse different trees.
- 2026-11-13: done in v0.7.201; the ratio alone is a warning. Left: the 7-Zip BINARY fallback has no size bound but the disk (it writes the members itself).

### AE-107 · hecha · A run that dies leaves the previous verdict on disk
- 2026-11-12: `run-summary.json` is written last and never invalidated: after an
  abort (a dead worker, a phase-0 error, Ctrl+C) it still says what the run
  before said, and `aeng mcp` reports it beside the new exit code. A consolidation
  worker that dies is not handled at all (no reports, no summary, pool left up).
  Fix: an `incomplete` stub at the start of `cmd_run`; every exit path logs the
  exception and writes a summary naming the phase; a pool failure becomes broken
  units and the run goes on to its summary. In the scheduler, `fut.result()` of a
  task that raised becomes that task's error, and a dead parse worker costs the
  tasks in flight, not the run.
- 2026-11-13: done in v0.7.201, except one part: a dead parse worker (BrokenProcessPool) still ends phase 3; the stub names it.

### AE-108 · hecha · Outcomes that never reach the verdict
- 2026-11-13: one more (AE-105 review): a second export of an EVTX log already
  staged is left in the drop, unparsed, said only as a warning.
- 2026-11-12: a lateral graph that could not be written (the csv open
  elsewhere), a memory image detection did not reach, `sweep --csv` that could
  not write its file, and a manifest dropped for bad YAML, a failed validation or
  a duplicate id (its parser then runs on no machine): each is one log line and
  the run ends `complete`. Each becomes an input of the status.
- 2026-11-13: done in v0.7.202 (core/gaps.py, `not_covered`, schema 6).

### AE-109 · hecha · Configuration: unchecked, and read from the working directory
- 2026-11-12:
  - The working directory is trusted for `parsers/`, `profiles/` and
    `config.yaml`, and it can be the case folder; a manifest's `command` is run
    as written. Ignore it when it is the case root or inside it, and say so.
  - No validation: a `-c` file that does not exist, an unknown or mistyped key
    and a mistyped boolean all keep the default in silence; an empty or
    non-numeric value is a raw traceback; `extract_depth` 0 is accepted. A strict
    pydantic model, as the manifests have.
  - `max_workers` above 61 ends phase 3 on Windows (`ProcessPoolExecutor`
    refuses it; the ceiling is 64 and `aeng setup` writes the CPU count).
  - The config is read before logging starts, so its warnings are not in
    `aeng-run.log`, which also omits half the settings; `lateral` logs none.
- 2026-11-13: done in v0.7.202, without pydantic: checked by hand in config.load_config (ConfigError, exit 1).

### AE-110 · hecha · A shadow copy is any folder whose name starts with VSS
- 2026-11-12: an acquisition folder named that way is pruned and never
  detected; with two volumes each snapshot is attached to both. Match `VSS<n>`
  beside a detected Windows volume only (`core/memory.py` has the same test).
- 2026-11-13: done in v0.7.202 (detector.snapshot_dirs, shared with memory).

### Detection and triage

### AE-010 · aplazada · Known-benign publisher allowlist
- 2026-11-05: security agents, remote-support clients and vendor updaters trip the
  service and path rules everywhere. Key on Amcache publisher + install path +
  ImagePath; downgrade with the reason, never drop the row.

### AE-011 · aplazada · Linux package integrity rules and verification count
- 2026-11-05: judge `art_packages` verification rows (a PAM module under
  `security/` failing its checksum; one hash in both 32- and 64-bit library
  paths), and report the verified-file count beside any "clean" verdict.

### AE-012 · aplazada · BITS download URLs on the front page
- 2026-11-05: unflagged `art_bits_jobs` URLs and `art_evtx_bits` are never
  summarised; they belong beside the browser downloads.

### AE-013 · aplazada · Remaining awesome-lists catalogues
- 2026-11-05: double extensions, Hijacklibs against MFT DLL paths, suspicious
  ports, hostnames, DynDNS and TLDs. User-agent and DoH lists only as an opt-in.

### AE-016 · aplazada · cmd_hunt reads Security 4688 command lines
- 2026-11-05: still excluded (user instruction 2026-10-11); revisit if asked.

### AE-017 · aplazada · Linux memory findings
- 2026-11-05: no alert_mem equivalent for Linux images (malfind, modxview,
  hooked syscalls, ptrace, bash history).

### AE-018 · aplazada · Sudoers flags never reviewed for false positives
- 2026-11-05: five flags on one host were not reviewed.

### AE-019 · aplazada · Last run for anacron and periodic scripts
- 2026-11-05: `art_tasks` last-run matches exact crontab commands only.

### AE-027 · en_curso · Adapt SigmaHQ's Windows rules to the engine's tables
- 2026-11-08: fork github.com/MarcBernaldo/sigma, branch `aeng`, read by alert_win_sigma
  (v0.7.194). Method, tools and phases: sigma-fork skill. Not adaptable, noisy or
  duplicate -> listed in `aeng/not-adaptable.txt`; alert_win_sigma and alert_web
  skip every rule listed there (alert_mem_sigma does not, v0.7.207).
- 2026-11-08 done:
  - Phase 2: 19 file rules adapted, 67 not adaptable.
  - Phase 3:
    - v0.7.195 reads every hive value, less a clean-install baseline.
    - 30 registry rules adapted.
    - 23 rules not run: they fire on a clean Windows or on every host.
  - Phase 4: v0.7.196 names netstat connections from the live DNS cache.
  - Phase 5, first part: v0.7.197 runs the process rules over the saved command lines
    (PowerShell history, tasks, services).
  - Duplicates: 23 rules only repeat alert_rmm, alert_suspicious_tools or
    alert_remote_access_domains, so they are not run. The check against every
    other alert table on the real case (hayabusa, web, defender...) left nothing
    else repeated. One custom rule was retired from artifact-engine-sigma for the
    same reason.
  - Real case end to end, 4 hosts: 656 s. alert_win_sigma is the slowest task
    (max 361 s, of which the MFT pass is most); it was already 382 s on v0.7.190.
  - 118 lines in not-adaptable.txt.
- 2026-11-10 done:
  - Museum overlap (21 readable volumes): no rule repeats another alert; the
    only partial one (Public folder binaries, 4 of 16 in alert_exfil_commands) adds
    the rest.
  - Phase 5 variants: one, Sysnative (`*_image_only.yml`, `related: derived`, only
    rows with no command line). The other candidates lose their meaning with the
    command line, or match drivers, DLLs, AppX and 8.3 installer paths.
  - Registry rules with Image in a selection: the hidden SAM user adapted, 6 listed.
  - File rules over VanillaWindowsReference: EVTX in SystemTemp filtered.
  - Web through the fork (v0.7.198); one rule listed as a `scanner_ua` duplicate.
  - v0.7.198 also reads Windows 7 prefetch paths (`\DEVICE\HARDDISKVOLUMEn`) with
    their drive: "System File Execution Location Anomaly" fired on 5 museum hosts.
  - Seen on the museum, not changed: a collector writing its output to the same
    disk (a temp folder on C:) makes EVTX/hive copies fire; XP profile paths (`Documents
    and Settings`) trip the hive-staging rule.
- 2026-11-19 done, phase 5 closed (v0.7.207):
  - Process rules measured as they run (4 real hosts, 35 museum volumes, counts
    only). The ones firing on most real hosts were Windows programs read from
    Amcache/ShimCache, which say a file was there, not that it ran. A program a
    clean System32/SysWOW64 ships is no longer a process from those two
    (`aeng/system32_names.txt`); prefetch keeps it. Real hosts, of 4: Hostname
    3 -> 0, Local Accounts Discovery 2 -> 0, WinRM session host 2 -> 0, Systeminfo
    4 -> 3 (the copies outside System32). Museum: QuickAssist 3 -> 0.
  - Still firing on 3 of 4 real hosts and never on a clean build, so kept:
    Suspicious Folder (`\Users\Default\`), Systeminfo outside System32.
  - alert_mem_sigma reads the fork's process_creation (1198 rules) instead of the
    2026-10-10 snapshot (1184), without the not-adaptable list (disk duplicates).
    No local memory image fires a rule with either copy.
- 2026-11-11: proposed in the project review, and agreed by the user with the
  rest of it: the Linux phase waits for AE-045 to AE-048.
- 2026-11-19 done, Linux phase (v0.7.208):
  - alert_log_sigma reads the fork's rules/linux (211 rules, assets/sigma_disk_linux)
    instead of the 2026-06-29 snapshot (210).
  - The 8 file_event rules run over the bodyfile and the 5 network_connection
    rules over the live response's sockets; none of the 13 could match before.
  - 4 UAC hosts, counts only: the three that ask only that a file be there
    (sudoers, cron files, profile.d scripts) fired on 4 of 4, 8-671 files each,
    the first one a distribution's own: listed as state noise, with wget-to-tmp
    (needs Image) and the 3 tunnel/mining domain rules (need DestinationHostname).
    No other file or network rule fires on these hosts.
  - The process rules firing on 4 of 4 (accounts and network discovery, edits
    to sensitive files) come from shell histories, which a clean install does not
    have: kept.
  - Found on the way: none of the 15 Windows port rules ever matched (ports were
    text); fixed, no local host has such a connection.
- Not measured: the 53 auditd rules (no measured host logs EXECVE or syscalls
  for them) and the builtin syslog rules beyond what fired. Next: none planned;
  re-measure when a host with auditd rules or a new UAC case arrives.
- 2026-11-21 (v0.7.209): the fields the Windows rules miss, from sources the
  disk already has. Amcache's version resource (48 process rules: OriginalFileName,
  Description, Product, Company, FileVersion), RunMRU, autostart command values
  and automatic jump lists as processes, the command line on connections (3
  network rules); 1452 -> 1503 of 1668 Windows rules can match. Real
  hosts 23 -> 24 rules (RDP via mstsc from jump lists, 2 of 4); museum 35 -> 39.
  Measured, not added (no match or a repeat): LNK arguments (Windows' own
  shortcuts fired), ps_script over the console history (repeats the process
  rule), create_stream_hash over MFT ADS, driver_load over Amcache drivers,
  image_load / pipe_created over memory dlllist / handles (7 images, 0). What
  still cannot fire on disk (32 process, 9 registry, 2 network): IntegrityLevel,
  CurrentDirectory, a registry writer's Image -- no artifact stores them.

### AE-122 · aplazada · Own rules for what Hayabusa misses in public attack samples
- 2026-11-20: Hayabusa 4.4.0 with the engine's flags over the public
  evtx-attack-samples set (278 files): 204 with a specific detection, 28 with
  only generic ones, 46 with none. Five misses stand out: a renamed regsvr32, a
  reverse shell posing as svchost, SpoolFool, the perfmon UAC bypass and a
  renamed PsExec service. Write own Sigma rules for them (custom_sigma or the
  rule cycle). Set aside by the user until later.

### AE-043 · pendiente · Keep or drop the local LLM in the Sigma adaptation
- 2026-11-08: measured (local-llm/sigma-triage/README.md).
  - Phase 2: the models scored 46-79% on 86 rules labelled by hand, while always
    answering "not adaptable" already scores 78%.
  - Phase 5: 57-77% of their "adapt" votes fire on a clean Windows.
  - The deterministic measurements decided every rule.
  - Proposal:
    - drop it as a judge;
    - try it once for a narrow, checkable job: drafting the `# aeng:` comment
      and the variant from a rule already chosen, with the measurements in the
      prompt;
    - if that does not save review time either, drop it entirely.

### Analyst workflow

From the 2026-11-11 review of the project: the engine finds things, the analyst's
way into a case is the weak side. The user works in the `.db` with a SQLite
browser; the `.xlsx` is hardly used.

### AE-127 · pendiente · DFIR-IRIS: judge it, then connect the engine
- 2026-11-22: user: keep `use_iris`, `iris_url` and `iris_token` in the local config
  (IRIS left the code; today the three keys print an "unknown setting" note on every
  command) and make the engine able to connect to IRIS, after judging whether it adds
  anything.
- Judge first: what would go up (hosts as assets, alert_ rows as timeline events or
  IOCs, phase-0 hashes as evidence), what IRIS gives over the machine `.db` and
  report.txt (with case.db gone, AE-131, it would be the one place that sees every
  host), the volume per host, a re-run updating instead of duplicating, and that case data then
  leaves the machine for the configured server (token only in the gitignored config,
  TLS verified).
- Then: the keys into `config._KEYS`, a step after the run or its own command, tests
  against a fake server.

### AE-045 · hecha · Indexes and views in the machine `.db`
- 2026-11-11: the `.db` has no index and no view. Measure first (rows per table,
  size, build time on a real case), then: an index on the time column of the big
  tables, and a few views a SQLite browser shows as tables (every alert of the
  host in one, logons with the type spelled out). An index does not speed up a
  "contains" filter; say so in the docs.
- 2026-11-11 measured on copies of four real `.db` (1.4 to 12.6 GB): an index
  costs about 1 s and 27 MB per million rows; by hour, by exact value and
  "newest 100" went from 1.5-6 s to none; "contains" 2 to 5 times faster.
- 2026-11-11 built, not committed (the v0.7.198 release is still uncommitted on
  `dev/web-sigma-fork`; this is the next version): `core/dbnav.py`, called at the
  end of both builds; config `db_indexes`; views `v_alerts` and `v_logons`;
  README "Working in the `.db`". The four `.db` grew 20-29% and took 10-77 s
  more; both views answer in hundredths of a second. 21 tests, each proven by
  undoing its guarantee. Left: a full run over the real cases (AE-075, with the
  user), then the release.
- 2026-11-12: the five findings of the correctness review are fixed, each with
  its test (28 guarantees proven by undoing them); the suite passes on 3.13
  (1756). Still not run on 3.10: uv's interpreter loses its python.exe on this
  host after every reinstall.
- 2026-11-13: released in v0.7.199 after a run over the 4 real cases (every engine
  `.db` has the views; the 2 parser errors are art_mem_info on two old lab memory
  images Volatility cannot read, not this change). scripts/check.py (AE-058) in
  the same release.
- Ideas kept out of this cut: a table of what each table is (name, rows,
  description from the manifest) readable in the browser; the MCP `list_tables`
  naming the views.

### AE-046 · hecha · One timeline per machine
- 2026-11-11: only logons and web requests have one. A `timeline` table of
  time, source table, rowid and a short summary over the small sources (alerts,
  execution, logons, persistence, service and task installs, downloads). The MFT,
  the USN and the full EVTX channels stay out: the timeline points at an hour and
  the indexes of AE-045 take it from there.

### AE-047 · hecha · One database of every host's alerts
- 2026-11-11: one `.db` per machine cannot be joined across hosts and `sweep`
  only searches values. A case-level database holding the `alert_` tables (and
  the timeline of AE-046) with a `host` column.
- 2026-11-22: removed by the user's decision (AE-131).

### AE-048 · hecha · A way into the case: findings per host
- 2026-11-11: `run-summary` counts parsers, not findings, so nothing says which
  of many hosts to open first. Findings per host and level in the summary, and a
  self-contained HTML page for the case like the lateral and web ones.
- 2026-11-22: case.html and the summary's block removed with case.db, which they
  were read from (AE-131, user's decision).

### AE-049 · hecha · `emit_xlsx` off by default
- 2026-11-13: AE-046 to AE-049 released in v0.7.200. AE-046 is a view
  (`v_timeline`), not a table: nothing stored, and case.db (AE-047) copies it.
  case.db and case.html each had a fresh-context correctness review; the eight
  findings are fixed, each with a test proven by undoing it.
- 2026-11-11: the `.xlsx` pass dominates consolidation and the user does not
  open it. Default to `false`; say in the README how to turn it on.

### Engine and performance (measure first)

### AE-129 · hecha · What consolidation costs
- 2026-11-22: one real case: consolidation 457 s against 270 s of parsing; its
  largest `.db` 15.9 GB and 37.8 M rows. A unit is rebuilt whole when one input
  changes, and a rebuild hashes every input twice (`unit_cache_state`, then
  `_write_marker`). On 1 M synthetic rows: today's loader (pandas inference +
  `to_sql`) 6.4 s, `csv.reader` + `executemany` as text 3.6 s.
- Options: (a) that loader, with the declared types of AE-125 and the fidelity of
  AE-123; (b) rebuild only the tables whose input changed (the marker already keeps
  each input's digest); (c) hash once. `emit_db: false` already turns it off, and
  with it `sweep`, the MCP server, report.txt's Findings and the views. Proposed:
  keep it and do (a), (b), (c), measuring each on a real case.
- 2026-11-22: user: the machine `.db` stays and is optimised as proposed, next; the
  case-level case.db goes now (AE-131).
- 2026-11-30: v0.7.213 did (a) with AE-123 -- speed level with pandas, the gain
  being fidelity -- and (c). Measured: hashing a unit's inputs is ~1.6 GiB/s
  (7 s on the largest local unit), loading is the cost (489 s for an 11.5 GiB
  unit, single-threaded: the csv parse is the floor). Left: (b) rebuild only
  the tables whose input changed (re-runs after one parser changed), and
  loading a unit's tables in parallel (estimated 489 s -> ~300 s on that
  unit; less where units already run side by side). Asked of the user.
- 2026-11-30: user: booleans stay as written (True/False); do both (b) and the
  parallel load.
- 2026-12-01: done in v0.7.215: the parallel load (195 s -> 118 s, 418 s -> 292 s)
  and the incremental rebuild (104 s -> 2 s for one small changed input).

### AE-111 · hecha · The scheduler hashes the rule sets once per task, in the parent
- 2026-11-12 measured (30 synthetic machines with nothing to parse, the real
  parser set): the parse phase takes 32.6 s, 29.4 s of it in 2,100 calls of
  `asset_state.digest` -- one per cached task before dispatch and one per task in
  `_pump`, which is the loop that hands work to the pools. The largest set is
  4,436 files (0.8 s warm, 8 s cold). Kept per parser for the pass: 9.1 s.
  The rest is tasks dispatched only to answer "artifact missing": the `requires`
  test for 1,830 of them takes 0.07 s in the parent. Do both; the second replaces
  AE-033.
- 2026-11-14: done in v0.7.203 (asset_state memo per pass; requires answered in the parent).

### AE-112 · hecha · Phase durations in run-summary.json
- 2026-11-12: the summary has the wall time and the slowest parsers, not how
  long hashing, extraction, parsing, consolidation and the graph took: what
  consolidation costs on a real case cannot be read from anything a run leaves.
- 2026-11-14: done in v0.7.203 (`phase_seconds`, schema 6 kept: a key added).

### AE-113 · hecha · Per-member overhead in extraction
- 2026-11-12 measured by the reviewer: a `mkdir` per member (about 77 s per
  million), a collision key built a character at a time (9.3 us against 0.6),
  `tarfile` keeping every member's record (about 460 MiB per million, per
  worker), and `is_container` calling `stat` before it looks at the suffix.
- 2026-11-14: done in v0.7.203 (all four; tar peak memory 62 -> 24 MiB per 100,000 members).

### AE-114 · hecha · Serial and doubled work around the pools
- 2026-11-12: the per-unit report loop runs in the parent one unit after another
  and each opens its `.db` (1.8 s for one synthetic 627 MiB database); the two
  parse pools together reach twice `max_workers` (20 + 20 on 20 cores) while
  hayabusa and EvtxECmd use several threads each. Measure before changing; the
  second belongs with AE-032.
- Judged, not worth it: loading the CSVs without pandas is 1.4 times faster
  (5.0 s against 3.5 s for 142 MB) and loses the type inference.
- 2026-11-14: judged in v0.7.203, no change: the report's reads of 12 real unit databases (5 MiB to 15 GiB) take 0.8 s in all, serially; the 1.8 s was one synthetic database. The two pools stay with AE-032.

### AE-044 · hecha · alert_win_sigma's MFT pass
- 2026-11-08: the slowest task of a real 4-host run (max 361 s of 656 s wall), and on
  the critical path after the MFT parse. Measure which file rules cost the most
  over the MFT/USN before changing anything.
- 2026-11-14: done in v0.7.204: the shared gate let in 25% of a 1.7 GiB $MFT for 4 broad rules and 96 narrow ones read it all; split into broad/narrow buckets, 281 s -> 148 s. Left: 4 ungated rules read every row (29 s, homoglyph 15 s: non-ASCII literals) and reading the CSVs (73 s).

### AE-031 · aplazada · Overlap consolidation with the remaining parse tasks
- 2026-11-05: start a machine's consolidation when its tasks finish.

### AE-032 · aplazada · Longest-first scheduling and per-tool caps
- 2026-11-05: dispatch long parsers first, semaphores for heavy tools, a
  slowest-pairs report.

### AE-033 · hecha · Cache artifact-missing skips under the fingerprint
- 2026-11-05: skipped tasks re-dispatch every run (not missing-tool skips).
- 2026-11-12: measured and given a simpler fix in AE-111.
- 2026-11-14: done by AE-111 in v0.7.203.

### AE-034 · aplazada · MFT.csv memory during parallel consolidation
- 2026-11-05: pandas reads the whole file; not seen since v0.7.115.

### AE-035 · aplazada · Web case hot spots
- 2026-11-05: web_access gzip-bound, web_metrics post-step, consolidation time.

### AE-036 · aplazada · Console for many-machine runs
- 2026-11-05: per-machine parse lines, blank screen after parsing, duplicate
  summary, counters.

### AE-037 · aplazada · Pin the downloaded tools' hashes
- 2026-11-05: EZ tools and SIDR, once known.

### AE-038 · aplazada · Port `aeng mcp` to mcp 2
- 2026-11-05: 2.x renamed `FastMCP`; the extra is capped `<2` and Dependabot
  ignores the major until the port is done.

### AE-039 · aplazada · Batch rename of Linux handler modules to current names
- 2026-11-05: renaming changes fingerprints; do it together with another
  re-parse.

### AE-040 · aplazada · Hayabusa extract-base64 panics on a corrupt EVTX
- 2026-11-05: an upstream panic makes one parser error on every run; decide
  warning vs. upstream report.

### AE-041 · aplazada · Default settle time for archives still being sealed
- 2026-11-05: with settle 0, an archive is opened before its seal lands.

### AE-042 · aplazada · Linux Volatility plugins failing upstream
- 2026-11-05: linux.elfs and linux.malfind fail inside Volatility on two images;
  reported, no fix.

### AE-117 · descartada · A handler skip is re-run on every run
- 2026-11-18: a skip writes no marker, so it is dispatched again each run. A
  memory case: 113 of 441 tasks, every run, with the other 328 cached. Measure
  what they cost (a Volatility start each?) before deciding to cache them under
  the fingerprint and asset digest, as AE-033 proposed.
- 2026-12-07 measured: over every local run.json, 373 handler skips cost 196 s of
  worker CPU in all ("artifact missing" costs nothing since AE-111). A cached
  re-run of the memory case takes 11.6 s, 9.4 s of it parsing; its 111 skips
  are ~71 s of CPU across the pools, ~8 s of wall, almost all Volatility
  plugins started only to say the Windows build is unsupported. Disk cases:
  under 1 s. Caching them means editing `runner` (a full re-parse) and telling
  an evidence skip from an environment one (tool missing, Volatility version,
  symbols): one cached wrongly is a silent gap until `--force`. User: dropped.
  Kept for the next edit of `lin_yara`: `run` compiles every rule (~4.5 s)
  before it looks for a folder to scan; check the targets first (it re-runs
  the YARA parsers that import it, so not alone).

### AE-118 · hecha · A timeout's tree survives when a descendant is being created
- 2026-11-18: `tests/test_memory.py::test_a_timeout_ends_the_process_a_launcher_started`
  failed twice under the full 3.10 suite (a venv launcher), passes alone: the
  scratch file is still open after the timeout. `procs.tree` refuses a child born
  in its parent's tick (a reused PID looks the same), and a venv launcher starts
  the real interpreter that fast, so its whole tree is left to run. Confirm, then
  decide how to tell that child from a PID reuse.
- 2026-11-18: not the tick: creation times are not rounded to it (a launcher's
  child measured ~14 ms after it). Under load (CPU saturated) 6 of 50 timeouts
  left the scratch file open: the interpreter was creating the next launcher as
  the one snapshot was taken. Done in v0.7.206: snapshots repeat until one shows
  nobody new (at most 8), searching from each terminated process too, and once more after
  the launcher is killed (`procs.end_rounds`); 0 of 120 under the same load.
  Two dead ends, kept so they are not tried again: ending the launcher first
  takes its interpreter with it (its job) and orphans what that one started, and
  suspending the tree while reading it got the test process frozen by the
  antivirus.

### AE-119 · aplazada · A scratch file the antivirus is reading cannot be removed
- 2026-11-18: right after a tool is ended, the antivirus can hold its output file
  open for a moment (sharing violation, gone after ~200 ms on a loaded host).
  `mem_volatility.run_plugin`'s timeout path then raises `PermissionError`
  instead of its own message, and leaves the `.part` behind. A short retry on
  that error, as the test now does, is likely enough.

### AE-120 · aplazada · The 3.10 suite freezes in test_yara_forge on this host
- 2026-11-18: Kaspersky suspends the uv 3.10 interpreter (every thread) during
  `tests/test_yara_forge.py` when it runs after the rest of the suite; `main`
  freezes too, the file alone passes, 3.13 is never touched. It did not happen
  earlier the same day. Without that file every test passed (1,879) and the
  process then stayed at 100% without exiting. Run 3.10 with
  `--ignore=tests/test_yara_forge.py` plus
  that file alone until the cause (an exclusion is the user's to set) is found.
- 2026-11-20: AE-119 and AE-120 set aside by the user for now.

### Repository and process

### AE-115 · hecha · Functions too long to test, and one verdict expression
- 2026-11-12: `scheduler.run_all` (348 lines, complexity 52), `report.
  build_run_summary` (268, with the status decided inline), `consolidate.build`
  and `_build_merged` (two copies of one structure). Cut the verdict into a pure
  function first: it is where AE-107 and AE-108 land. Also: the run statuses are
  bare strings in 68 places (`Literal`), the summary is an untyped dict built in
  three places (`TypedDict`), `_q` exists four times and `_file_digest` twice.
- 2026-11-18: the verdict cut out in v0.7.205 (`report.run_status`). `_q` is five
  identical copies, one in `consolidate`: deduplicating it rebuilds every unit, so
  it goes with the `consolidate.build`/`_build_merged` split. The two
  `_file_digest` are not copies (SHA-1 with `-` against SHA-256 with
  `unreadable`), and unifying them changes every fingerprint: not worth it.
- 2026-12-02: done in v0.7.218: `run_all` -> `_Pass` / `_Dispatch` / `_Heartbeat`;
  `build_run_summary` -> `_tally` / `_summary_text` / `_write_summary` (the .txt
  read off the dict); `_open_outputs` / `_close_outputs` shared by `build` and
  `_build_merged`; `sqlite_ro.ident` for the five `_q`. Same `.db` on the real
  cases, table by table. Left to AE-116, where a type checker reads them: the
  statuses as a `Literal` (in `runner`, every handler's closure: a full
  re-parse) and the summary as a `TypedDict`.

### AE-116 · pendiente · A type checker and wider lint in CI
- 2026-11-12: no mypy or pyright; 84% of `core` and 60% of `handlers` functions
  are fully annotated. Ruff runs its default set: the families that find bugs
  (`B`, `PERF`, `SIM`, `RUF`) report a few hundred lines, to be taken one family
  at a time. `tests/test_parsing.py` is 5,720 lines and 237 tests in one file.

### AE-054 · aplazada · SECURITY.md, CONTRIBUTING.md, package metadata
- 2026-11-05: rules live only in the gitignored CLAUDE.md; pyproject description
  still says KAPE/UAC only, no URLs or keywords.

### AE-055 · aplazada · web_metrics CSV export named after a removed table
- 2026-11-05: still `web_ip_stats`.

### AE-058 · hecha · A local process for developing and testing the tool
- 2026-11-11: asked by the user in the review session, scope still to be agreed.
  Today: pytest + ruff by hand, the hooks at commit, the py310-venv and
  verify-real-cases skills, CI after the push. Candidates: one command that runs
  what CI runs (ruff, pytest on 3.13 and 3.10, the atlas check) before a push; a
  synthetic case built by a script so the whole pipeline runs end to end with no
  real evidence; the procedure written down in CONTRIBUTING.md.
- 2026-11-13: `scripts/check.py` and the CONTRIBUTING procedure, in v0.7.199.
- 2026-12-07: done in v0.7.220: `tests/synthetic_case.py` (a UAC archive and a
  KAPE folder, invented) and `tests/test_end_to_end.py`, which runs `aeng run`
  over it twice with an empty `tools_dir` and only the git-tracked assets, as CI
  has them (~10 s). Each of its six guarantees proven by undoing it (hash, a Linux
  flag, a Windows flag, `brute_success`, the `.done` marker; a parser error by the
  first draft, below).
- 2026-12-07: on 3.10 the test failed 3 runs in 6: handlers walking the machine
  folder with `rglob` (`find_table`, `live_response`, the web drop fallback,
  `win_timeline`, `win_usn`, `mem_findings._read`) entered `CSVs/.work_*`
  folders other parsers were removing. They go through `_tables.walk_files`
  (`os.walk`) or, for `live_response`, an `os.walk` of its own that also skips
  `[root]`; proven by undoing each caller on 3.10 and 3.13; 10 of 10 after.
  Left: `core/memory.py` and `memory_os.py` `rglob` over CSVs/ after the parse
  phase (not concurrent, unconfirmed).

### AE-136 · hecha · A missing tool with nothing to read is an error
- 2026-12-07: found by AE-058's first draft. A command parser whose binary is
  absent ends in `error` (`runner._run_command`), and its `requires` is often a
  folder every machine has: a KAPE collection with a `Users` folder and no EZ
  tools gets 4 errors (RECmd UserAssist/RunMRU, LECmd, JLECmd) even with no
  NTUSER.DAT, `.lnk` or Jump List in it. The handler parsers skip instead
  (`HandlerSkip`: YARA, Volatility, Hayabusa...). Decide with the user: an error
  only when the tool's own input is present, or a missing tool always a skip.
- 2026-12-08: user: the first (an error only when there is something to read). Done
  in v0.7.221.
  - The six parsers that require a broad folder (LNK, Jump Lists, RECmd
    UserAssist/RunMRU, Prefetch, Recycle Bin) list their tool's files in
    `core/toolinputs.py`.
  - The scheduler skips them in the parent when the tool is missing and none of
    those files exists.
  - The other 27 require their exact input file and keep the error.
  - Nothing is re-parsed: `models` and `runner` are untouched.
  - Review: `Path.glob` passes over a folder it may not list, so a profile with
    its image's permissions read as empty and its `.lnk` became a skip. The
    search walks itself (`toolinputs.holds_input`); an unlistable folder
    leaves the task to the worker's error.
  - Left, for the user: the opposite case. A handler parser skips when its tool or
    library is missing even with its input present (Hindsight with browser
    profiles, YARA, Volatility, RECmd's registry activity), so the run can end
    complete with that evidence unread. Now AE-138.

### AE-138 · hecha · A handler with evidence and no tool is an error
- 2026-12-08: user: option A, the same rule as AE-136 for the handler parsers.
  Done in v0.7.222.
  - Each handler looks for its evidence first and raises `HandlerSkip` without it;
    with it, a missing tool is an ordinary exception, an error: YARA (yara-python,
    rules), Volatility (Windows and Linux images), Hayabusa (EVTX), RECmd registry
    activity (user hives, SOFTWARE), Hindsight (a `History` or `places.sqlite`
    under a user's AppData, ten folders deep; a folder it cannot list counts).
  - YARA compiled its rules before looking for targets; now after.
  - Re-parsed: those handlers' parsers only (`runner` and `models` untouched).
- 2026-12-08: user, in passing: the native browser parser duplicates Hindsight;
  keep it in the repo, do not run it. Done in v0.7.222: `art_browser.yaml` moved to
  `data/disabled_parsers/` (not loaded) and listed in `retired_parsers.yaml`, so
  its two tables leave parsed cases. `alert_remote_access_domains` and the
  timeline's downloads read `art_browser_hindsight` (`type` `url` / `download`).
  Without hindsight.exe browser history is now an error, no longer read natively.

### AE-139 · hecha · UAC 3.4+ process, route and ip6tables listings
- 2026-12-30: issue 10, by the user. UAC 3.4.0 renamed two `ps` listings and put
  the user first; 3.5.0 replaced `ip route show` by `table all` and moved ip6tables
  to its own files (not in the issue; found comparing the artifacts of 3.3.0 and
  3.5.0 with every file name the handlers read: nothing else changed). Done in
  v0.7.223.
  - `handlers/_uacps.py` reads both forms, told apart by file, never by line: a
    numeric user would read as a PID.
  - Checked against real `ps` and `ip route` output from WSL, and with synthetic
    files. Left: a whole collection by UAC 3.5; no local case has one.

### AE-137 · pendiente · Local additions to the detection lists in their own files
- 2026-12-08: asked by the user (yes to the proposal). Editing `web_suspicious.txt`,
  `suspicious_tools.txt`, `rmm_tools.yaml` or `lolbas.yaml` is a change to the
  clone, so `aeng update` leaves the engine alone until it is stashed. Each list
  reads a gitignored `<name>.local.<ext>` beside it as well, which updates never
  touch, as `security_processes.local.txt` already does. Mind the asset digest:
  editing a local file must re-run the parsers that read it.

### AE-140 · hecha · Known malware, C2 and malicious URLs from abuse.ch
- 2027-01-01: asked by the user, after a review of public API lists: MalwareBazaar
  (hashes), ThreatFox (C2 addresses, domains, hashes) and URLhaus (URLs). Design
  proposed, not yet agreed:
  - One optional `abusech_key` in config.local.yaml, for the three. No key: nothing
    is downloaded and the parser is skipped. The key goes in the download URL: never
    log that URL.
  - `aeng update` downloads the whole lists into one local index under the assets
    (gitignored). Matching is offline: no case value leaves the machine.
  - One table, `alert_threat_intel`, one row per indicator and source: level,
    indicator, type, source, malware, the list's own dates, the case's first and last
    time, hits, path or process, and the tables it was seen in. Being an alert_ table
    it reaches report.txt, findings.csv and the timeline like the others.
  - A hash match is high. An address match is lower, and lower still when the list's
    dates and the case's are far apart: addresses change hands.
  - ThreatFox drops entries after 6 months, URLhaus keeps active ones or 90 days:
    merge each download into the index instead of replacing it, keeping the dates.
  - To check with a key before writing code: that the exports carry SHA1 (what
    Amcache records), their columns and size. Then count matches on the real cases.
  - Terms: free for non-profit use; commercial use may need a paid subscription. The
    lists are never committed or redistributed.
- 2027-01-01: done in v0.7.224 (core/threat_intel.py, handlers/_intel.py). User: no
  level of our own, the list's rating as it comes; and mind the EDR, so the index holds
  no listed value as text. Measured: 1.2 million samples, 84% named, 64% with a
  percentage, 8% with neither; ThreatFox rates everything (50-100). On 14 local
  machines, 3 hashes listed: one rated at 41%, two clean system files with no rating.
  The server allows 4 downloads of each file a day, which its pages do not say.
  Web clients and failed logins are left out (scanners).
  Every `aeng run` refreshes lists a day old, so no other command is needed.
  Left: ThreatFox over the local cases (its daily limit was reached while testing).

### AE-056 · hecha · Documentation for the person using the tool
- 2026-11-11: the README (916 lines) serves the user, the contributor and the
  design record at once. Wanted by the user: easier to reach and to follow.
  - README of about 150 lines: what it is, install, first run, where to go next.
  - `docs/GUIDE.md`: the run is over, what to open and in which order; a
    cookbook of SQL queries; the statuses (`cached`/`skipped`, `partial`/`damaged`)
    in one glossary; `sweep` and the MCP server as ways to investigate.
  - A reference page: configuration keys, outputs, exit codes.
  - `aeng run --help` with examples; `atlas.html` readable from GitHub (Pages).
  - Ask the user whether the guide is wanted in Spanish.
- 2026-11-30: user: in English; understandable, only what is needed to use the
  tool; drop text that adds nothing (e.g. statements that no real data is used).
- 2026-12-01: done in v0.7.215: README of 114 lines, `docs/GUIDE.md` (with the
  SQL queries and the glossary), `docs/THIRD_PARTY.md`. Left for later: a
  config reference beyond the guide's table, `aeng run --help` examples, and
  the atlas on GitHub Pages.

### AE-057 · hecha · ARCHITECTURE.md says how it works today
- 2026-11-11: 23,000 words, 138 version mentions, one table cell of 5,373
  characters. Move the history and the measurements to the CHANGELOG (or ADRs)
  and keep what a contributor needs; it is also what every session reads.
- 2026-12-02: done in v0.7.217: 17,400 words, one version mention (the summary
  schema's, which a test reads); history left to the commit messages, sections
  regrouped by phase and by shared piece.

### Waiting on the user

### AE-070 · bloqueada (usuario) · Close Dependabot PRs #7 and #8 on GitHub
### AE-071 · bloqueada (usuario) · Install and log in to `gh` here
- 2026-11-05: lets a session read failed CI logs.
### AE-072 · bloqueada (usuario) · GitHub settings: Dependabot alerts, secret scanning, CodeQL, main ruleset
### AE-073 · bloqueada (usuario) · Drop Chainsaw leftovers and obsolete tool folders under tools/
### AE-074 · bloqueada (usuario) · Delete scratch evidence copies on the Linux VM and WSL
- 2026-11-05: 14 copies, one about 50 GB; each deletion confirmed by the user.
### AE-075 · bloqueada (usuario) · Re-run all real cases with the user present
- 2026-11-05: a full re-parse is owed since v0.7.171; the KAPE case was re-run on
  v0.7.187 (0 errors).
### AE-076 · bloqueada (usuario) · Populate the YARA-Forge assets locally
- 2026-11-05: `aeng setup` / `aeng update`; host AV may need an exclusion.

### Waiting on evidence

### AE-090 · bloqueada (evidencia) · PCA on a real Windows 11 22H2+ collection
- 2026-11-05: also confirms `art_pca_general`'s community field order.
### AE-091 · bloqueada (evidencia) · WMI CCM RUA binary-header path of OBJECTS.DATA
### AE-092 · bloqueada (evidencia) · MDATP threats and quarantine branch

## Closed

### AE-128 · hecha · `internal_networks` and the parse cache
- 2026-11-30: done in v0.7.213: the ranges are folded into the `.assets` record
  of the 13 parsers whose closure reads them (`asset_state.reads_networks`);
  empty setting, no record changes.

### AE-123 · hecha · Consolidation keeps every row and value as written
- 2026-11-30: done in v0.7.213 (core/tableload.py). Review found four ways a
  value changed through SQLite (REAL staged then written as text, NUMERIC,
  -0.0, a 4,300-digit int()): fixed, each with a test. Measured on 39 local
  machines: same tables/columns/rows, no line dropped, booleans and NA words
  now as written.

### AE-126 · hecha · Documentation fixes from the 2026-11-22 analysis
- 2026-11-30: done in v0.7.213, but for `runner.parser_fingerprint`'s
  docstring: every handler's fingerprint hashes runner, so that sentence goes
  in with the next real change to runner.

### AE-135 · hecha · `sweep --raw`: the values in the evidence files themselves
- 2026-11-30: asked by the user: sweep also searching the raw evidence, UTF
  included, for the most matches even if slower. Done in v0.7.212
  (core/rawgrep.py). Measured: 16-18 GiB a case in 20-25 s warm; the existing
  table search, not the raw one, is what takes minutes on a large case. Not
  read inside: xz/bz2/zip/7z/E01 containers (counted; one UAC case held 1,387
  .xz, not looked at), Windows 10 compressed prefetch. The MCP sweep does not
  offer it yet.

### AE-132 · hecha · `sweep` never searches a machine detected at the case root
- 2026-11-30: done in v0.7.212: a root .db is a machine's when the root's
  run.json names that unit (hashing.root_units). Found by review: a merged
  unit's stale volume databases were searched beside it; dropped, but not a
  snapshot that is its own machine inside a machine folder.

### AE-124 · hecha · art_usn with its folders
- 2026-11-30: done in v0.7.212: `-m $MFT`. ParentPath filled in every row on
  four real hosts (5.5 M, 420 k, 328 k, 298 k records); +13 s to +70 s a host,
  the $MFT load. alert_win_sigma's rebuild from art_mft stays for tables parsed
  before.

### AE-134 · hecha · Hindsight: every browser artifact in one table
- 2026-11-26: asked by the user. Done in v0.7.211: art_browser_hindsight, the
  pinned hindsight.exe over Users, its timeline plus storage, extension, sync
  and service-worker records and the installed extensions in one table.
  art_browser stays (it reads the profiles natively). Open: whether to retire it.
- 2026-12-08: off since v0.7.222, kept in the repo (AE-138).

### AE-133 · hecha · Registry persistence through RECmd, all the ASEPs
- 2026-11-26: asked by the user: RECmd with an engine .reb, nothing left out,
  more keys where useful, noise measured and what other tables hold dropped.
  Done in v0.7.211 (assets/recmd/Persistence.reb, 209 keys). Measured on four
  VanillaWindowsRegistryHives builds, the 4 real hosts and the museum (counts
  only): old rows all kept, no new flag on the real hosts. Two real hosts run a
  build none of the clean references has, so the flags are rules, not a
  baseline. Not read as commands by alert_win_sigma yet: appinit Load/Run, WER
  and AeDebug debuggers, SilentProcessExit, GP scripts, setup CmdLine, SafeBoot
  shell, RDP startup -- measure before adding.

### AE-131 · hecha · Drop case.db, case.html and run-summary's findings per host
- 2026-11-22: user: the case database that gathers every host's alerts goes, and
  with it everything built from it (case.html, `findings_per_host` in
  run-summary); the machine `.db` stays. A case.db or case.html an earlier version
  left at a case root is left where it is and named on every run (nothing updates
  it any more); phase 0 and `sweep` keep leaving it out. No parser or unit
  fingerprint reaches these modules: nothing is re-parsed or rebuilt. Branch
  `dev/drop-case-db`.
- 2026-11-22: built, not committed: core/casedb.py, core/casepage.py and their
  tests removed, run-summary schema 7. The fresh-context review found four defects,
  all fixed: phase 0 kept the four names out by name alone though nothing writes
  them now (an old one is told apart by content, core/retired_outputs.py, and a
  delivered file of that name is hashed); `sweep` dropped a machine named `case`
  below the root (matched by name at any depth); the unit-path wiring and the
  `.tmp` names had no test (wiring gone, names tested). 12/12 guarantees proven by
  undoing them; doc-drift none; suite 1908 passed (3.13), touched files on 3.10.
- 2026-11-23: the second review found three more, all fixed. A delivered case.db
  opened with SQLite to be looked at gets `-shm`/`-wal` beside it when it is in WAL
  mode, even read-only: phase 0 wrote into the case. It is now read as plain bytes,
  its CREATE TABLE statements searched in overlapping slices. An empty `.tmp` a
  killed run left was not recognised: a `.tmp` now goes by its name. An old case.db
  a level down (a folder of several cases) was a machine to `sweep`: now known by
  content at any depth, asked only of a database that passed as the engine's.
  Measured on the 8 local processed cases: 7 hold an old case.db and case.html,
  all 14 recognised, at most 0.01 s each, every case.db's statements in the first
  slice read (largest 20.9 MiB). Only an SQLite file called case.db that is not
  the old one is read to its end (a delivered one at the root, a machine named
  `case`): rare, accepted. The third review found two, fixed: the test meant to
  show a statement far into the file had it on the first page, so a look at the
  first kilobytes alone passed every test (it now sits megabytes in); the module
  docstring said `sweep` searches a delivered case.db, which it never did. 17/17
  guarantees proven by undoing them; doc-drift found one stale sentence
  (ARCHITECTURE's phase 0 row), fixed; suite 1913 passed (3.13); on 3.10 the full
  suite passed (1908) and, after the last test changes, the touched files (409).
- 2026-11-26: released in v0.7.210.

### AE-130 · descartada · Tool and rule updates re-run the parsers they feed
- 2026-11-22: found in the analysis: `aeng update` refreshes Hayabusa (binary and
  rules) and `--tools` the EZ tools without invalidating the cached tables, and
  `run-summary.json` names no tool or rule version (`tools.lock.json` is written,
  never read). User: not relevant; `--force` after an update, said in the docs (AE-126).

### AE-121 · hecha · CI's 3.13 job failed on v0.7.207, not reproduced
- 2026-11-22: not seen again: v0.7.208 and v0.7.209 green on both legs.

### AE-026 · descartada · Sigma prefilter keeps one literal per AND
- 2026-11-08: measured on the largest host: checking every AND side would pass 0.06% of
  rows instead of 59%, but a per-rule second gate in Python costs more (158 s) than
  the SQLite scan it saves (~125 s). The cause is one rule over a full Windows\Temp;
  adapting that rule (AE-027) fixes it without touching the shared prefilter.

### AE-030 · descartada · Skip VSS snapshot runs whose inputs match the live volume
- 2026-11-08: VSS are not parsed by default (avoid_vss), no local case has them, and the
  costly inputs (MFT, USN, EVTX, hives) always differ between snapshots. If VSS
  cases appear, a "present in the snapshot, not live" table is the useful feature.

### AE-014 · hecha · YARA score as `level` for disk hits
- 2026-11-08: v0.7.193: alert_yara / alert_yara_linux write `level` from the rule's
  score (75+ high, as alert_mem; 40+ medium; below, low). No score (the bundled
  rules): empty, the row stays flagged.

### AE-015 · hecha · Re-scan when the YARA rules change
- 2026-11-08: already done by asset_state (v0.7.160): `assets/yara` with
  signature-base and YARA-Forge inside is digested per run; the entry was stale.

### AE-025 · hecha · alert_win_sigma cost
- 2026-11-08: v0.7.192: measured, the file rules over the MFT/USN were the cost; rules
  that need a field the disk never fills (Image on a file event) are dropped before
  the gate (sigma_prefilter.never_true). Real case, four hosts: 41-306 s -> 26-248 s,
  identical rows. Rest: AE-026.

### AE-023 · hecha · Missing hack-tool names in suspicious_tools.txt
- 2026-11-08: v0.7.192: the binary names of SigmaHQ's HackTool process rules that the
  list missed (Impacket `*_windows.exe`, winPEAS builds, potatoes, wce, PCHunter...);
  generic Windows binaries the rules also name are left out.

### AE-022 · hecha · Machine-readable rejections in sigma-inbox
- 2026-11-08: the session summary gives the acceptance rate and the rejected
  categories; below 50% it suggests a separate LLM reviewer.

### AE-024 · hecha · Windows Sigma over the engine's own tables
- 2026-11-08: v0.7.191: alert_win_sigma (prefetch, amcache, shimcache, LiveResponse,
  MFT, USN, registry, netstat). Real case: 50 rows over four hosts after calibration.
  Found on the way: `|re` rules never matched in any Sigma parser (fixed).

### AE-021 · hecha · Harder gate in the public rules repository
- 2026-11-07: the daily-brief model writes rules and grades them with its own
  tests. tools/validate.py gains: at least 2 test-match and 1 test-nomatch, each
  nomatch sharing a field value with a match (a legitimate use of the same tool),
  no IP or hash in detection, no "unknown" false positives, status experimental,
  a benign corpus (tests/benign/) no rule may match, and an overlap check against
  the rules already in the repository. The model then runs this validator only.
- 2026-11-08: done in the rules repository (not an engine version): `validate.py --fix` does id/date/status/order/name; checks fields per source, Sysmon-only categories, near-miss tests, benign corpus, field=value overlap; loopback is not an IOC. First inbox run: 9 accepted, 1 merged, 1 rejected.

### AE-077 · hecha · Force-push the squashed history of artifact-engine-sigma
- 2026-11-07: local main is one clean commit; the guard hook blocks force-push, so the user runs it.
- 2026-11-08: the user force-pushed; the public history is one clean line.

### AE-020 · hecha · The user's own Sigma rules (from the wiki) as detections
- 2026-11-07: user asked to use the Sigma rules they write, kept in the wiki, as
  new detections. Survey format and logsources, then decide how they ship.
- 2026-11-07: survey: 6 rules, embedded as ```yaml blocks in daily notes (5
  windows/process_creation, 1 windows/system). The engine has no analyst Sigma
  folder today; EVTX rules run only through hayabusa's fixed rules folder; rule
  files are outside the parser fingerprint (a new rule re-scans nothing).
  Proposed design sent to the user: `aeng sigma sync` (wiki -> validated local
  rules folder, outside the public repo), routing per logsource, rules hash in
  the fingerprint of the parsers that use them, `aeng sigma coverage` report,
  a writing guide in the wiki. Waiting on the user's OK.
- 2026-11-07: user: NO sync command (too specific to them). Instead an inbox on the
  NAS (ArtifactEngine-sigma: inbox/accepted/rejected, README, an LLM prompt
  tuned to our evidence) reviewed at session start (skill sigma-inbox). Still
  needed in the engine: read an analyst rules folder (config path, outside the
  repo) in hayabusa, lin_sigma, lin_web_sigma and mem_sigma, with the rules'
  hash in those parsers' fingerprints so new rules re-scan parsed cases.
- 2026-11-07: v0.7.190: config key `sigma_rules_repo` (default: the public
  artifact-engine-sigma repository, "" turns it off). `aeng update` mirrors its
  rules/ into assets/sigma_custom and hayabusa's rules/aeng_custom; lin_sigma,
  lin_web_sigma, mem_sigma and hayabusa read them, and a change re-runs them.


### AE-005 · hecha · Linux host with no /var/log gets no log-coverage table
- 2026-11-07: v0.7.189: a KAPE, UAC or evtx machine with a .db and no coverage table now says `Log coverage: NOT MEASURED` in report.txt.

### AE-002 · hecha · A re-run hashes the engine's own outputs as originals
- 2026-11-07: v0.7.189: the only engine output missing from the root exclusions was web_metrics.html at a machine detected at the root; added for that layout only.

### AE-004 · descartada · A bare Velociraptor folder is opened mid-copy
- 2026-11-07: already fixed in v0.7.129: arrival.delivered surveys <root>/Velociraptor/LiveResponse.zip; only LiveResponse.zip is extracted at all.

### AE-003 · descartada · Leftovers of a failed extraction are parsed as a machine
- 2026-11-07: already labelled: a failed or partial extraction is named in the machine's report and makes the run incomplete (v0.7.128). The one unlabelled case, a machine detected at the case root with its own failed sibling archive, is left out by design to avoid flagging every host of a multi-host case.

### AE-001 · hecha · Case identifiers left in a test and the README
- 2026-11-05: v0.7.188, placeholders (three names) in the test and the docs; both strings added to the commit hook's blocklist.

### AE-050 · hecha · CHANGELOG.md, written at each release
- 2026-11-05: CHANGELOG.md started (v0.7.187 + Unreleased); written at each release by the documentalista.

### AE-051 · hecha · Archive the history in .claude/NEXT.md
- 2026-11-05: history moved to .claude/archive/; NEXT.md is now 9 lines of session state.

### AE-052 · hecha · Skills for the repeated procedures
- 2026-11-05: skills py310-venv, rename-table and verify-real-cases, each with a script.

### AE-053 · hecha · Backup of what git does not hold
- 2026-11-05: release-version step 7 runs scripts/backup.py; first backup taken for v0.7.187.

### AE-000 · hecha · v0.7.187 alerts and artifacts
- 2026-11-05: tables are `alert_` or `art_` with a matching `kind:`; atlas in two
  tables; all descriptions rewritten. Released `1968584`.

## Judged, not built

| Artifact | Why not |
|---|---|
| ThumbCache | answers "this image existed"; the MFT already has the name |
| RDP bitmap cache | output is image tiles, a manual deep dive after the graph points at a session |
| `Syscache.hve` | only with a registry pass that happens anyway |
| ETL traces (WMI, WDI, SleepStudy, DeliveryOptimization) | needs an ETL decoder; only DeliveryOptimization has clear triage value |
| `$LogFile`, `$SDS`, `$Boot`, `$T` | `$LogFile` analysis is specialist and spans hours; `$SDS` answers only ACL questions |
| .NET CLR usage logs | Prefetch and Amcache usually carry the same execution |
| P2P / torrent / IRC clients | not in `!SANS_Triage` |
