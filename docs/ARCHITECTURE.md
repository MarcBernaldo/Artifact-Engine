# Artifact-Engine — Architecture & Contributor Guide

How the engine works, for someone about to change it. Why each piece is the way
it is lives in the commit messages and the [CHANGELOG](../CHANGELOG.md); open work
is in [BACKLOG.md](BACKLOG.md). Every parser, what it reads and what it writes is
in [atlas.html](atlas.html).

---

## 1. Run it

```
aeng setup                          # download tools, rules and lookup data
aeng run -p <dir> [--force]         # the whole pipeline; --force re-parses everything
aeng lateral -p <dir>               # rebuild only lateral_movement.csv/.html
aeng sweep -p <dir> -q <value>      # a value across every machine's .db
           [--ioc-file f] [--csv out] [--raw] [--memory]
aeng update                         # engine, rules and lists (§10b)
aeng mcp --root <dir>               # MCP server over the cases (§10a)
aeng list-parsers | list-profiles
```

`aeng` == `python -m artifact_engine`. `-c <file>` uses one config file only, `-v`
is verbose.

**Config** (`config.config_candidates`): the tool's folder, then the current
directory, each `config.yaml` then `config.local.yaml`, later files overriding key
by key. The current directory is ignored when it is the case or inside it. A bad
value is a `ConfigError` (exit 1), never a silent default. The run log names every
file applied.

**Current state**: 203 parsers (120 Windows / 83 Linux), 7 detection profiles.

---

## 2. Pipeline (cli.py `cmd_run`)

| Phase | Module | What it does |
|---|---|---|
| Arrival | `core/arrival.py` | Decides whether each delivered archive has finished arriving. |
| 0 Integrity | `core/hashing.py` | SHA-256 of every original → `traces.txt` / `traces.csv`, append-only. |
| 1 Extraction | `core/extractor.py` | Unpacks the archives (nested to `extract_depth`) in parallel; phase 1c opens archives inside loose-drop folders in place. |
| 2 Detection | `core/detector.py` | Matches `data/profiles/*.yaml` and builds the `Machine`s (OS, collector, volumes). Shadow copies are dropped or become machines of their own (`HOST-VSS<n>`); a Velociraptor live response is parsed with its host (`-LR`), or alone when there is no KAPE tree. |
| 3 Parsing | `core/scheduler.py` + `core/runner.py` | One pool runs every (machine × volume × parser) task once its `depends_on` have finished, `weight: heavy` first. Python handlers run in processes (`parse_processes`), `command:` parsers on threads so Ctrl+C reaches their children. Worker logs are sent back on `ParserRun` and replayed. |
| 4 Consolidation | `core/consolidate.py` + `core/report.py` | Per unit, in parallel: every CSV and live-response JSON → `<unit>.db` (and `.xlsx` with `emit_xlsx`), `report.txt`, `findings.csv`; then `run-summary.txt/.json` at the root. A unit is a machine, or with `merge_vss` a host's disk and its shadow copies (§12). |
| 5 Lateral | `core/lateral.py` | Cross-machine logon graph → `lateral_movement.csv/.html` ([LATERAL_MOVEMENT.md](LATERAL_MOVEMENT.md)). |

One parser failing never stops the run: it is recorded in `run.json`, the
machine's `report.txt` and the run summary.

### Arrival

Phase 0 is append-only and a re-run skips extraction, so an archive read while it
was still being copied would stay wrong for good. An archive with a
`<archive>.sha256` beside it is opened once the hash matches; one without, once it
has not changed for `settle_seconds` (`0`, the default, opens it at once). What has
not arrived is not hashed or extracted, is listed in `waiting_acquisitions` and
keeps the run incomplete. The extraction marker records the archive's size, so an
archive that changes afterwards is reported `partial`.

### Custody (phase 0)

New originals are appended to `traces.txt` under a dated `Added:` section; lines
already written are never touched. An original that cannot be read is written
`NOT HASHED`, kept out of `traces.csv` (so the next run retries) and makes the run
incomplete. A `traces.csv` that cannot be read as the index, or a `traces.txt`
without its `traces.csv`, stops the run with exit 1 before extraction: read as
empty, it would re-hash and overwrite the record of every earlier delivery.

Not originals: an extraction destination (it holds `.aeng_extracted_ok` or
`.aeng_extract_failed`), a memory unit folder (`<stem>_memory/`), and the engine's
own outputs at the case root (the names the root's `run.json` files list). A
delivered `weblogs-x.zip` is hashed as one file; an uncompressed drop folder file
by file (`traces_include_drops: false` skips those).

### Extraction (phase 1)

- **Never re-extracted destructively.** `.aeng_extracted_ok` skips a destination.
  One that already holds run output is adopted and marked, unless
  `.aeng_extract_failed` says an earlier extraction failed. A non-empty folder
  with neither, and no results, is not the engine's: the archive fails and says
  so. Archives whose destinations fold to the same path are never extracted
  together.
- **The marker records how it went** (`ok` / `warnings` / `damaged` / `partial`),
  because a re-run skips extraction. `extractor.incomplete_acquisitions` feeds the
  verdict; `damaged_acquisitions` is reported without changing it.
- **The claim is read from 7-Zip's message, not its exit code** (`_claim`). Exit 2
  means both "a member grew while read" (normal on a live collection) and "the
  archive is cut". A stream that ended early or an unreadable member is
  `partial`; a member read past its declared size is `damaged`; an unknown or cut
  message is `partial`; warnings alone are not incomplete.
- **A damaged tarball keeps what came before the damage**; the member being read
  when it broke is removed.
- **Names the destination cannot tell apart** (`etc/Config` and `etc/config` on
  NTFS): the first is kept, the second dropped and logged, and the acquisition is
  `partial`. Collisions are probed on the destination itself, not assumed.
- Before the run it warns if there is no 7-Zip binary and if the case root cannot
  hold paths over 260 characters.

### The verdict: `run-summary.json`

`run-summary.json` is the contract: automation reads it, never the log. It carries
`schema_version`, `engine`, `started_at` / `finished_at` (UTC, `Z`),
`duration_seconds`, `phase_seconds`, per-machine counts and a top-level `status`,
`complete` or `incomplete`. While a run is going, or when it stopped early, the
file is a stub with `run_state` `running` / `stopped`, so a dead run never leaves
the previous verdict in place. The version goes up when a key changes meaning or
disappears, not when one is added.
It is `7` since v0.7.210. **`status` is decided once**: the exit code is derived
from it.

`complete` means a machine was found, every parser that ran finished, every
acquisition arrived and extracted whole, every unit built its outputs, every CSV
line reached its table, every original was hashed and nothing was left uncovered
(`not_covered`, `core/gaps.py`). A cached parser counts as `ok` and in `cached`;
`skipped` means the machine lacks the artifact.

### The report (`report.txt`)

- **Log coverage** (`core/coverage.py`, from `art_log_coverage`): the window each
  channel or log covers, and its gaps. `NOT MEASURED` when the coverage parser did
  not run.
- **Collection artifacts**: copies of the collection found on the machine, and
  which ones `aeng sweep` hides.
- **Findings** (`core/findings.py`): every row flagged `suspicious` or rated in a
  `level` / `severity` column (§5), read from the built `.db`, in tiers
  (critical/high, flagged, medium, a count of low) and ranked by flag rate, rarest
  first. Each carries `table + rowid`; `findings.csv` holds them all (capped). The
  tables with neither column are named, so a short list is not read as a clean
  machine.
- Lines that could not reach their table (§12).

### Consolidation cache (phase 4)

`.<unit>.consolidated` holds a digest of the content of every input CSV/JSON, the
consolidation code's import closure and the settings that change the output. Same
digest: the unit is skipped. `--force`, or a missing output, rebuilds. No marker is
written when an output could not be produced.

When only some inputs changed, a `.db`-only build reloads just their tables and
rebuilds indexes and views; anything it cannot vouch for (an `.xlsx` asked for,
other code or settings, a `.db` changed since or locked, a table the marker does
not know) is a full build. The marker is removed before any output is rewritten.

---

## 3. Layout

```
src/artifact_engine/
  cli.py config.py models.py registry.py mcp_server.py
  core/
    arrival hashing extractor detector scheduler runner consolidate report pipeline
    tableload.py         CSV -> SQLite, every value as written (§12)
    findings.py coverage.py   the report's Findings and Log coverage
    dbnav.py             indexes and the v_alerts / v_logons / v_timeline views
    sqlite_ro.py         open an engine .db read-only; `ident` quotes a name
    sweep.py rawgrep.py memgrep.py   aeng sweep, --raw, --memory
    memory.py memory_os.py   memory images as units, and their OS
    lateral.py lateral_report.py   phase 5
    sigma_*.py           Sigma compilation, prefilter and loaders (§14)
    asset_state.py outputs.py retired.py   re-run bookkeeping (§12)
    downloader.py        setup / update fetchers
    threat_intel.py      the abuse.ch index (§13)
    procs.py             subprocesses: timeouts, Ctrl+C, process trees
  handlers/              win_* / lin_* / mem_* parsers; `_`-prefixed shared helpers (§6)
  volplugins/            the engine's own Volatility plugins
  data/
    parsers/{windows,linux}/*.yaml   profiles/*.yaml   retired_parsers.yaml
    sigma/               bundled SigmaHQ snapshots
    assets/              lists and lookup data (CUSTOM_DETECTIONS.md)
  tools/                 downloaded binaries (gitignored)
tests/
```

A `parsers/` or `profiles/` folder in the current directory overrides the bundled
ones by file name.

---

## 4. The parser manifest (`models.py: ParserManifest`)

```yaml
id: <unique id>                 # = its main table; the marker and report key
name: "Human name"
description: "One line"
os: windows | linux | any
category: execution             # output folder (§7)
source: "Amcache.hve"           # documentary: shown in the atlas
kind: alert | artifact          # documentary: must match the table prefix
requires: ["rel/path", ...]     # all must exist on the volume, else skipped
depends_on: [other_id]          # THE ordering mechanism
replaces: {old_id: [names]}     # tables a renamed parser left behind (§12)
timeout: 600                    # command: parsers only
on_vss: true                    # false = not on shadow copies
weight: normal                  # heavy = dispatched first (art_mft, hayabusa)
short: ""                       # rename prefix for multi-output tools (§5)

# exactly one executor
tool: { binary: Tool.exe, source: {...} }    # (a) external binary, §8
command: ["{binary}", "-f", "{evidence}/path", "--csv", "{out}"]
retry: { when: "text in its output", add: ["--flag"] }   # optional
handler: "artifact_engine.handlers.<module>:<func>"     # (b) Python
```

Placeholders: `{binary} {evidence} {out} {tools} {assets} {machine}`. A bad
manifest is logged and skipped. `requires` paths are relative to the volume root.

The scheduler answers two skips in the parent, without a worker:
- a missing `requires`;
- a command parser whose binary is absent and whose volume holds none of the
  files `core/toolinputs.py` lists for it.

Otherwise a missing binary is the worker's `binary not found` error. A handler
parser follows the same rule itself: it checks for its evidence first and raises
`HandlerSkip` when there is none; with evidence, a missing tool, library or rule
set is an ordinary exception, an error. The list
lives outside the manifests because a new manifest field changes `models.py`,
which about 55 of the 95 handler modules reach in their fingerprinted import
closure.

`source`, `kind`, `provides` and `outputs` are documentary and outside
`parser_fingerprint`: changing them re-parses nothing. Order comes only from
`depends_on`.

---

## 4b. The atlas (`core/atlas.py` → `docs/atlas.html`)

The parser map is generated from the bundled manifests and profiles.
`tests/test_atlas.py` regenerates it and compares, so after touching a manifest:

```bash
python -m artifact_engine.core.atlas
```

A second test fails a manifest without `source:` or `kind:`, or whose `kind:`
contradicts its prefix. The page has no version, no date and no case data, and
splits parsers into Alerts and Artifacts by `kind`.

---

## 5. Naming conventions (IMPORTANT — follow exactly)

### Handler files

`handlers/win_<artifact>.py`, `lin_<artifact>.py` or `mem_<artifact>.py` with
`def run(ctx)` (or several named functions for one source). Shared helpers start
with `_` (`_lincommon.py`).

### Table names: `<type>_<source>[_<detail>]`

The CSV, the `.db` table and the `.xlsx` sheet share the name.

- `art_`: the facts one source holds (`art_mft`, `art_evtx_security`,
  `art_shell_history`). It may carry a `suspicious` column; flagged rows are not
  copied to an `alert_` table.
- `alert_`: every row is a finding (`alert_web`, `alert_hayabusa`, `alert_yara`,
  `alert_mem`).

Lowercase, `_` between words, at most 31 characters (Excel's sheet limit;
`tests/test_naming.py`). Live response files become `art_lr_<file>`.

### Parser ids and YAML files

A parser's id is its main table and its file is `<id>.yaml`; `exec_hunt`,
`cmd_hunt` and `liveresponse` keep their own names because they write several
kinds. **Ids and file names are unique across both OS folders** (the loader dedups
by file name); where a table exists on both, the Linux id ends in `_linux`
(`alert_yara_linux`). A renamed parser lists its old names under `replaces:`; the
`rename-table` skill does the whole rename.

### Output CSV names

- A tool that takes the output name: give it (`--csvf art_evtx_security.csv`).
- A tool that writes several files: `short: <id>` and the runner renames each to
  `<short>_<subtype>.csv` (`subtypes:` maps a long subtype to a shorter one).
- Handlers name their files directly.

Each parser runs into a private `.work_<id>/` folder, cleaned
(`runner._clean_output_names`) and then merged into the category folder, so
parallel parsers never touch each other's files.

### Field names: one concept, one column name

Names follow ECS, flattened with `_`; `tests/test_field_names.py` fails on a name
from the "Not" column. Tables written by an external tool (EvtxECmd, MFTECmd, the
EZ registry tools, Volatility, hayabusa's timeline, `art_lr_*`) keep the tool's
names, and `lateral_movement.csv` keeps `src` / `dst`.

| Concept | Column | Not |
|---|---|---|
| when it happened | `timestamp_utc` / `timestamp_local` / `timestamp` | `time_utc`, `event_time_utc`, `time` |
| a span | `start_*` / `end_*`; aggregates `first_seen*` / `last_seen*` | `started_utc`, `last_utc` |
| a peer's IP | `source_ip` / `destination_ip`; sockets `local_ip` / `remote_ip` | `src`, `srcip`, `remote_addr` |
| a peer that may be a name | `source_address` / `destination_address` | wtmp's `host`, `target`, `server` |
| its port | `source_port` / `destination_port` / `local_port` / `remote_port` | `srcport`, `port` |
| the machine that wrote the record | `host` | `computer` |
| a looked-up name | `domain` | `host` |
| an account | `user`; `target_user`; `runas` | `who`, `account` |
| a command line | `command_line` (`parent_command_line`) | `cmdline`, `cmd` |
| a process | `process`, `pid`, `ppid`, `parent` | `comm`, `process_name` |
| the file a row is about | `path` (`parent_path`) | `exe`, `image`, `image_path` |
| the file a row was read from | `source_file` | `file` |
| how bad | `level` | `severity` |
| flagged, and why | `suspicious` + `reason` | `flag` |
| how many times | `count` | `hits` |

### Timestamp columns: label the basis with a suffix

`_utc` is UTC, written `YYYY-MM-DD HH:MM:SS` where the engine renders it; `_local`
is the host's wall clock with no offset (convert with the zone in
`art_machine_info`); no suffix means the offset is inside the value or the basis
depends on the source. `art_machine_info` carries `timezone`,
`timezone_utc_offset`, `timezone_dst`, `timezone_offset_s` and, for a live
response, `timezone_at_collection`. A local-to-UTC conversion reads the hour a
daylight-saving change repeats as its first occurrence.

`test_every_date_column_declares_its_basis_in_the_docs` checks that every date
column a handler writes is named below. It matches bare names, so list a new
table's columns by hand.

**`_utc`, Linux:** `art_logins.timestamp_utc` (wtmp, btmp, lastlog, last/lastb),
`alert_log_sigma.{first,last}_seen_utc`, `art_packages.install_time_utc`,
`art_shell_history.timestamp_utc` (only where the shell recorded one),
`art_log_auth.timestamp_utc`, `art_log_cron.timestamp_utc`,
`art_log_sudo.timestamp_utc` (syslog time with its year recovered and the host's
zone, `handlers/_syslogtime.py`; empty when either is unknown),
`art_bodyfile.{atime,mtime,ctime,crtime}_utc`, `art_fortigate.timestamp_utc` (from
`eventtime`), `art_collection.{first_created,last_created}_utc`,
`art_tasks.{modified_utc,last_run_utc}`, `art_users.pw_changed_utc` (a date).

**`_utc`, threat lists:** `alert_threat_intel.{first_seen,last_seen}_utc` (the case's)
and `listed_{first,last}_utc` (the list's).

**`_utc`, process network** (live response, UAC, memory):
`art_process_network.start_utc` (where the source gives a start, or `ps` and a
known zone) and `socket_created_utc` (Velociraptor and Windows memory only).

**`_utc`, Windows:** `alert_win_sigma.{first,last}_seen_utc`,
`art_browser_hindsight.timestamp_utc`,
`art_win_timeline.{start,end,last_modified}_utc`, `art_wer.timestamp_utc`,
`art_wmi_ccm_rua.{timestamp1,timestamp2}_utc`, `art_wmi_ccm_rua.last_used_time_utc`,
`alert_byovd.first_seen_utc`, `alert_{rmm,lolbas,suspicious_tools}.{first,last}_seen_utc`,
`art_log_coverage.{first_event,last_event,gap_start,gap_end}_utc`,
`art_service_installs.timestamp_utc`, `alert_defender.timestamp_utc`,
`art_task_installs.{registered,deleted,last_run}_utc` (`lifespan_minutes` beside
them is not a time), `art_smb_client.{first_seen,last_seen}_utc`,
`art_av_products.{first_modified,last_modified}_utc`,
`art_reg_compat_store.key_last_write_utc`, `art_reg_installed.key_last_write_utc`,
`art_reg_persistence.key_last_write_utc`, `art_reg_file_dialogs.opened_utc`,
`art_reg_recent_docs.opened_utc`. The EZ tools render UTC and no `--dt` offset is
passed anywhere. Every `_utc` column of the process-network tables is written
`YYYY-MM-DD HH:MM:SS` (`_procnet._utc`).
`art_browser`, kept in the repository but not run (`data/disabled_parsers/`), would
add `art_browser_history.last_visit_utc` and `art_browser_downloads.{start,end}_utc`.

**`_local`:** `art_logins.{timestamp,end}_local` (last/lastb text),
`art_process_network.start_local` (`ps`), `art_log_pkg.timestamp_local`,
`art_log_sudo.timestamp_local`, `art_fortigate.timestamp_local` (the device's
`date`+`time`), `art_pca.last_executed_local`, `art_pca_general.timestamp_local`,
`art_tasks.created_local`, `alert_av.timestamp_local` (McAfee's kept in the host's
locale order: `10/12/2021` is ambiguous). `alert_av.timestamp_kind` says whether
that value is an `event` or a `scan_start`.

**No suffix:** `art_web_access.timestamp` (offset kept in the value) and the web
aggregates `alert_web.{first_seen,last_seen}`; `art_log_auth.timestamp` and
`art_log_cron.timestamp` (as logged); `art_machine_info.boot_time`;
`alert_hayabusa.{first_seen,last_seen}` (`+00:00` in the value);
`art_mem_processes.{start,end}` and the other `mem_*` Volatility times (`... UTC`
in the value); `art_reg_installed.install_date` (a date, `YYYY-MM-DD`).

`lateral_movement.csv` uses `first_seen_utc` / `last_seen_utc`, and its HTML shows
every time in UTC whatever the viewer's zone.

### The `suspicious` column: `yes` or empty, never `no`

Forty-three handlers (plus `core/lateral.py`) carry a `suspicious` column, and
`mem_findings` writes one in `art_mem_processes`. Each writes `yes` or nothing, so
"everything flagged" is one filter across every table; the reason goes in
`reason`. Writing it is what puts a row in the report's Findings, so flag only what
deserves a look.

Tables that rate rows instead use a `level` or `severity` column whose every value
is a severity word (`critical`, `high`, `medium`, `low`, `informational`, their
short forms, or empty). `level` is also a log level in EvtxECmd, nginx and
FortiGate output: that is why the whole column must pass, and why the `evtx_*`
channels are excluded by name.

---

## 6. Python handler contract (`runner.ParserContext`)

```python
def run(ctx) -> None:
    # ctx.evidence  volume root, READ-ONLY
    # ctx.out       this category's output folder: write the CSVs here
    # ctx.tools, ctx.assets, ctx.machine_name, ctx.volume, ctx.log
    # ctx.internal_networks   the config's ranges (the only config a handler gets)
```

Write one CSV per table into `ctx.out`. A handler that raises is marked `error`,
never fatal; degrade to a partial CSV where you can. No rows, no file.

- **Buffer or stream.** `_lincommon.write_csv` takes a list: right when the row
  count follows the machine (accounts, services). `_lincommon.stream_csv` yields
  `emit(row)`: use it when the count follows a log, i.e. the attacker (auth
  failures, web requests). Anything held in memory that grows with a log, a
  de-duplication set included, must be capped and what the cap dropped reported.
- **Rotations.** `_lincommon.sort_rotations` orders both logrotate schemes
  (`auth.log.2.gz`, `messages-20260519.xz`) oldest first.
- **XML** through `handlers/_xml.fromstring` (refuses entity declarations).
- **Evidence SQLite** through `handlers/_sqlite.connect_copy`: a temp copy with its
  WAL applied. Never open it in place.
- Adding a field to `ParserContext` re-parses every Python parser.

---

## 7. Categories → output folders (`scheduler._CATEGORY_DIR`)

```
filesystem→Filesystem  execution→Execution  eventlogs→EventLogs  registry→Registry
systeminfo→SystemInfo  shell→Shell  browser→Browser  persistence→Persistence
search→Search  network→Network  processes→Processes  detections→Detections
web→Web  containers→Containers  memory→Memory
```

Add a new category here. `liveresponse` writes to `JSONs/`.

---

## 8. External tools & `aeng setup` (`models.ToolSource`, `core/downloader.py`)

```yaml
tool:
  binary: sidr.exe
  source:
    repo: owner/name      # GitHub latest release...
    asset: sidr.exe       # ...this asset
    # or url: "https://.../tool.zip"
    sha256: "<hex>"       # pin when the URL is a fixed release
    unpack: true
    unpack_dir: subfolder
    rename_to: x.exe
```

`setup` downloads only what is missing, best-effort, and writes
`tools/tools.lock.json` (hash, size and source of every binary in use). It also
fetches the geo databases, the Tor exit list, the YARA rule sets, the
awesome-lists, LOTTunnels and hayabusa; each is optional at run time.

The EZ tools target .NET 10 and do not ship it: `downloader.missing_dotnet` reads
their `runtimeconfig.json`, and `setup` / `run` say which runtime is missing.

---

## 9. Adding a parser

**Python handler** (preferred for SQLite, text, registry, binary formats):

1. `handlers/win_<artifact>.py` with `def run(ctx)`, column names from §5, time
   columns added to §5.
2. `data/parsers/<os>/<id>.yaml` with `handler:`, `source:` and `kind:`.
3. A new category goes in `scheduler._CATEGORY_DIR`.
4. `python -m artifact_engine.core.atlas`, and update the parser counts the docs
   state (`test_docs_parser_and_profile_counts_are_current` says where).
5. A test: a tiny fixture under `tmp_path`, the handler called with `_ctx(...)`.
   Add the id to `test_bundled_parsers_load`.

**External binary** (compiled tools such as the EZ tools): `tool` + `command` in
list form, `--csvf <id>.csv` or `short: <id>`, and check the release asset name.

Reimplement in Python when the format allows it or the reference tool is Python 2;
download a binary only for heavy compiled tools.

---

## 10. Detection profiles (`data/profiles/*.yaml`)

```yaml
id: windows_kape
os: windows
collector: kape
detect:
  any_of: [{ exists: "$MFT" }, { glob: "Windows/System32/config/SYSTEM" }]
machine_name: { strategy: acquisition, regex: "([^_]+)_.*", fallback: dir_name }
```

Clauses `exists`, `glob`, `dir_name` (a regex on the folder name) under `any_of` /
`all_of`. Name strategies `parent_dir | dir_name | file | acquisition`. Profiles
load in file-name order; the first match wins.

### Memory images (`core/memory.py`, `core/memory_os.py`)

- **Staging.** An image (`.raw .mem .vmem .lime .dmp .mddramimage`, large enough;
  `.dmp` at least 256 MiB, at most two folders down, never inside a disk tree) gets
  a sibling `<stem>_memory/` with `memory.image` (the image's file name) and
  `memory.name`. The image is never moved or copied.
- **OS.** `memory_os.classify` reads the image once for a Windows kernel PDB name
  and Linux banners, and writes `memory.windows` or `memory.linux`; renaming that
  file overrules it. Both found: Windows, with a warning.
- **Parsers.** A memory unit queues only its OS's parsers that require
  `memory.image`. Each Volatility parser is one plugin, after the info parser
  (`art_mem_info` / `art_linmem_info`). When the info parser finds no kernel, the
  others skip naming it: one error, not forty. A plugin that exits non-zero keeps
  no table. Linux symbols come from a public ISF index; without one the info
  parser says so.
- **Running Volatility** (`handlers/mem_volatility.py`): from the engine's
  interpreter, UTF-8 forced, stdout to a file, the CSV un-escaped, the exception's
  words recovered through a launcher, and the whole process tree killed on a
  timeout.
- **Outputs** go beside the image as `<unit folder>.db`; the rest stays in the
  unit. After parsing, the unit is renamed to the host its environment variables
  name. A memory unit is never merged with its disk.
- **Findings** (`handlers/mem_findings.py`) read the unit's tables and write
  `alert_mem` and `art_mem_processes`; a missing table becomes a `coverage` row.
  YARA in memory (`mem_yara`) ranks a match inside a security product
  (`data/assets/security_processes.txt` + `.local.txt`) or an acquisition tool low,
  and one in a process another rule flagged high.

### Loose drops (`weblogs` / `fortigate` / `evtx` profiles)

A folder at the case root named `(weblogs|fortigate|evtx)(<num>|[-_]<label>)?` is
a machine. The name is the only trigger: no content sniffing. A container of that
name at the root is extracted to that folder; containers inside it are opened in
place.

- **weblogs**: `art_web_access` reads the logs once; `art_web_metrics`
  ([WEB_METRICS.md](WEB_METRICS.md)) and `alert_web` read its CSV back (header
  checked) and fall back to the raw logs when it is absent. Over 256 MB the metrics
  read the CSV in slices (`handlers/_webshard.py`) with the same result.
  `X-Forwarded-For` replaces the proxy's address when present (`_webcommon.parse`).
  In a drop folder, where any file name is possible, a file is read only once its
  first lines parse as Common/Combined Log Format.
- **fortigate**: `art_fortigate`, one timeline from raw syslog or a FortiAnalyzer
  CSV export, flagged by `reason`.
- **evtx**: `detector.prepare_evtx_drops` hard-links every `.evtx` into
  `Windows/System32/winevt/Logs` (a copy checked byte for byte where linking is
  refused) and removes the original only once its bytes are confirmed, so the
  Windows event-log parsers run unchanged. The machine is renamed to the most
  frequent `Computer` in its events (`detector.name_evtx_drops`), also at the start
  of `aeng lateral`.

---

## 10a. MCP server and sweep

### MCP (`core/mcp_tools.py` + `mcp_server.py`)

`mcp_tools.Workspace` holds every tool; `mcp_server` only registers them with the
SDK (the optional `[mcp]` extra), so the logic is tested without it. SQL is guarded
three ways (only `SELECT`/`WITH`, a read-only authorizer, a `mode=ro` open) and
interrupted after `SQL_SECONDS`; answers are capped and paged. A case is a folder
directly under `--root`, and every file opened must resolve inside it. A run and a
sweep never overlap on the same case. Logging goes to stderr; stdout is the
protocol.

### Sweep (`core/sweep.py`)

Machines are the `.db` files with a run's outputs beside them
(`sweep.find_case_databases`); evidence SQLite files are not. `--raw`
(`core/rawgrep.py`) searches each machine's folder minus the engine's outputs, in
chunks across a process pool; gzip is inflated by hand, other compressed files are
counted and skipped. `--memory` (`core/memgrep.py`) does the same over the images.
A machine that could not be searched makes the exit code `2`.

---

## 10b. Staying current (`aeng update`)

`setup` fills gaps; `update` refreshes what is stale, through a `force` flag on the
same fetchers.

- **The engine** fast-forwards the clone. Local changes, a detached HEAD or local
  commits stop it with no change. `git` runs with `GIT_TERMINAL_PROMPT=0`.
- **Rule sets are synced, not just downloaded**: rules upstream withdrew are
  deleted, but only files a previous sync wrote (listed in its manifest).
- **YARA-Forge** keeps only rule sets whose licence is in `FORGE_LICENCES`, one
  file per source repository, compiled one by one.
- **A rule file is read back after writing**: an antivirus may quarantine it. Such
  files are named and retried.
- **Destructive steps come after the download**, and versions are compared before
  fetching.
- **Sigma mirrors**: `sigma_rules_repo` (the analyst's rules) into
  `assets/sigma_custom/` and hayabusa's `rules/aeng_custom/`; `sigma_disk_repo`
  (the adapted fork) into `assets/sigma_disk/`, `sigma_disk_web/` and
  `sigma_disk_linux/`. Those folders belong to the mirror; an empty setting
  removes them.
- **abuse.ch** (only with `abusech_key`): each list is merged into the index, never
  replaces it, since the lists withdraw old entries. MalwareBazaar and ThreatFox
  are read whole the first time and every 30 days, and by their last 48 hours while
  the index is under 46 hours old; a list under six hours old is not asked for (the server gives each file four
  times a day).

---

## 11. Testing

```
python -m pytest -q
python -m ruff check src/ tests/
```

CI runs both on Windows, Python 3.10 and 3.13. Every fixture is synthetic; nothing
from a real case enters the suite. Ruff is pinned to a minor range (CI runs 0.17)
with `DTZ` and `E501` (110 columns) on; `S110` / `S112` are ignored, anything else
is an inline `noqa` with its reason.

The opt-in museum regression (`tests/test_museum.py`, `AENG_MUSEUM=<case>`) runs the
engine over the DFIR Artifact Museum's public samples laid out by
`tests/museum_layout.py` and checks every file feeds its tables.

Handler tests build a fixture under `tmp_path` and call the handler through
`_ctx(evidence, out)`. Doc checks live in `tests/test_parsing.py` (§1 counts, §5
date columns, the summary schema version).

---

## 12. Best practices & gotchas

- **Evidence is read-only.** Write to `ctx.out`, or a temp copy for a database that
  must be repaired or have its log applied.
- **Never build a shell string.** `procs.run` takes an argv list, sends output to
  temp files (never pipes: threads per pipe have crashed the parent) and decodes
  the bytes itself (EZ tools emit non-UTF-8).
- **Timeouts** apply to `command:` parsers; a handler that runs a tool passes its
  own. A timeout ends the tool and every process it started (`procs.kill_tree`;
  PIDs are reused on Windows, so not `taskkill /T`).
- **Encoding.** UTF-16 text by its BOM; binary carving as `latin-1`.
- **Python 3.10 on Windows** can crash the parent with no traceback (a CPython GC
  bug on the process pool's buffers). Workaround: `parse_processes: false`, or a
  newer Python.
- **Dirty ESE databases** (SUM, Search) are repaired on a temp copy with
  `esentutl` before parsing.

### Idempotency and re-runs

- **The marker.** Success writes `.<id>.done` with a fingerprint of the manifest's
  core and, for a handler, the source of its whole first-party import closure
  (`runner._handler_closure`). Same fingerprint: `cached`. The closure reaches
  `runner`, `procs`, `models` and `logging_setup`, so an edit there re-parses
  everything: batch such changes. The version line is excluded.
- **Dependencies.** A parser whose dependency has a newer marker re-runs.
- **Assets** (`core/asset_state.py`): the lists and rule files a parser names are
  hashed into `.<id>.assets`; a change re-runs that parser and its dependents. The
  geo databases and Tor list are not followed.
- **A result that did not land is not marked**: if a file cannot be moved (open in
  Excel), the parser is `error` with no marker.
- **What a re-run no longer writes is removed** (`core/outputs.py`, the
  `.<id>.outputs` record), unless the file changed since.
- **Renamed parsers** clean their old tables through `replaces:`; **removed** ones
  through `data/retired_parsers.yaml`, swept at the start of `scheduler.run_all`.

### Consolidation

- **Every CSV goes in**; only sheets past Excel's limits are left out of the
  `.xlsx`. A CSV with no header makes no table.
- **Every value as written** (`core/tableload.py`): only an empty cell is NULL; a
  column is numeric only when every value reads back as the same text (`0001`,
  `1.50`, `+0100` keep it TEXT). A line with more fields than the header is
  counted, named in `report.txt` and makes the run incomplete.
- **Outputs.** `emit_db` on, `emit_xlsx` off (the `.xlsx` is the slow part). Sheets
  are read back from the tables, never held whole. Never `DataFrame.to_excel`: the
  workbook is in `constant_memory` mode, which loses every column but the first.
- **Parallel.** Units in a process pool; inside a unit, each CSV loads into its own
  part database and is copied in order, so the result equals a serial build.
- **A locked output degrades**: the other is still built, the unit is reported in
  `broken_units` and gets no marker.
- **Indexes and views** (`core/dbnav.py`): tables of 100,000 rows or more are
  indexed on their time and pivot columns (`db_indexes`); `v_alerts`, `v_logons`
  and `v_timeline` are built when their tables exist. A new view goes in
  `dbnav.create_views`. Anything that lists tables asks for `type='table'`.

### Merging a host's shadow copies (`merge_vss`)

With `avoid_vss: false` each shadow copy is a machine; `merge_vss` (default on)
folds a host's volumes into one `<coll>/HOST.db` (`consolidate.plan_units`,
`_build_merged`). The per-volume CSVs are untouched.

- Tables are paired by their path under `CSVs/`.
- Rows are deduplicated in SQLite on the **whole row** minus provenance columns
  (sniffed from the data): at worst a duplicate survives, never an event lost.
- `volumes` lists where each row was seen; `report.txt` adds how much each shadow
  copy contributes alone.
- Outputs an earlier unmerged run left are listed in `stale-outputs.txt`, never
  deleted.

---

## 13. Shared detection pieces

- **Community threat lists** (`handlers/_awesome.py`, mthcht/awesome-lists):
  enrichment only. `offensive_tool` entries flag, `greyware_tool` entries report.
  Globs become **anchored** regexes (a substring `\Defender` would match every
  Defender task). Lookups go through an index that can only say "no match
  possible"; the scan decides the match.
- **Exfiltration command lines** (`core/lol_exfil.py` + `handlers/_exfil.py`):
  LOLExfil's patterns are compiled once into regexes with a required literal, and
  run only on lines containing it. Distinct command lines from histories, tasks,
  services, PowerShell and Sysmon events, `ps` and memory feed
  `alert_exfil_commands` (and its Linux and memory twins).
- **Remote-access and tunnel domains** (`core/lol_tunnels.py` +
  `handlers/_domains.py`): LOTTunnels (GPL-3.0, generated locally, never
  committed) and LOLRMM domains matched against browser history, downloads and the
  DNS cache → `alert_remote_access_domains`.
- **Threat lists** (`core/threat_intel.py`, `handlers/_intel.py`): `_intel.Collector` gathers what the machine ran, connected to
  or opened from the engine's tables; `alert_threat_intel` is what the local abuse.ch
  index knows of it. Three rules hold: **a parser never uses the network** (the run
  does, outside the parsers), **a listed value is never on disk as text** (the index is
  keyed by the first 8 bytes of the hash, or of the SHA1 of the value), and **the engine
  rates nothing** (the score is the list's). `cmd_run` refreshes an index a day old
  before phase 3. The index is a followed asset, so a refresh re-runs only
  `alert_threat_intel`.
- **Process network** (`handlers/_procnet.py`): one shape, one row per socket and
  per socketless process, written by four parsers (live response, UAC, Windows and
  Linux memory). Columns a source does not give stay empty.

---

## 14. Sigma engines (`core/sigma_engine.py`)

Rules compile to SQLite queries with `pysigma` + `pysigma-backend-sqlite`. The
table name is substituted on the query's shape (`_retable`), because the backend
changed it between majors and a query on the wrong table matches nothing; an
unrecognised shape is counted as skipped. A field a table lacks is added as NULL:
it can cost a match, never make one. `informational` rules are dropped. Each loader
is its own module to keep the other Sigma parsers' fingerprints apart.

- **Linux logs** (`lin_sigma` → `alert_log_sigma`): rules from
  `assets/sigma_disk_linux/`, else `data/sigma/linux/`. Run over the raw logs:
  auditd (flattened per serial, so process_creation rules match), the most recent
  500k syslog lines, a process table from shell histories and `ps`, the bodyfile
  for file rules and the process-network table for connection rules. Coverage
  depends on what was collected (auditd execve helps most).
- **Web** (`alert_web`): the webserver rules (not `proxy`) from
  `assets/sigma_disk_web/`, else `data/sigma/web/`, over requests loaded into a
  table with Sigma's field names, one row per (rule, client IP).
  `web_suspicious.txt` runs in the same pass. A prefilter
  (`core/sigma_prefilter.py`, `core/regex_literals.py`) loads only requests some
  rule could match; `tests/test_sigma_prefilter.py` proves it never drops a match.
- **Windows tables** (`core/sigma_wincat.py` + `handlers/win_sigma.py` →
  `alert_win_sigma`): rules over the engine's own tables, not the event logs
  (hayabusa does those). process_creation over Prefetch, Amcache, ShimCache, the
  live response's processes and the saved command lines (PowerShell history,
  tasks, services, Run dialog, autostarts, jump lists); file rules over the MFT and
  USN journal; registry rules over every value of the hives; connection rules over
  `art_process_network`. Rules come from the adapted fork (`assets/sigma_disk/`)
  with its `aeng/` files: `not-adaptable.txt` (rules not run),
  `registry_baseline.tsv` (clean-install values dropped) and `system32_names.txt`.
  **State is not an event**: a path with no folder is not evaluated, the
  collector's copy and WinSxS are not evidence, and a registry match is kept only
  if it still needs the value. Big tables are streamed in batches of 50,000.
- **Memory processes** (`core/sigma_windows.py` + `handlers/mem_sigma.py` →
  `alert_mem_sigma`): process_creation rules over a `proc` table built from the
  process plugins, with device paths turned into drive letters
  (`mem_findings.drive_paths`).
