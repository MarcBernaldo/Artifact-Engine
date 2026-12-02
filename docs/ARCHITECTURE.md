# Artifact-Engine — Architecture & Contributor Guide

How the engine works today, for someone about to change it. How each piece came
to be, and what it measured at the time, is in the commit messages and the
[CHANGELOG](../CHANGELOG.md); open work is in [BACKLOG.md](BACKLOG.md).

DFIR triage tool: it takes a folder of acquisitions (KAPE on Windows, UAC on
Linux, memory images, loose log drops), extracts them, detects each machine, runs
a set of forensic parsers in parallel, and consolidates everything per machine
into a `.db` (+ `.xlsx` when `emit_xlsx`) and a `report.txt`.

---

## 1. Run it

```
aeng setup                 # download external binaries into the tools/ dir
aeng run -p <evidence_dir> # full pipeline over a folder of acquisitions
aeng run -p <dir> --force  # re-parse even if already done
aeng lateral -p <dir>      # rebuild only lateral_movement.csv/.html (phase 5) from existing outputs
aeng sweep -p <dir> -q <value>         # find a value across every machine already consolidated
aeng sweep -p <dir> --ioc-file <f> --csv <out>   # a whole IOC list, and the record it leaves
aeng sweep -p <dir> -q <value> --memory          # ...and the raw bytes of every memory image
aeng sweep -p <dir> -q <value> --raw             # ...and of every evidence file
aeng update                # refresh the engine, rules and lists (§10b)
aeng mcp                   # MCP server over the cases (§10a)
aeng list-parsers          # every loaded parser (id, os, cmd/py, description)
aeng list-profiles         # every loaded detection profile
```

`aeng` == `artifact-engine` == `python -m artifact_engine`. Flags: `-c config.yaml`,
`-v` verbose.

**Where the config comes from** (`config.config_candidates`): the tool's own folder
first, then the current directory, each reading `config.yaml` then
`config.local.yaml`, later files overriding earlier ones key by key. The current
directory is skipped -- config, `parsers/` and `profiles/` alike -- when it is the
case folder or inside it (`Config.trust_cwd`). A value that cannot be used is a
`ConfigError` (exit 1), never a default kept in silence. `cli._log_config` names
every file applied and the flags they resolved to, because a run launched from
somewhere else (a case folder, the right-click menu) must not silently fall back
to defaults such as a different `avoid_vss`. `aeng setup` writes its starting
config beside the tool. The tool folder is identified by the `pyproject.toml` next
to `src/`, so an installed wheel never adopts whatever sits above `site-packages`.

**Current state**: 202 parsers (120 Windows / 82 Linux), 7 detection profiles.

---

## 2. Pipeline (cli.py `cmd_run`)

| Phase | Module | What it does |
|------|--------|--------------|
| *(before 0)* Arrival | `core/arrival.py` | Decide, for every delivered container no run has opened yet (case root, drop folders, a `Velociraptor/<zip>` sub-collection at the root or one level down), whether it has finished arriving. See *Arrival* below. |
| 0 Integrity | `core/hashing.py` | SHA256 of every original that has arrived → `traces.txt` / `traces.csv`, append-only. See *Custody* below. |
| 1 Extraction | `core/extractor.py` | Decompress acquisitions (zip/tar/7z, nested up to `extract_depth`), in parallel. Phase 1c (`extract_drops`) unpacks containers inside loose-drop folders (`weblogs*`/`fortigate*`/`evtx*`, §10) in place. See *Extraction* below. |
| 2 Detection | `core/detector.py` | Walk the tree, match `data/profiles/*.yaml`, produce `Machine` objects (OS, collector, volumes). VSS snapshots are pruned, or attached as their own machines. Console labels say where a machine came from: `HOST` (live disk), `HOST-VSS<n>` (shadow copy), a `-LR` tag when the host also carries a Velociraptor live response (parsed on the live volume); same-host collisions fall back to the acquisition date. A live response with no KAPE artifacts beside it matches no profile, so a reconciliation pass registers it as its own `-LR` machine (`windows_liveresponse`). |
| 3 Parsing | `core/scheduler.py` + `core/runner.py` | One global pool runs every (machine × volume × parser) task. A task is ready once its own `depends_on` parsers on the same machine have finished; ready tasks are handed out only as workers free up, `weight: heavy` parsers first, then machine by machine, so each machine's outputs are complete as it finishes. Pure-Python handlers run in a process pool (`parse_processes`); `command:` parsers stay on threads, so Ctrl+C (`procs.cancel_all`) reaches their processes (handlers that run a tool themselves get the same escalation inside the worker, `scheduler._worker_init`). A missing `requires` artifact is answered in the parent, without a worker. A worker cannot write to the run log (a spawned child starts with an empty logging config), so the runner collects what the handler logs and sends it back on `ParserRun` (`trace` for a failure, `logs` for the rest); the parent replays it at the level it was raised. |
| 4 Consolidation | `core/consolidate.py` + `core/report.py` | Per **unit**, in parallel (process pool when >1 unit and `parse_processes`, else threads; one live bar per unit): every `CSVs/**/*.csv` (except nested `VSS<n>/` folders, which are their own machines) and live-response `JSONs/*.json` → `<machine>.db` (SQLite) and `<machine>.xlsx` (same set; sheets past Excel's row limit → `.db` only), chosen by `emit_db`/`emit_xlsx`, plus `report.txt` and `findings.csv`. A *unit* is one machine, or, with `merge_vss`, a host's live volume with all its shadow copies folded into one `<coll>/HOST.db` (§12). A root-level `run-summary.{txt,json}` rolls up all machines. See *The report* and *Consolidation cache* below. |
| 5 Lateral movement | `core/lateral.py` | Cross-machine logon graph (Security 4624/4625/4648, Kerberos 4768/4769, RDP client, SSH) → `lateral_movement.csv` (every edge) + `lateral_movement.html` (self-contained, no libraries). VSS snapshots are skipped (they would duplicate every edge of the live host). Full detail: [LATERAL_MOVEMENT.md](LATERAL_MOVEMENT.md). |

Per-parser failures are isolated: one crash never aborts the run; it is recorded
in `run.json`, the machine's `report.txt`, and the root `run-summary.{txt,json}`
(per-machine ok/skip/err, slowest parser, full error list).

### Arrival

Phase 0 is append-only and extraction is the phase a re-run skips, so an archive
hashed or extracted while it was still being copied would stay wrong for good.
`core/arrival.py` therefore runs first. A `<archive>.sha256` seal -- what the
Artifact-extract collector writes -- must match, whatever the two files' ages; an
unsealed archive must have gone unchanged for `settle_seconds`. With `0` (the
default) there is nothing to wait out and the archive is opened whatever the
clocks say: a file just written can carry an mtime *ahead* of the clock that
reads it, and a share is stamped by the file server's clock. What has not arrived
is neither hashed nor extracted, is listed in `waiting_acquisitions`, keeps the
run `incomplete`, and a later run opens it. The extraction marker also records
the archive's size, so an archive that changes after it was extracted is
reported `partial` on every run.

### Custody (phase 0)

Phase 0 hashes the originals not yet in `traces.csv` and appends them under their
own dated `Added:` section: a later delivery was received at a different moment
and the record shows that. Lines already written are never touched. An original
it cannot read, or a folder it cannot list, is written as `NOT HASHED`, kept out
of `traces.csv` so the next run tries again, and makes the run incomplete.

The record and its index stand or fall together. A `traces.csv` that cannot be
read as the index (empty, no header or `rel_path` column, undecodable) or a
`traces.txt` whose `traces.csv` is gone stops the run with exit 1 before
extraction, writing nothing: read as an empty index, it would re-hash every
original and overwrite the record of every earlier delivery. A BOM before the
header is accepted.

What is NOT an original:

- **An extraction destination**, recognised by the marker phase 1 writes into it
  (`.aeng_extracted_ok`) or the note it writes before the first member
  (`.aeng_extract_failed`). On the first run neither exists and nothing is
  pruned; without the marker, the next run would hash every extracted file as a
  new original. Loose evidence the analyst copied in has neither and is hashed.
- **A memory unit folder** (`<stem>_memory/`, holding `memory.image`): only a
  pointer and outputs. The image beside it is hashed where it lies.
- **The engine's own outputs at the case root**: a unit rooted at the case root
  (a machine detected there, or a merged host in `<root>/C`, `<root>/VSS1`) writes
  there too, so phase 0 reads the engine's `run.json` files (at the root, or one
  level down) and skips exactly the names written for that unit (`report.txt`,
  `findings.csv`, `web_metrics.html`, `<unit>.db/.xlsx` and side files, its build
  marker), at the root only and without case. The retired `case.db` / `case.html`
  (and `.tmp`) are skipped when their bytes say they are the engine's
  (`core/retired_outputs.py`, read as bytes, never opened with SQLite).

**Drops.** Phase 0 runs before extraction, so a delivered `weblogs-x.zip` is
hashed as one container. An uncompressed drop folder is hashed file by file,
because those files are the evidence of a web or firewall case.
`traces_include_drops: false` skips the files inside drop folders (only the first
path component is tested); root-level containers are always hashed. Default
`true`.

### Extraction (phase 1)

**A destination is never re-extracted destructively.** The `.aeng_extracted_ok`
sentinel skips it. A destination without the sentinel that already holds run
output (`CSVs/`, `JSONs/`, `report.txt`, `.db`/`.xlsx`, at its root or one level
down) is *adopted* and marked -- unless an earlier extraction there failed or was
interrupted (`.aeng_extract_failed`, written as `in progress` before the first
member): then it is reported failed on every run and left unmarked, and the
clear-and-retry-with-7-Zip path refuses to clear it. A non-empty folder at the
destination with no results and neither file is not the engine's to touch: the
archive fails, saying it is either an unfinished older extraction (delete it to
extract again) or files the engine did not put there (move them aside). Archives
whose destinations fold to one path are never extracted together: the one the
sentinel names, else the first by name, keeps it, and the others are told to
rename.

**The sentinel records how the extraction went** (`ok` / `warnings` / `damaged` /
`partial`, plus the 7-Zip detail), because a re-run skips extraction and would
otherwise forget a truncated acquisition. `extractor.incomplete_acquisitions`
turns it into the list the run summary and exit code are built from;
`damaged_acquisitions` is reported beside it without changing the verdict. A
machine detected over a failed or partial acquisition says so at the top of its
`report.txt` and in run-summary (`core/leftovers.py`).

**Which claim a complaint makes is read from 7-Zip's message, not its exit code**
(`extractor._claim`). 7-Zip exits `2` both for a member that grew while being read
-- the ordinary state of a live acquisition (an agent's `.lck`, `DEFAULT.LOG1`, a
`.db-wal`) -- and for an archive cut in half. So:

- a stream that ended early (`unexpected end`) or a member that could not be read
  at all is **`partial`**: content is missing;
- a member read *past* its declared size is **`damaged`**: every member is on
  disk and one is not a faithful copy. A failed checksum is `damaged` only when
  the archiver reached the end of the archive (mild exit), because a cut `.zip`
  reports `CRC Failed` on the member the data ran out on; under a fatal exit it
  stays `partial`. A damaged member that is itself a nested container is
  `partial` (its subtree never landed). Every ` : `-separated part of a message is
  checked for a container name, since a member name may contain " : ";
- an unrecognised message is `partial`, and so is a detail that was cut
  (`_seven_errors` keeps four messages and 240 characters and appends
  `_CUT_MARK` when either bites);
- warnings alone are not incomplete: a flag that fires on the ordinary case stops
  being read.

A recorded `partial` is re-read through `_claim` on every run, downgrade only and
never past `damaged`, so a verdict an older engine wrote from the exit code does
not outlive it. `damaged` is reported because it is the opposite of a hole: a
parser over a damaged member succeeds and writes a table that says nothing of the
bytes beneath it.

**A tarball damaged part-way keeps what came before the damage.** Members are
written as they are read; the member being read when the stream broke is removed
(a cut file under a real name matches nothing on the host); damage before the
first member is a failure; a host with 7-Zip still hands the archive to it. The
end of tar's member loop is not taken for the end of the archive: `TarFile` ends
silently on a header it cannot read, so that header is recorded, and a compressed
stream is read to its last byte, where gzip keeps the CRC.

**Names the destination cannot tell apart** (`_Claims`). A Linux acquisition can
hold `etc/Config` and `etc/config`, one path on NTFS; extracting both would leave
one file with the first name and the second content. The first is kept whole, the
second dropped and named in the case log, and the acquisition is `partial`.
Whether two names collide is probed on the destination (an exFAT stick folds
case; an NTFS folder can be case-sensitive): ASCII letters without case, a
non-ASCII character as its uppercase (titlecase where the uppercase is two
letters) only once a probe file has shown the destination folds it. Python's
`casefold()` merges pairs NTFS keeps apart (`ß`/`SS`, the Kelvin sign/`k`) and is
not used. The 7-Zip binary fallback writes members itself and is not covered.

**What this host cannot do is said before the run**: whether a 7-Zip binary exists
(`archiver_warning`, before phase 0) and whether the case root can hold a path
past 260 characters (`long_path_warning`, before the first member is written).
The second is probed on the case root, not read from `LongPathsEnabled`, which is
only one of two conditions, and a mapped drive or share answers differently from
`C:`. Neither aborts the run.

### The verdict: `run-summary.json`

**An acquisition that did not extract whole changes the exit code (`2`).** It is
the one failure that produces no error: a parser whose input was cut out of the
archive finds nothing and lands in `skipped`, so a run over half a tarball
otherwise looks like a clean triage of a quiet host. `cmd_run` names those
archives at the END of the run, where they are read.

**An already-parsed parser is `cached`, not `skipped`.** `skipped` is a statement
about the machine (no such artifact); `cached` says an earlier run completed it,
its tables are on disk and its marker proves it (unless a dependency ran after it,
see Idempotency in §12). `run-summary.json` describes the CASE, so a cached parser
counts in `ok` and in its own `cached` number.

**`run-summary.json` is a contract.** Anything automated reads it, never the log.
It carries `schema_version`, the `engine` (version, Python, OS and release -- no
hostname), `started_at`/`finished_at` as ISO-8601 UTC with `Z`, `duration_seconds`,
`phase_seconds` (`start` is the arrival survey), and a top-level `status` of
`complete` or `incomplete`. While a run is going, and when it stops before writing
its summary, the file is a STUB: `status` `incomplete`, `run_state` `running` or
`stopped`, `stopped_in` the phase, a `reason`, the other keys empty -- rewritten as
each phase starts and on every way out, so a run that died never leaves the
previous run's verdict there. A full summary has no `run_state`. The version is
bumped when a key changes meaning or disappears, not when one is added.
It is `7` since v0.7.210 (`findings_per_host` removed; each host's findings are in
its `report.txt`). **`status` is where the verdict is decided, once**: `cmd_run`
derives its exit code from it.

`complete` means: at least one machine was triaged, every parser that ran
finished, every delivered acquisition arrived and extracted whole, every unit
produced its outputs, every CSV line reached its table, every original was hashed,
and nothing was left uncovered. So these are `incomplete` on purpose:

- **no machine at all** (the wrong folder, or a layout no profile covers);
- a summary that **could not be written** (`summary_write_error`): what is on disk
  is the previous run's verdict;
- a **unit whose outputs were never built** (`broken_units`: consolidation or the
  report raised, or a locked `.db`/`.xlsx`); re-running rebuilds without
  re-parsing;
- an acquisition **still arriving** (`waiting_acquisitions`);
- an original phase 0 **could not hash** (`not_hashed`);
- anything **not covered** (`not_covered`, `core/gaps.py`: a lateral output not
  written, a memory image left out, a parser manifest dropped, an event log left
  unstaged).

### The report (`report.txt`)

- **Log coverage** (`core/coverage.py`) comes first: per channel, the window the
  logs actually span and its verdict, read from `art_log_coverage` (Windows:
  `win_log_coverage`; Linux: `lin_log_coverage` over the parsed logs) and, on
  Linux, the `rotations` rows of `art_log_integrity`. A finding is only as good as
  the window it could have been found in. On a KAPE, UAC or evtx machine whose
  coverage parser did not run it says `Log coverage: NOT MEASURED`; elsewhere the
  section is absent.
- **Collection artifacts**: the copies of the machine that live on the machine
  (`art_collection`) and which of them `aeng sweep` hides by default, one line per
  FAMILY of copies (paths that differ only in an id segment), never mixing hidden
  and searched copies on one line.
- **Findings** (`core/findings.py`): every row flagged `suspicious` or rated in a
  `severity`/`level` column (§5), read back from the `.db` just built, in tiers --
  critical/high, flagged without a rating, medium, then low as one count line --
  and inside a tier ranked by flag rate ascending, because a rule firing on most
  of its own table is a rule, not a finding. A table of rule hits is shown per
  rule, rarest first. Every row carries `table + rowid`; `findings.csv` beside the
  report holds all of them with their `level` (capped per table and tier, and it
  says when). The tables with neither column (MFT, the EvtxECmd channels) are
  named, so a short list over uncovered tables does not read as a short case.
  Every row of an `alert_` table with no `level`, `severity` or `suspicious`
  column is a finding.
- Lines that could not reach their table are named (§12, consolidation).

### Consolidation cache (phase 4)

`build_unit` hashes the CONTENT of every CSV and JSON the unit reads, the
consolidation code's own import closure and the settings that change the output,
and writes the digest to `.<unit>.consolidated` in the unit's folder (beside the
outputs; for a memory unit, inside the unit folder, §10). The inputs are hashed
once per build, before they are read. Same inputs: the unit is skipped. `--force`
rebuilds; a missing `.db`/`.xlsx` rebuilds regardless of the marker. When an
output could not be produced (a locked `.db`), no marker is written, so the unit
is rebuilt next run. Content, not size+mtime, because "almost always right" is the
wrong standard for a forensic deliverable.

**When only some inputs changed, only their tables are reloaded.** The marker also
records each table with the inputs it came from (and, merged, its counts), the
code-and-settings digest, and the `.db`'s size and time. A `.db`-only build of the
same code over that very `.db` keeps every table whose inputs are unchanged, drops
the others and the views, loads the changed and new inputs, and rebuilds indexes
and views -- the same `.db` a full build gives. Anything it cannot vouch for is a
full build: an `.xlsx` asked for, `--force`, other code or settings, a `.db`
changed since the marker or open in another program (left as it was, said
locked), a table or view the marker does not record, or a kept table that would
now get another name. The marker is removed before any output is rewritten, so a
build that stops part way is never taken for a finished one. The run says how
many tables it kept per unit. Table names are unique WITHOUT case, as SQLite
compares them.

---

## 3. Layout

```
src/artifact_engine/
  cli.py                 entry point (run/setup/update/sweep/lateral/mcp/list-*)
  config.py              Config + path resolution (tools/parsers/profiles/assets dirs)
  models.py              pydantic manifests: ParserManifest, ProfileManifest, Tool, ToolSource
  registry.py            load + validate the YAML manifests
  mcp_server.py          registers core/mcp_tools with the MCP SDK (§10a)
  core/
    arrival hashing extractor detector scheduler runner consolidate report
    tableload.py         CSV -> SQLite with every value as written (§12)
    findings.py coverage.py   the report's Findings and Log coverage sections
    pipeline.py          the phase steps `run` and `lateral` share
    sweep.py             search every machine's .db for a value, and report the
                         machines that could NOT be searched
    dbnav.py             indexes on a .db's big tables, the views v_alerts,
                         v_logons and v_timeline
    sqlite_ro.py         open an engine .db read-only through a percent-encoded URI
                         (a raw path ended at a '#' and read another, empty file)
    retired_outputs.py   the retired root case.db / case.html, told apart by
                         their bytes (never opened) from a delivered file
    memory.py memory_os.py   memory images as units; which kernel an image holds
    memgrep.py           `sweep --memory`: raw bytes, ASCII and UTF-16LE, by offset
    rawgrep.py           `sweep --raw`: the same over every evidence file
    lateral.py           phase 5: cross-machine logon graph (csv + html)
    sigma_engine.py      compile SigmaHQ rules to SQLite queries (pysigma)
    sigma_prefilter.py   what a compiled rule needs a row to contain
    regex_literals.py    the fixed text a regex needs, asked before the regex
    asset_state.py       which assets each parser reads, for re-runs (§12)
    outputs.py retired.py   removing tables a parser no longer writes (§12)
    downloader.py        fetch_tool() + asset fetchers for `aeng setup` / `update`
    procs.py             subprocess wrapper (timeouts, Ctrl+C, whole process trees)
    progress.py          live bars; one line when not a TTY
    console_groups.py    which machines share a console line, and its label
  handlers/              Python parser handlers (win_* / lin_* / mem_*), see §6
  volplugins/            the engine's own Volatility plugins
  data/
    parsers/windows/*.yaml
    parsers/linux/*.yaml
    profiles/*.yaml
    retired_parsers.yaml parsers removed with no successor (§12)
    sigma/{linux,web,windows_process_creation}/   bundled SigmaHQ snapshots (sigma/VERSION)
    assets/              RECmd batches (.reb), detection lists (lolbas/loldrivers/
                         rmm), analyst-editable indicator lists (web_suspicious.txt,
                         suspicious_tools.txt -> CUSTOM_DETECTIONS.md), offline geo
                         (db-ip mmdb + Tor exits, via `aeng setup`), yara/
  tools/                 downloaded binaries (gitignored except vendored scripts)
tests/                   pytest suite; _preview/ renders synthetic HTML for the browser
```

Config defaults (`config.py`): `tools_dir = <pkg>/tools`, parsers/profiles/assets
under `<pkg>/data`. A `parsers/` or `profiles/` folder **in the current working
directory overrides** the bundled ones (same filename wins) — drop-in custom
parsers without touching the package.

---

## 4. The parser manifest (`models.py: ParserManifest`)

```yaml
id: <unique id>                 # required; idempotency marker + report key
name: "Human name"
description: "One line"
os: windows | linux | any       # gates which machines it runs on
category: execution             # → output subfolder (see §7)
source: "Amcache.hve"           # DOCUMENTARY ONLY - where the data comes from, in the
                                # analyst's words; rendered in docs/atlas.html (§4b)
kind: alert | artifact          # DOCUMENTARY ONLY - what the main table IS (§4b, §5)
short: ""                       # prefix for multi-output tools (see §5)
requires: ["rel/path", ...]     # ALL must exist on the volume or the parser is skipped
provides: [logical_node]        # DOCUMENTARY ONLY - a label for what it emits (see below)
depends_on: [other_id]          # parsers that must finish first - THE ordering mechanism
replaces: {old_id: [names]}     # tables a renamed parser left behind (§5, §12)
timeout: 600                    # seconds (command: parsers only, §12)
on_vss: true                    # false = skip on VSS snapshot machines (heavy parsers
                                # whose output ~equals the live volume's, e.g. art_mft)
weight: normal                  # heavy = dispatched ahead of ordinary ready tasks (a long
                                # pole: art_mft, hayabusa); scheduling only, outside
                                # parser_fingerprint

# EXACTLY ONE executor:
#  (a) external binary
tool:
  binary: Tool.exe              # path under tools_dir
  source: { ... }               # see §8; only needed for `aeng setup`
command:                        # list form preferred (robust with spaces)
  - "{binary}"
  - "-f"
  - "{evidence}/path/to/artifact"
  - "--csv"
  - "{out}"
retry:                          # optional: a run that fails printing `when` (stdout or
  when: "no transaction logs were found"  # stderr, any case) runs once more with
  add: ["--nl"]                 # `add` appended, and says so in the run log
#  (b) python handler
handler: "artifact_engine.handlers.<module>:<func>"

outputs:                        # optional, documentary
  - { path: "{out}/x.csv", format: csv }
```

Placeholders in `command`: `{binary} {evidence} {out} {tools} {assets} {machine}`.
Validation: exactly one of `command`/`handler`; `command` requires `tool`. A bad
manifest is logged and skipped — it never half-breaks a run.

**`source` and `kind` are documentary**, and they are what `docs/atlas.html`
renders (§4b). Every bundled manifest carries both, enforced by a test, and its
`kind` must agree with its table prefix (`alert_` → `alert`, `art_` → `artifact`).
A parser an analyst adds falls back to an empty `source` and the kind its prefix
says; an old manifest with `alert: detect|flag|context` still loads, the key
dropped. Neither is part of `parser_fingerprint` (`core/runner.py` hashes
`id/command/handler/short/subtypes/requires/tool.binary`, `retry` when set, and the
handler's import closure), so writing either re-parses **nothing**.

**`provides` and `outputs` are documentary — nothing orders by them.** `outputs` is
read in one place only: the names it declares directly in `{out}` stand in for a
parser's record of what it wrote until it has one (Idempotency, §12). Ordering
comes from `depends_on` alone (`scheduler._topo_order` / `_levels`;
`registry._check_dependencies` warns about an id that doesn't exist). Name the
producing parser in `depends_on`, as `exec_hunt` does with `art_amcache`,
`art_prefetch`, `art_reg_shimcache` and the other execution parsers.

`requires` paths are relative to the **volume root** (the `C` drive folder, or the
UAC root). They gate triggering; the handler/tool should still no-op cleanly if
the artifact turns out to be absent or empty.

---

## 4b. The atlas (`core/atlas.py` → `docs/atlas.html`)

The overview of every parser — where it reads from, what its tables hold, which
folder they land in — is **generated from the manifests**. Every figure, row,
category and acquisition card comes from `data/parsers` and `data/profiles`.
`tests/test_atlas.py` regenerates it and compares it with the committed copy, so
**a parser added without regenerating turns CI red**, and a second test fails a
bundled manifest with no `source:` or `kind:`, or whose `kind:` contradicts its
prefix. After touching a manifest:

```bash
python -m artifact_engine.core.atlas
```

The page carries **no version and no date** (every commit bumps the version, and
the page cannot be stale anyway) and **no output filenames** (most manifests do
not declare `outputs`): it names the folder each table lands in and the parser id
the table is named after.

The catalogue is **two tables, Alerts and Artifacts**, split by `kind`. An
artifact that flags rows is not a third kind: its `suspicious` rows reach the
report's Findings from where they are, and its description says what it flags. An
alert's description names its fields.

It is built from the BUNDLED manifest directories, not `Config.all_parser_dirs`
(which starts with `./parsers` and would put an analyst's own parsers into the
repository's copy). Self-contained like the other reports: no external request,
library or font, and no case data. `windows_liveresponse` is on the page without a
manifest behind it, because `core/detector.py` builds that machine itself.

---

## 5. Naming conventions (IMPORTANT — follow exactly)

### Handler files (`handlers/`, one flat dir → need an OS prefix)
`win_<artifact>.py`, `lin_<artifact>.py` or `mem_<artifact>.py`, short artifact
name, exposing `def run(ctx)` (or named functions for a shared source — `win_wmi.py`
has `persistence` + `ccm_rua`). Shared non-handler helpers use a leading underscore
(`_lincommon.py`).

Examples: `win_browser.py`, `win_wmi.py`, `win_pca.py`, `win_wer.py`,
`lin_bash.py`, `lin_users.py`, `lin_tasks.py`, `lin_ssh.py`, `lin_logins.py`,
`lin_process_network.py`, `lin_machineinfo.py`, `lin_anomalies.py`.

### Table names: `<type>_<source>[_<detail>]`
Every table -- the CSV, the `.db` table and the `.xlsx` sheet share the name --
says what KIND of table it is, then where it comes from:

- `art_` -- the facts one source holds (`art_evtx_security`, `art_mft`,
  `art_reg_shimcache`, `art_log_auth`, `art_shell_history`, `art_mem_pslist`).
  A `suspicious` column may ride along (`art_persistence`, `art_users`): the row
  is a fact the parser also judged. It is not copied to an `alert_` table: the
  report reads it where it is, and a copy would count it twice. An inventory a
  check produces is still `art_` when it lists every entry with the verdict in a
  column (`art_linmem_check_syscall`, `art_mem_pebmasquerade`, `art_collection`).
- `alert_` -- tables whose every row is a finding, whether the engine or the tool
  made the judgement (`alert_web`, `alert_hayabusa`, `alert_log_sigma`,
  `alert_yara`, `alert_rmm`, `alert_exfil_commands`, `alert_mem`, and the
  Volatility checks that list only hits: `alert_mem_malfind`, `alert_mem_svcdiff`,
  `alert_linmem_check_creds`). The prefix is the table's kind (§4b).

Lowercase, `_` between words, at most 31 characters (Excel's sheet-name limit;
`tests/test_naming.py` checks). The live response's JSON files become
`art_lr_<file>`, its two verdict files `alert_lr` and `alert_lr_correlation`.
Case-level files (`lateral_movement.*`, `findings.csv`, `run-summary.*`) and the
HTML panels keep their names.

### Parser ids and YAML files (`data/parsers/{windows,linux}/` — already OS-foldered → NO OS prefix)
A parser's id is its main table, and its file is `<id>.yaml`. The three that write
several tables of different kinds keep a name of their own (`exec_hunt`,
`cmd_hunt`, `liveresponse`); `art_firewall`, `art_packages`, `art_containers`,
`art_browser`, `art_sysvol` write a family under the id's prefix.

**Ids and filenames must be unique across BOTH OS folders.** `registry._load_yaml_dir`
dedups by basename (the override mechanism: a user parser dir replaces a bundled
parser by same filename), so `windows/x.yaml` and `linux/x.yaml` would collide and
one is silently dropped. Where the same table exists on both OSes the Linux id
carries `_linux` (`alert_yara` / `alert_yara_linux`, `art_collection` /
`art_collection_linux`, `art_machine_info` / `art_machine_info_linux`,
`art_tasks` / `art_tasks_linux`); the table keeps the one name.
`test_bundled_parsers_load` guards this.

A renamed parser names its old id and tables under `replaces:`, and its first `ok`
run removes them from cases parsed before (§12). The `rename-table` skill does the
whole rename.

### Output CSV names
- Single-output tool that honors `--csvf` → set the final name directly
  (`--csvf art_evtx_security.csv`). PECmd also writes `<csvf>_Timeline`, so
  prefetch takes `short: art_prefetch` as well (`art_prefetch_timeline.csv`).
- Multi-output tool that can't be told the name → set `short:` and the runner
  renames every produced CSV to `<short>_<subtype>.csv`, the tool's subtype in
  snake_case, or the name `subtypes:` maps it to so it fits in 31 characters
  (`short: art_srum`, `NetworkUsages: network_usage` →
  `art_srum_network_usage.csv`; `short: art_search` for SIDR).
- Handlers name their files directly (`art_browser_history.csv`,
  `art_wmi_persistence.csv`, `art_shell_history.csv`).

`runner._clean_output_names()` does the tidy-up on success: strips EZ timestamp
prefixes and `_Output`, drops RECmd's redundant `<timestamp>/` subfolder, and
applies `short`.

**Isolation (important):** every parser runs into a private `.work_<id>/` dir;
`short`/cleanup apply only to that dir, then the results are merged into the shared
category folder. Parsers of one category running in parallel can never rename each
other's outputs.

### Field names: one concept, one column name
Every table the engine writes names a concept the same way, so a filter or a join
written for one table works on the next. The names are ECS's (Elastic Common
Schema) flattened with `_` -- SQLite and Excel take them unquoted -- and where
ECS has none, the name the external tools share:

| Concept | Column | ECS | Was |
|---|---|---|---|
| when the event happened | `timestamp_utc` / `timestamp_local` / `timestamp` (basis below) | `@timestamp` | `time_utc`, `time_local`, `time`, `event_time_utc`, `run_time_local` |
| a span | `start_*` / `end_*`, aggregates `first_seen*` / `last_seen*` | `event.start` / `event.end` | `started_utc`, `start_time_utc`, `create_time`, `last_timestamp`, `last_utc` |
| a peer's IP | `source_ip` / `destination_ip`; on a socket `local_ip` / `remote_ip`; `ip` only with no direction (ARP) | `source.ip` / `destination.ip` | `addr`, `address`, `client`, `src`, `srcip`, `dstip`, `local_addr`, `remote_addr` |
| a peer that may be a name or a network | `source_address` / `destination_address` | `source.address` | wtmp's `host`, a firewall rule's `source`, an SMB `server`, an RDP or SSH client's `target` |
| its port | `source_port` / `destination_port` / `local_port` / `remote_port` | `source.port` | `srcport`, `dstport`, `port` |
| the machine that wrote the record | `host` | `host.name` | `computer` |
| a looked-up name | `domain` | `url.domain` | `host` |
| an account | `user`; `target_user` for the account acted ON, `runas` for the one a job or service runs as | `user.name` / `user.target.name` | `who`, `actor`, `account`, `last_user_name` |
| a command line | `command_line` (`parent_command_line`) | `process.command_line` | `command`, `cmdline`, `cmd` |
| a process | `process`, `pid`, `ppid`, `parent` | `process.name` / `.pid` | `comm`, `process_name`, `app_name`, `executable` |
| a terminal | `tty` | `process.tty` | `terminal` |
| the file a row is about | `path` (`parent_path`, `path_deleted`) | `file.path` / `process.executable` | `exe`, `image`, `executable_path`, `app_path`, `image_path`, `target_path`, `dest`, yara's `file` |
| the file the row was read from | `source_file` | `log.file.path` | `file` |
| how bad | `level` (and `list_level`) | `event.severity` | `severity`, `list_severity` |
| flagged by the parser, and why | `suspicious` (`yes` or empty) and `reason` | -- | `flag` |
| how many times an aggregated row happened | `count` | `event.count`-like | `hits` |

`level` in `art_web_errors` and `art_fortigate` is the log's own level (ECS
`log.level`: `error`, `notice`, `warning`), not a rating; the Findings section
tells the two apart by value (below). `art_log_syslog` keeps `program` (the syslog
tag) and `process` (the journal's comm): two different things.

`tests/test_field_names.py` reads every handler's header with `ast` and fails on a
name in the "Was" column -- except `host`, `source` and `target`, which stay
legitimate names for another concept (the machine that wrote the record, the
artifact a row came from, an iptables rule's target). Out of scope, on purpose:
the tables an external tool writes (EvtxECmd, MFTECmd, the EZ registry tools,
SRUM, Volatility, hayabusa's raw timeline, the live response's `art_lr_*`) keep the
tool's own column names, and `lateral_movement.csv` keeps its graph-edge `src` /
`dst`. Readers that a case parsed earlier can still reach (`aeng lateral`, the
art_tasks and art_pca readers) accept the old name too.

### Timestamp columns: label the basis with a suffix
A date/time column carries a `_utc` or `_local` suffix so the analyst never has to
guess the zone (no concrete TZ in the header — `art_machine_info.timezone` resolves
what "local" is for that host). A `_utc` value is written `YYYY-MM-DD HH:MM:SS`
where the engine renders it; an external tool's column keeps the tool's shape.

**Linux handlers:**

- `_utc` — rendered UTC: derived from an epoch (`fromtimestamp(sec,
  tz=timezone.utc)`), or converted from the as-logged time with the host's zone:
  `art_logins.timestamp_utc` (its wtmp and btmp rows, its lastlog rows, and its
  last/lastb rows -- see `_local`), `alert_log_sigma.{first,last}_seen_utc` (an
  auditd epoch, and a syslog line or `ps` start through the host's zone as below,
  empty without one; the earliest and latest match),
  `art_packages.install_time_utc`, `art_shell_history.timestamp_utc` (bash's
  HISTTIMEFORMAT `#<epoch>` / zsh's `: <epoch>:` prefix, empty where the shell
  recorded none), `art_log_auth.timestamp_utc`, `art_log_cron.timestamp_utc` and
  `art_log_sudo.timestamp_utc` (`handlers/_syslogtime.py`: the as-logged syslog
  time with its year recovered -- the dateext rotation day, else the acquisition
  from `uac.log`, as the newest the line can be -- and the host's IANA zone from
  /etc/timezone, `timedatectl status` or /etc/sysconfig/clock; empty when no zone
  is found, or for a yearless line when neither a dateext name nor `uac.log`
  bounds its year), `art_bodyfile.{atime,mtime,ctime,crtime}_utc`,
  `art_fortigate.timestamp_utc` and `art_collection.{first_created,last_created}_utc`
  (the earliest and latest crtime under a mirrored tree — on a collection tree,
  the acquisition), `art_tasks.{modified_utc,last_run_utc}` (the schedule file's
  mtime from the bodyfile, and the last matching execution in
  `art_log_cron.timestamp_utc`), `art_users.pw_changed_utc` (a date: shadow's days
  since 1970-01-01, or the text `change forced at next login` where that field is
  0).
- `_local` — passthrough of a tool or device that renders in its own local zone
  with no offset in the string: `last`/`lastb` (`art_logins.{timestamp,end}_local`
  on its rows from that text; their `timestamp_utc` is filled too, from the host's
  zone and the latest year not after the acquisition whose date has the printed
  weekday; `lastlog`'s `timestamp_local` is its text as printed, which carries its
  offset and year, so its `timestamp_utc` is that moment whenever the date
  parses), `ps` (`art_process_network.start_local`, from `lstart`, written
  `YYYY-MM-DD HH:MM:SS`), package logs (`art_log_pkg.timestamp_local`), the sudo
  log (`art_log_sudo.timestamp_local`) and the FortiGate's own `date`+`time` fields
  (`art_fortigate.timestamp_local`, alongside the `timestamp_utc` computed from
  `eventtime`). Every local-to-UTC conversion here (and `ps`'s, and
  `_syslogtime`'s) reads the hour a daylight-saving change repeats as its first
  occurrence: a time in it may be an hour early, and nothing in the source says
  which.
- No suffix when the basis is source-dependent or the offset is already in the
  value: `art_web_access.timestamp` (the `+ZZZZ` offset is kept in every value by
  `_webcommon._iso_time`) and, inheriting that basis, the aggregate web columns
  `alert_web.{first_seen,last_seen}`; `art_log_auth.timestamp` and
  `art_log_cron.timestamp` (syslog local **or** RFC3339 with offset — as-logged,
  and classic syslog carries no year either); `art_machine_info.boot_time` stays
  as-is: it is a key/value row next to the `timezone` field, and its JSON key is a
  `core/report.py` contract.

`art_process_network` carries both start columns and fills the ones its source
knows: `start_utc` from Velociraptor's `CreateTime` (RFC 3339) and Volatility's
`CreateTime` (`... UTC`), `start_local` from UAC's `ps` as above, and `start_utc`
from it too when the acquisition names the host's zone
(`_syslogtime.host_zone`; no zone, no guess). `alert_exfil_commands` on Linux takes
the same start for a process, and the shell's own marker for a history line. Its
`socket_created_utc` is when the socket was opened: Velociraptor Netstat's
`Timestamp` or Volatility netscan's `Created`; UAC's `ss`/`netstat` and Linux
memory give none. Every `_utc` column of the process-network tables is written
`YYYY-MM-DD HH:MM:SS` whatever the source wrote (`_procnet._utc`).

**Windows handlers:**

- `_utc` — `alert_win_sigma.{first,last}_seen_utc` (every source's time in UTC,
  the earliest and latest match), `art_browser_history.last_visit_utc`,
  `art_browser_downloads.{start,end}_utc` (WebKit/PRTime epochs),
  `art_win_timeline.{start,end,last_modified}_utc` (Unix epoch),
  `art_wer.timestamp_utc` and `art_wmi_ccm_rua.{timestamp1,timestamp2}_utc`
  (FILETIME, whose 1601 epoch is UTC), `art_wmi_ccm_rua.last_used_time_utc`
  (CIM_DATETIME — its trailing `sUUU` offset from UTC is *applied*, not
  discarded), `alert_byovd.first_seen_utc` and
  `alert_{rmm,lolbas,suspicious_tools}.{first,last}_seen_utc` (AmcacheParser's
  `FileKeyLastWriteTimestamp`, PECmd's last run, BAM/UserAssist, SRUM, the service
  key, RECmd's LastVisitedPidlMRU open time, Sysmon 1's and 4688's `TimeCreated`,
  MFTECmd's `Created0x10` for an MFT record (when the file was created there, not
  an execution) and the live process start -- EZ tools render UTC and this engine
  passes no `--dt` offset anywhere; ShimCache's file mtime and PCA's and the
  tasks' local clocks are left out), `art_log_coverage.{first_event,last_event,gap_start,
  gap_end}_utc` (EvtxECmd's `TimeCreated` on Windows; on Linux the parsed logs'
  `timestamp_utc`, and the web access `timestamp` converted from its offset; first
  and last to the second, the two gap columns to the day),
  `art_collection.{first_created,last_created}_utc` (MFTECmd's `Created0x10` over
  the mirrored subtree — on a collection tree, the acquisition window),
  `art_service_installs.timestamp_utc` / `alert_defender.timestamp_utc` (EvtxECmd's
  `TimeCreated`, verbatim), `art_task_installs.{registered,deleted,last_run}_utc`
  (the same `TimeCreated`, off events 106 / 141 / 200-201; `lifespan_minutes`
  beside them is the difference between the first two and not a timestamp),
  `art_smb_client.{first_seen,last_seen}_utc` (EvtxECmd's `TimeCreated` over the
  events aggregated into one destination), `art_av_products.{first_modified,last_modified}_utc`
  (the earliest and latest `st_mtime` under an endpoint product's log directory —
  the window its logs cover, which says whether they could have seen the
  intrusion at all), and the RECmd registry tables (UTC, as every EZ tool
  renders): `art_reg_compat_store.key_last_write_utc`,
  `art_reg_installed.key_last_write_utc` and `art_reg_persistence.key_last_write_utc`
  (the key's last write -- for the Compatibility Assistant store one key holds
  every program, so it dates the newest, not each), and
  `art_reg_file_dialogs.opened_utc` / `art_reg_recent_docs.opened_utc` (the time
  the plugin can give: the newest entry of an MRU list, empty for the others).
- No suffix, because the offset is already in the value —
  `alert_hayabusa.{first_seen,last_seen}` (hayabusa's `Timestamp`, passed through
  as written: `2026-05-19 11:22:33.000 +00:00`; UTC only because the handler
  passes `-U`), and `art_mem_processes.{start,end}` with every time column of the
  `mem_*` Volatility tables (written `YYYY-MM-DD hh:mm:ss.ffffff UTC`; the
  process-network tables built from them, `art_mem_process_network` and
  `art_linmem_process_network`, write their `_utc` columns as above). Not an
  offset but no zone to state either: `art_reg_installed.install_date` is the
  installer's own `YYYYMMDD`, a date with no time, written `YYYY-MM-DD` (anything
  else an installer wrote stays as written).
- `_local` — `art_pca.last_executed_local` (Windows writes `PcaAppLaunchDic.txt`
  in the host's zone with no offset) and `art_pca_general.timestamp_local` (the
  same service's run records, written the same way), `art_tasks.created_local`
  (Task Scheduler `RegistrationInfo/Date`, stamped in the registering user's local
  zone) and `alert_av.timestamp_local` (every endpoint-security product here
  writes a wall clock with no offset; McAfee's is passed through in the host's own
  **locale order**, because `10/12/2021` is October or December depending on the
  machine and nothing in the file says which — Symantec's hex timestamp is
  unambiguous and is rendered ISO). All verbatim passthroughs; convert via
  `art_machine_info.json`'s timezone before comparing them with a `_utc` column.
  That zone comes from the SYSTEM hive (`Control\TimeZoneInformation` of the
  current control set), so a disk-only acquisition and a snapshot have it:
  `timezone` is the zone's name, `timezone_utc_offset` its standard offset
  (`+01:00`), `timezone_dst` true when the zone has a daylight-time rule and
  automatic adjustment is not switched off. A live response's zone is an
  abbreviation of the moment it was read: beside a hive's zone it is kept as
  `timezone_at_collection`; with no zone in the hive it is `timezone` itself.
  Either way `timezone_offset_s` is the offset in force at collection.
- **A companion column, not a date**: `alert_av.timestamp_kind` says what the
  value beside it IS — `event` for a per-detection time, `scan_start` for a
  product that logs one time for the whole scan (the on-demand scanners). A scan
  start read as an event time is a wrong timeline.

`lateral_movement.csv` follows the same rule (`first_seen_utc` / `last_seen_utc`),
and `lateral_movement.html` states "all times UTC" in its header; its JS anchors
every value to UTC so the viewer's own zone never shifts the hours.

**The sweep that keeps these lists honest**
(`test_every_date_column_declares_its_basis_in_the_docs`) regexes every handler
header for `time|date|seen|stamp|visit|modif|creat|instal|latest` and fails on a
column not named above. It matches the BARE column name, so a name already listed
for another table passes for a new one, and names like `registered_utc` or
`last_run_utc` are not caught at all: list a new table's time columns here by
hand.

### The `suspicious` column: `yes` or empty, never `no`
Forty-three handlers (plus `core/lateral.py`) carry a `suspicious` column, and
`mem_findings` writes one in `art_mem_processes`. Every one writes the literal
`yes` or the empty string — nothing else. The empty value is what makes "show me
everything flagged in this case" one filter (`suspicious` is not blank) across
every table, and it is what the `rows.sort(key=lambda r: r[N] != "yes", ...)`
idiom in each handler sorts on. A parser that wrote `no` would put every one of its
rows into that filter. The reason goes in `reason`.

`core/findings.py` reads the column out of the consolidated `.db` and puts the
flagged rows into `report.txt` and `findings.csv`: writing it is what puts a
finding in front of the analyst, and writing it too readily is what buries
everyone else's (the ranking in §2).

It also reads the tables that RATE their rows instead of flagging them: a
`severity` or `level` column whose every value is a severity word
(`critical`/`crit`, `high`, `medium`/`med`, `low`, `informational`/`info`, empty).
`level` is also the log level in EvtxECmd, nginx and FortiGate output, which is
why the whole column must pass and why the `evtx_*` channels are excluded by name.
hayabusa's timeline is named and not counted where `alert_hayabusa` holds it
aggregated. A parser that rates rows uses those words and no others.

---

## 6. Python handler contract (`runner.ParserContext`)

```python
def run(ctx) -> None:
    # ctx.evidence : Path  volume root, READ-ONLY (never write here)
    # ctx.out      : Path  output folder for this category (create + write CSVs here)
    # ctx.tools    : Path  binaries dir
    # ctx.assets   : Path  rules/wordlists dir
    # ctx.machine_name, ctx.volume : str
    # ctx.internal_networks : the config's declared CIDR ranges
    # ctx.log      : logger
    ...
```

Write one CSV per artifact into `ctx.out`. Wrap risky parsing so the handler
degrades to an empty/partial CSV instead of raising (a raise → the parser is marked
`error`, not fatal).

**Buffer or stream?** `_lincommon.write_csv(out, name, header, rows)` takes a list
and is right when the row count follows the *machine* (accounts, services, cron
entries, packages). Use `_lincommon.stream_csv(out, name, header)` — a context
manager yielding an `emit(row)` callable, same no-rows-no-file contract — when the
row count follows a *log*, because on an internet-facing host that means it follows
the attacker: one row per failed SSH attempt (`art_log_auth`), per failed login
record (`art_logins`, its btmp rows), per request (`art_web_access`), per cron
execution (`art_log_cron`). Nothing that grows with those may be held whole —
including a de-duplication set, which is why `lin_auth` reads rotations
oldest-first (`_lincommon.sort_rotations`) and de-duplicates through a bounded
window. `sort_rotations` knows both logrotate conventions, each of which breaks a
plain sort: numbered (`auth.log.2.gz`) is not monotonic past nine rotations, and
`dateext` (`messages-20260519.xz`) sorts the live file *ahead* of every archive.
Where an aggregate must be kept in memory, cap it and *report* what the cap
dropped (`lin_web_metrics`, `lin_sigma`).

**Parsing XML?** Use `handlers/_xml.fromstring`, not `ElementTree` directly: it
refuses documents that declare entities. SYSVOL and the task store are written by
whoever owns the DC.

**Configuration inside a handler.** `ctx.internal_networks` is the ONLY channel
configuration has into a handler; a handler passes it to `core.netclass.parse`.
Adding a field to `ParserContext` re-fingerprints every Python parser (every
handler imports `runner`), so fields are added deliberately. The ranges themselves
are not in the fingerprint: a parser whose closure reads them
(`asset_state.reads_networks`) has them folded into its `.assets` record, so
changing them re-runs those parsers and what depends on them, and an empty setting
leaves every record as it was.

---

## 7. Categories → output folders (`scheduler._CATEGORY_DIR`)

```
filesystem→Filesystem  execution→Execution  eventlogs→EventLogs
registry→Registry  systeminfo→SystemInfo
shellbags→FilesystemAccess (no parser; kept for core/retired)
shell→Shell  browser→Browser  persistence→Persistence  search→Search
network→Network  processes→Processes  detections→Detections  web→Web
containers→Containers  memory→Memory
```

A category not in the map becomes a folder of that literal name. **Add new
categories here** so the output folder is named nicely. Consolidation globs
`CSVs/**/*.csv` recursively, so a new folder needs nothing else. Special case:
`liveresponse` writes to `JSONs/` (sibling of `CSVs/`, consolidated from there).

---

## 8. External tools & `aeng setup` (`models.ToolSource`, `core/downloader.py`)

```yaml
tool:
  binary: sidr.exe
  source:
    repo: owner/name          # GitHub: latest release...
    asset: sidr.exe           # ...asset with this exact name
    # or: url: "https://.../tool.zip"
    sha256: "<hex>"           # optional integrity check (recommended)
    unpack: true              # zip → extract
    unpack_dir: subfolder     # isolate DLLs under tools/<subfolder>
    rename_to: downloaded.exe # rename to `binary` after download
```

`setup` collects every `tool` with a `source`, downloads only what's missing, and
writes a default `config.yaml` (`max_workers` = CPU count). Network failures are
best-effort: setup continues.

**`sha256` and the lockfile.** Declaring `sha256` hard-verifies the download and is
right for *pinned* release assets. Most tools here (the EZ tools, SIDR `latest`)
ship from rolling URLs, so hard-pinning would break `setup` on every upstream
release. Instead `setup` writes `tools/tools.lock.json`, after every fetch,
recording the sha256 + size + source of every ready binary — including those
obtained outside the manifests (`cli._EXTRA_BINARIES`, today hayabusa) — an audit
trail of exactly which tool builds ran.

Besides `tool` sources, `setup` also fetches (best-effort, all optional at run
time): the **offline geo assets** for the web/netstat origin columns
(`fetch_web_assets`: db-ip country + ASN lite mmdb, Tor exit list → `assets/`),
the **YARA signature-base** ruleset (`fetch_yara_rules` →
`assets/yara/signature-base/`), the **YARA-Forge** `extended` package
(`fetch_yara_forge` → `assets/yara/yara-forge/`, one file per source repository
whose licence is in `FORGE_LICENCES`), the **awesome-lists** (§13), **LOTTunnels**
(§13) and **hayabusa** (version-stamped release asset resolved via the API →
`tools/hayabusa/`). Missing assets degrade gracefully (country `?`, no Tor tag,
bundled-rules-only YARA).

**The EZ tools need a .NET runtime they do not carry.** Their builds come from
`https://download.ericzimmermanstools.com/net/<Tool>.zip`, which targets .NET 10.
Each build names what it needs in `<Tool>.runtimeconfig.json`, and .NET rolls
forward only within a major. `downloader.missing_dotnet` reads those files and asks
`dotnet --list-runtimes`; `setup` and `run` print each missing major with the tools
that need it and where to get it (`run` before phase 0; `setup` then exits 1).
AmcacheParser has no .NET 4 build, so the engine uses one family for all of them.

---

## 9. Adding a parser — step by step

### A. Python handler (preferred for SQLite / INI / text / binary carving, or when the reference tool is Python-2)

1. Create `handlers/win_<artifact>.py` (or `lin_<artifact>.py`) with `def run(ctx)`.
   Write `<artifact>.csv` (+ extra sub-artifact CSVs) into `ctx.out`. Column names
   from §5; time columns listed in §5.
2. Create `data/parsers/<os>/<id>.yaml`:
   ```yaml
   id: <id>
   name: "..."
   description: "..."
   os: windows
   category: execution
   source: "..."
   kind: artifact
   requires: ["relative/path/that/must/exist"]
   handler: "artifact_engine.handlers.win_<artifact>:run"
   ```
3. New category? add it to `scheduler._CATEGORY_DIR`.
4. Regenerate the atlas (`python -m artifact_engine.core.atlas`) and update the
   parser counts the docs state (`test_docs_parser_and_profile_counts_are_current`
   says which).
5. Add a unit test (build a tiny fixture under `tmp_path`, call the handler with
   `_ctx(...)`, assert on the CSV).

### B. External binary (compiled tools with no Python equivalent: the EZ tools)

1. Create `data/parsers/<os>/<id>.yaml` with `tool` + `command` (list form).
2. Single output → `--csvf <id>.csv`. Multi output → `short: <id>`.
3. Verify the release `asset` name (`gh api repos/<repo>/releases/latest` or the
   API URL) so `setup` resolves it. Pin `sha256` if you can.

Decision rule: **handler when the format is parseable in Python or the reference
tool is Python-2 (won't run on 3.10) — reimplement it natively and credit the
author. Download a binary only for heavy compiled tools.**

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

`detect` uses `any_of`/`all_of` of `exists`/`glob`/`dir_name` clauses (`dir_name`
= regex the candidate FOLDER NAME must match, case-insensitive — for
convention-based drops). `machine_name` strategies:
`parent_dir | dir_name | file | acquisition`. Profiles load in file-name order and
the first match wins.

### Memory images (`windows_memory` / `linux_memory` profiles, `core/memory.py`)

**Staging.** A memory image is one file, usually at the case root, so it cannot be
the machine. `pipeline.detect` (full runs only, never `aeng lateral`) calls
`memory.stage_images`, which gives each image a sibling folder `<stem>_memory/`
holding `memory.image` (the image's bare file name -- a pointer, never a path) and
`memory.name` (the stem, read by `machine_name: {strategy: file}`). The profile is
an ordinary `exists: memory.image` clause. The image is never moved, copied or
linked; phase 0 hashes it where it lies and prunes the unit folder.

What counts as an image: extension in `IMAGE_SUFFIXES` (`.raw .mem .vmem .lime
.dmp .mddramimage`) AND at least `MIN_IMAGE_BYTES` (256 MiB) for `.dmp`, which is
also a process minidump, a quarter of it for the others. `.img`/`.bin` are left out
(as often disk images). Looked for at most two folders down: deeper, `MEMORY.DMP`
inside an extracted `Windows/` is a crash dump. Rules:

- two images with one stem in one folder: the first (sorted) keeps the unit, the
  second is reported, never analysed under the first one's name;
- a folder is a unit by its POINTER, never by its `_memory` name (an image zipped
  as `X_memory.zip` extracts into a folder of that name);
- a disk tree (`$MFT`, `Windows/System32`, UAC `[root]`) is not searched: an image
  there is reported as not analysed and nothing is written into the evidence;
- an existing folder of the unit's name that is not a unit is never adopted (a
  pointer written into it would prune the analyst's files from custody);
- `pipeline.detect` reports any staged unit detection did not reach.

**Which OS** (`core/memory_os.py`). Right after staging, `memory_os.classify` reads
the image once, in 64 MiB blocks, for a Windows kernel's PDB name (Volatility's
`KERNEL_MODULE_NAMES` + `.pdb`) and for Linux banners (`Linux version X.Y.Z ...`,
counted where they start). A banner and no Windows name means Linux; anything else
is Windows -- with a WARNING naming both when both appear (a Windows host running
WSL2 or a Linux VM holds a banner; a Linux hypervisor with Windows guests holds a
Windows name), and saying how to overrule it. The answer is a file written once,
`memory.linux` (the most frequent banner) or `memory.windows`; renaming one into
the other overrules it. `profiles/linux_memory.yaml` detects `memory.image` AND
`memory.linux` and sorts before `windows_memory`; `memory_os.check_profiles` warns
when a profile override breaks that. This lives outside `core/memory.py` because
the Windows memory handlers import that module, and editing it would re-run their
parsers on every memory case.

**Which parsers.** A memory unit queues only the parsers that require
`memory.image` and are of its own OS (`scheduler._applicable`); a disk machine
queues none of them. Each Volatility parser is one plugin
(`handlers/mem_volatility.py`, `handlers/mem_linux.py`), all `depends_on` the
unit's info parser (`art_mem_info` / `art_linmem_info`), so the kernel's symbols
are resolved once. `mem_findings` depends on the tables it reads.

**Running Volatility** (`mem_volatility`):

- It runs from the engine's interpreter when importable (`sys.argv[0]` reset:
  under `python -c` it is `-c`, which Volatility parses as `--config`), else a
  `vol` on PATH, else the parsers skip.
- The child runs with UTF-8 forced (`PYTHONIOENCODING`/`PYTHONUTF8`): a Python
  child whose stdout is a file on Windows encodes with the ANSI page and dies on
  the first name it cannot encode. Stdout goes to a file the handler writes itself,
  not via `procs.run` (which is in every handler's fingerprint closure).
- Volatility's CSV renderer escapes with a backslash, doubling every backslash in
  a value; the handler rewrites the table through `csv.reader(escapechar="\\")`
  before saving it, so paths are searchable.
- A plugin that exits non-zero keeps NO table (a partial one would read as the
  whole answer).
- When automagic finds no kernel ("Unable to validate the plugin requirements"),
  `art_mem_info` fails saying so and every other plugin SKIPS naming it
  (`kernel_found` reads `art_mem_info`'s `.done` marker): one error, not 44. A
  plugin that declines the Windows build ("This version of Windows is not
  supported") or, once the info parser has read the kernel, cannot be validated or
  raises saying it is unsupported, is a skip naming Volatility's reason -- a
  coverage gap, not a failed run. Not when automagic logged an exception
  ("Automagic exception occurred": a locked image, a dropped volume, a
  MemoryError): that stays an error, "could not read the image" (`kernel_gap`).
- Volatility prints only "unexpected situation" and keeps the exception for
  `-vvv`, so plugins start through a launcher (`mem_volatility._LAUNCH`) that hooks
  `CommandLine.process_exceptions` to write the exception's words on one marked
  stderr line; the error message carries them.
- A plugin that times out is ended with every process it started
  (`procs.kill_tree`, §12): in a Windows venv `python.exe` is a launcher, and
  killing it alone leaves Volatility running with the scratch file open.

**Linux images.** The `linmem_*` plugin parsers (all but
`art_linmem_process_network`, which joins their tables) reuse `mem_volatility`'s
child, scratch file and un-escaping (`mem_linux.run_plugin`), with
`--remote-isf-url` at a public index of prebuilt ISFs, because a Linux kernel's
symbols come from its own debug package. `art_linmem_info` (`linux.boottime` plus
the banner) runs first; when it fails (no ISF for the kernel, or offline) it says
so with the banner, and the rest skip naming it. `linux.sockscan` and `linux.kmsg`
are not shipped (they raise on recent kernels); `linux.library_list` repeats
`linux.elfs`. `lsof` and `sockstat` run the engine's own plugins
(`volplugins/aeng_linux.py`, loaded with `-p`), which read each process's file
table once instead of once per thread (several times faster, the same rows);
Volatility's own runs when the engine's fails with an error other than a timeout
(`mem_volatility.with_stock`).

**Outputs and naming.** A memory unit's `.db`/`.xlsx` are written BESIDE the
image, as `<folder>/<unit folder>.db` (`Machine.outputs_at`, read through
`Machine.out_base` and `Unit.output`); `report.txt`, the CSVs and the
consolidation marker stay inside the unit. They are named after the unit folder,
not the host, so each output pairs with one unit however it is renamed -- which is
how phase 0 skips them (`X.db`/`X.xlsx` beside a folder `X` holding `memory.image`)
and how `aeng sweep` finds them at the case root (`sweep.find_case_databases`,
which otherwise treats a root `.db` as the case's own state unless the root's
`run.json` names that unit). After phase 3, `memory.name_memory_units` renames a
Windows unit to the most frequent `COMPUTERNAME` in `art_mem_envars.csv`;
`memory_os.name_linux_units` takes the host in `SESSION_MANAGER` from
`art_linmem_envars.csv` (never the literal `unix` GNOME writes there on RHEL 7, and
not `HOSTNAME`, which containers set to their id). A renamed unit may share its
folder's parent and name with that host's disk, which are the keys
`consolidate.plan_units` merges VSS by, so a memory unit is never a merge
candidate.

**Findings** (`handlers/mem_findings.py`) read the unit's tables, never the image,
and write `alert_mem` (one row per alert, all rules in one table, ranked high >
medium > low) and `art_mem_processes` (one row per process with its story and the
`suspicious` flag). Every rule tolerates a missing table, and each missing one
becomes a `coverage` row. Calibrations that matter when changing a rule:

- `peb_masquerade` compares paths reduced: Volatility calls a path spoofed when the
  kernel's and the PEB's spellings differ (`\Device\HarddiskVolumeN` vs `C:` vs
  `\SystemRoot`, case), which is one file written two ways. `-`/`N/A` are absent
  values, not paths.
- A carved process is `hidden_process` (high) only when psxview still sees its
  threads, else `carved_process_not_in_list` (medium); carved bytes that are not a
  printable name are not a process.
- "No VAD at the image base" is how a protected process looks to
  hollowprocesses: medium. An RWX private region with no PE header is `low`.
- `suspicious_threads` writes a row per thread AND per reason, folded to one alert
  per process; a process whose every thread starts at base 0x0 is `low`.

**YARA in memory** (`handlers/mem_yara.py`): `lin_yara._compile_rules` (the disk
scan's set) compiled once, saved to a temporary file and passed to
`windows.vadyarascan` as `--yara-compiled-file` (a `file:` URI), through the
engine's copy of the plugin (`volplugins/aeng_windows.py`), which renders each
match as it is found and, where Volatility's own would stop the scan on an empty
mapping, marks the missing bytes from the match's range. `alert_mem_yara` is one
row per (pid, process, rule) with the count, five samples and the rule's meta.
Ranking in mem_findings, in order:

1. a match inside a security product is `low` (its memory holds its signatures).
   The products are an editable asset, `data/assets/security_processes.txt`
   (process-name prefixes, read at run time), plus `security_processes.local.txt`,
   gitignored (`data/assets/*.local.txt`), for a name the repository must not
   carry;
2. a forensic acquisition or collection tool (`_ACQUISITION`: FTK Imager, winpmem,
   DumpIt, Magnet/Belkasoft RAM capture, Velociraptor) is `low`, or `medium` when
   another rule flags the process -- an intruder runs these too;
3. a match in a process another non-YARA rule flags at medium or above is `high`
   (so `_yara_rules` runs last);
4. a match in a content-holding process (`MemCompression`, `Registry`, browsers;
   stems compared allowing for the 14-character ImageFileName) is `low`;
5. else the rule's score.

mem_findings re-reads the security lists itself, so adding a product re-ranks
without a new scan.

Sigma over memory processes is in §14.

### Loose drops (`weblogs` / `fortigate` / `evtx` profiles)

Logs don't always arrive inside an acquisition (a hosting export, a firewall
export a sysadmin hands over). Convention: drop them in a folder named
**`<kind>`** or **`<kind>-<label>`** at the case root; each folder becomes its
own machine and consolidates into its own `.db`/`.xlsx`:

```
C:\Cases\case-01\
  uac-server1-.../                  <- normal acquisition
  weblogs-www.example.com\          <- Apache/nginx access logs
    www_example_com.log             <- any file name works
    vhost-ssl\access.log.1.gz       <- subdirs + rotations too
    EXPORT_2026.zip                 <- zipped exports (any name) auto-extracted
  fortigate-site01\                 <- FortiGate/FortiOS key=value logs
    LOGS_FW_2019.zip
  evtx-dc01\                        <- loose Windows event logs
    Security.evtx                   <- canonical channel names
    rdp\Microsoft-Windows-...%4Operational.evtx    <- subdirs too
```

**Input contract (naming is the trigger).** A drop is recognised purely by the
FOLDER NAME matching `(weblogs|fortigate|evtx)(<num>|[-_]<label>)?`
(case-insensitive: `weblogs`, `weblogs2`, `weblogs-www.example.com`,
`fortigate-site01`, `evtx-dc01`) and being non-empty. There is deliberately **no
content heuristic**: sniffing folders for "looks like a log" would misfire against
the KAPE/UAC detection. Two delivery shapes converge on the same machine:

- **already a folder** (`weblogs-x/` with loose logs, subdirs, rotations and/or
  inner archives): detected directly; inner containers (`.zip/.tar.gz/.7z`, any
  name) are opened in place by phase 1c (one nested level, idempotent);
- **a container at the case root** (`weblogs-x.zip`, `.tar.gz`, `.7z`): phase 1
  extracts it to `weblogs-x/`, which then detects identically -- unless a
  non-empty `weblogs-x/` the engine did not make is already there (§2,
  Extraction).

A folder named off-convention (`web-logs/`, `apache/`) is **not** picked up.
Standalone `.gz` rotations stay compressed and are streamed. File discovery is
`iter_access_files`' fallback: when the evidence has no `[root]/` and the standard
`var/log` bases yield nothing, the whole tree is offered (`error*`, configs,
containers, non-CLF text and the tool's own outputs excluded; binary files sniffed
out by a NUL byte; `.csv` kept for the fortigate parser via `csv_ok`).

- **weblogs**: `art_web_access` (full timeline), `art_web_metrics` (audit
  aggregations, `web_metrics.html`, see [WEB_METRICS.md](WEB_METRICS.md)) and
  `alert_web` (SigmaHQ web rules + the analyst's `web_suspicious.txt`, §14) run
  over every file (non-CLF lines parse to 0 rows). Format = Apache/nginx
  CLF/combined (IIS W3C would be a new parser).
  - **The logs are parsed once.** `art_web_access` is the single pass; the other
    two `depends_on` it and read `art_web_access.csv` back through
    `_webcommon.iter_records`. That is legitimate only because the CSV is a
    lossless round-trip of a `Record` (on an access-log row the first eleven
    columns are the ten slots plus the source file; the trailing
    `tls_protocol`/`tls_cipher` are filled only on mod_ssl rows, which the readers
    skip), and the header is CHECKED against the reader's copy, so a moved column
    falls back to the raw logs instead of mapping a referer onto a user-agent. The
    raw-log fallback is deliberate and tested: `art_web_access` can be absent,
    skipped, or removed by an analyst avoiding a huge CSV, and a web attack view
    that silently reported nothing then would be the worst outcome. The price is
    the dependency: the readers start when `art_web_access` is done on that unit.
  - **A big timeline is read in slices** (`handlers/_webshard.py`): over 256 MB,
    `art_web_metrics` reads 128 MB ranges of whole rows (no field holds a line
    break, so any offset moved to the next newline starts a row) in up to four
    processes, folded back in FILE order. Each slice counts with no ceilings and
    the merge applies them, which is exact because every ceiling keeps a key only
    if there was room when it was first seen; the one ceiling that is not like
    that (`_MAX_IPS` drops the whole request from every count) makes a merge that
    reaches it count again in one pass. `alert_web` stays one pass (its rows
    tie-break on the order (rule, IP) pairs first match), and the raw logs are
    never split.
  - **X-Forwarded-For**: behind a reverse proxy the connecting `%h` is the
    frontend, so a trailing `X-Forwarded-For="…"` field is parsed and its leftmost
    hop becomes the row's `source_ip`; the proxy is kept in `edge_ip`. XFF is
    client-settable, so it is extracted only from the tail after the combined
    fields, where a URL or UA can't reach. A LogFormat that logs it unquoted right
    after the proxy (`%h %{X-Forwarded-For}i %l %u …`) is read from the fields
    before `%l %u`, and Debian's vhost_combined (`%v:%p %h %l %u …`) parses with the
    vhost dropped: up to four extra fields before `%l %u`, whose leftmost address
    is the client (`_webcommon.parse`).
- **fortigate**: `lin_fortigate` probes each file's first line for the FortiOS
  shape and builds one timeline (`art_fortigate.csv`, category network):
  `timestamp_utc` from `eventtime` (any FortiOS epoch precision), glued records
  split, and `reason` = utm_<subtype> for firewall detections (blocked / high
  risk), admin_login[_failed], auth_failed, sslvpn_session -- `suspicious` on all
  but the VPN sessions, which are context. Raw syslog (`date=… key="value"`) and
  the **FortiAnalyzer CSV export** (one record per line, each field a quoted
  `key=value` cell, no header; parsed with the csv module, inner doubled quotes
  stripped) are both read.
- **evtx** (os `windows`): loose Windows event logs with no acquisition around
  them. The **whole event-log toolchain runs unchanged** — EvtxECmd per channel,
  hayabusa — because `detector.prepare_evtx_drops` (right after detection)
  synthesises `<evidence>/Windows/System32/winevt/Logs`: every `*.evtx` in the
  drop is **hard-linked** into it (copied only if linking is refused) and its
  original path removed, so the drop holds each log once. An original is unlinked
  only once its bytes are confirmed at the staged path (same inode, or the same
  bytes compared in full on the copy fallback -- not the same size: event logs
  grow in fixed chunks). An unstaged file (a basename collision, a second export
  of one channel) is left alone, warned about on every run and not parsed; a copy
  cut short is removed. Keep the canonical channel file names (`Security.evtx`,
  `Microsoft-Windows-Sysmon%4Operational.evtx`): EvtxECmd selects by name, while
  hayabusa sniffs content. Use one folder per host. Unlike the other drops this one
  **is** a host: the machine is renamed from the folder to the host its events name
  (`Computer` field, `detector.name_evtx_drops`) as soon as phase 3 finishes, so
  every output and the lateral graph carry that one name. It is idempotent and
  repeated by `pipeline.detect` and at the top of `lateral.build`, because `aeng
  lateral` re-detects from scratch.

---

## 10a. MCP server and sweep

### MCP (`aeng mcp`, `core/mcp_tools.py` + `mcp_server.py`)

`core/mcp_tools.Workspace` holds every tool -- reading (cases, machines, tables,
read-only SQL, findings, report, sweep, lateral) and launching (`aeng run` /
`aeng lateral` as a child process with the server's interpreter, its output kept
in a ring buffer for `run_status`, one per case). `mcp_server.build` only
registers those methods with the official SDK's FastMCP, so the logic is tested
without the SDK, which is an optional extra (`[mcp]`, in its own venv: it pulls
starlette/uvicorn). A `ToolError` reaches the client as an error result whose
message says what to do instead. stdout is the protocol, so logging goes to
stderr. The SQL is guarded three times: only a statement starting
`SELECT`/`WITH`, an authorizer allowing read actions only, and a `mode=ro` open; a
progress handler interrupts it after `SQL_SECONDS`. Answers are capped
(`MAX_ROWS`, `MAX_CELL`, `REPORT_CHARS`) and paged, for the context of a local
model as much as a large one.

A case is one folder name under a root (`p.parent == root` after resolving), and
every file a tool opens must resolve inside the case, so a junction in the
evidence is not followed. A SQLite path on a share is written `file:////server/...`
(SQLite refuses the authority form `Path.as_uri` gives). Work does not overlap
(`_refuse_busy`): no run or sweep on a case while a run or sweep is on it, on a
folder inside it or around it -- a run deletes and rebuilds the databases a sweep
reads. A sweep walks the case in a thread of the server, folding hits into
per-(machine, table, column, value) counts; the call waits `SWEEP_WAIT` and
answers either the result or a `sweep_id` for `sweep_result`.

### Sweep (`core/sweep.py`)

Machines are `sweep.find_case_databases`: a `.db` with a run's outputs beside it
(`report.txt`, or `run.json` -- one level down for a merged host) or a memory
unit's. Evidence SQLite files are not machines.

`--raw` (`sweep.raw_machines` + `core/rawgrep.py`) reads, for each machine, the
folder its `.db` sits in: the files under it less the engine's outputs
(`CSVs`/`JSONs`/`TXTs` trees and, in any folder holding a `run.json`, the run's
own files and the `.db`/`.xlsx` named after a machine), less the folders of other
machines inside it (an unmerged snapshot) and of memory units (`--memory` reads
those images), without entering a linked folder. Every file but a gzip one is
split into `memgrep.CHUNK` ranges searched by one process pool
(`rawgrep.workers`, up to twelve) with `memgrep.scan_buffer`, so one huge $MFT and
fifty thousand small logs share the workers; a gzip file is one task, inflated by
hand (`rawgrep._inflate`: `gzip.open` drops what it inflated when the stream is
cut short), member after member, in pieces of at most `CHUNK`. Other compressed
containers (`rawgrep.COMPRESSED`) are counted and passed over. Damage inside a
member loses only the last `rawgrep._SALVAGE` bytes of input before it. Two
databases in one folder read its evidence once, under the name its `run.json`
gives; a machine whose database could not be opened still has its evidence read.

---

## 10b. Staying current (`aeng update`)

`setup` and `update` answer different questions. **`setup` fills gaps**: the tool,
database, list and hayabusa fetchers return early when the file is already there.
The two YARA syncs are the exception: `fetch_yara_rules` re-syncs on every call,
and `fetch_yara_forge` checks the release on every call. **`update` refreshes what
has gone stale**, through a `force` flag on the same fetchers.

Sigma mirrors (see [CUSTOM_DETECTIONS.md](CUSTOM_DETECTIONS.md)):

- `sigma_rules_repo` set: `update` mirrors the analyst's own Sigma rules
  repository (`sync_custom_sigma`) into `assets/sigma_custom/` and hayabusa's
  `rules/aeng_custom/`, after the hayabusa refresh;
- `sigma_disk_repo` set (the default): `update` mirrors that fork's `aeng` branch
  (`sync_disk_sigma`, a shallow sparse clone in `assets/.sigma_disk_repo/`):
  `rules/windows/{process_creation,file,registry,network_connection}` into
  `assets/sigma_disk/`, `rules/web` into `assets/sigma_disk_web/` (for
  `alert_web`), `rules/linux` into `assets/sigma_disk_linux/` (for
  `alert_log_sigma`), each with only its own lines of `not-adaptable.txt`.

Those folders belong wholly to the mirror; an empty setting removes them (and the
clone).

- **The engine** fast-forwards the checkout (`cli._update_engine`). Dirty tree,
  detached HEAD or local commits ahead of origin stop it with an explanation and
  no change. `git` runs with `GIT_TERMINAL_PROMPT=0` so a missing credential fails
  instead of hanging. The version is re-read **from the file** after the pull.
- **A rule set is synced, not downloaded.** `fetch_yara_rules` deletes what
  upstream withdrew (a retired rule is usually retired for firing on benign
  files). Only files a previous sync wrote are eligible, listed in
  `.aeng-signature-base.json`, so an analyst's own rules in the same folder
  survive. Same for `hayabusa/rules`; `hayabusa/config` is spared.
- **YARA-Forge: a licence gate and a split.** `fetch_yara_forge` reads the release
  tag from the redirect of the download link (no API call) and skips the download
  only when the tag matches `.aeng-yara-forge.json` and every file listed there is
  on disk. The package holds about 40 rule sets, one per source repository, each
  quoting its licence; a set is kept only when its repository is in
  `FORGE_LICENCES` (others are named in the log). The signature-base set is
  skipped (synced separately). Each kept set is written to its own file with the
  package's `import` lines and compiled file by file, so one rule this yara cannot
  compile costs only its repository. The manifest records the release, the
  package's SHA256, and each file's repository, licence and rule count.
- **A rule file is read back after it is written** (`_unreadable`): an antivirus
  quarantines or locks a file for the malware strings its rules quote. The syncs
  name such files in a warning; YARA-Forge records them under `blocked` instead of
  `files`, so they do not count as missing (setup would otherwise download the
  release again every time). `aeng update` passes `retry_blocked`, which is how an
  excluded folder gets its rules back.
- **Destructive steps happen after the download.** The archive is fully in hand
  before the old exe or rule tree is removed (`fetch_hayabusa`).
- **Compare before fetching.** hayabusa's version is on its exe name, compared
  against the GitHub release tag; an unknown local version counts as out of date.
  db-ip is re-cut monthly and stamps the cut it wrote (`<db>.mmdb.ym`).
- **Report what moved, not what was attempted.** The geo row hashes before and
  after and says `current (unchanged)` when the bytes came back identical.

---

## 11. Testing

```
python -m pytest -q          # from the repo root
python -m ruff check src/ tests/
```

CI runs both on every push and pull request (`.github/workflows/ci.yml`), on
Windows, against Python 3.10 and 3.13: CPython behaviour differs between the two
ends of the supported range. Every fixture is synthesised; nothing out of a real
case belongs in the suite.

**The museum regression** (opt-in, not in CI) runs the engine over the
[DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum)'s public
samples: real hives, event logs, Prefetch, SRUM, Search and the rest from dozens
of Windows builds, dirty hives and torn databases among them.
`tests/museum_layout.py` puts each sample where a KAPE collection has it, one
machine per source and version (its docstring says how to fetch and unpack the
samples, which are never committed); then

```powershell
$env:AENG_MUSEUM = "<case>"
python -m pytest -q tests/test_museum.py
```

re-parses the case with `--force` and asserts that the run exits 0 with no parser
error, and that every machine holding a file the test's `_FED` table names gets
rows in the tables that file feeds.

**Linting.** The rule set is ruff's default plus what the config names, so `dev`
pins a **minor range** (`ruff>=0.16,<0.18`): the default moves between versions,
and "ruff is clean" means something only when everyone runs the same range. CI
runs ruff 0.17. `pyproject` ignores only `S110`/`S112` (try-except-pass/continue,
the shape of best-effort parsing over evidence); anything else is an inline
`noqa` with the reason. The config adds **`DTZ`** (naive datetimes) and **`E501`**
(`line-length = 110`). `_web_report.py` and `lateral_report.py` are exempt from
E501 via `per-file-ignores`: they emit HTML/CSS/JS as literal strings, and
re-wrapping them would edit the page the analyst opens.

Where the tests are: `tests/test_parsing.py` covers argv building, idempotency,
output-name cleaning, consolidation, the doc checks (§1 counts, §5 date columns,
the run-summary version) and many handlers; `test_scheduler.py` the pool planning
and topo-order; `test_lateral.py` the logon graph; `test_console.py`,
`test_extractor.py`, `test_hashing.py`, `test_arrival.py` the UX, extraction,
integrity and arrival phases; `test_incremental.py` the consolidation cache;
`test_field_names.py` §5's vocabulary; `test_atlas.py` the map.
`test_bundled_parsers_load` asserts every shipped manifest loads (no duplicate
filenames/ids across OS folders) and key ids are present — **add your new id
there**. Handler tests build fixtures under `tmp_path` and call the handler
directly via `_ctx(evidence, out)`.

---

## 12. Best practices & gotchas

- **Evidence is read-only.** Handlers write to `ctx.out`, and to a temp dir for a
  copy they must work on (an ESE database to repair, a SQLite one whose log must
  be applied), never beside the evidence. Open evidence SQLite with
  `handlers/_sqlite.connect_copy`: a temp copy with its `-wal`/`-journal` applied.
  `?immutable=1` reads the main file alone, and on a live collection the newest
  rows — sometimes the schema itself — are in the WAL.
- **Filename uniqueness across OS folders.** `registry._load_yaml_dir` dedupes by
  *filename* across `windows/` + `linux/` (that's how cwd overrides work).
- **Encoding.** Text artifacts (PCA, WER) are UTF-16-with-BOM: decode by BOM, never
  blindly try `utf-16` first (it guesses endianness). Binary carving (WMI) decodes
  the whole blob as `latin-1` (1 byte ↔ 1 codepoint) so NUL-delimited fields survive
  and re-encode losslessly for `struct`.
- **Never build a shell string.** Parsers get an argv list, which `procs.run`
  passes straight to `CreateProcess`.
- **Timeouts.** `timeout` applies to `command:` parsers only; `runner._run_handler`
  does not enforce it, so a pure-Python handler that runs a tool passes
  `procs.run` its own (`art_search_index`, `art_sum`), and a hang shows up as the
  scheduler heartbeat naming it. Set it realistically (SRUM/MFT are slow).
- **Ending a tool ends what it started.** On a timeout `procs.run` ends the tool
  with every process it started (`procs.kill_tree`: the processes naming it as
  parent AND created after it and before the snapshot, checked and terminated
  through one handle, snapshot after snapshot until none is new, at most 8, and
  once more after the tool itself is killed (`procs.end_rounds`)). Windows reuses
  PIDs, so `taskkill /T` is not used, and a job object is not either (a process in
  a breakaway-permitting job never joins). Ctrl+C (`procs.cancel_all`) ends each
  running tool's children before the tool, while it can still name them, without
  waiting on each.
- **Never capture a tool's output through a pipe.** `procs.run` redirects stdout
  and stderr to temp files. `Popen.communicate()` on Windows starts a reader thread
  per pipe, two threads per tool, and the parent process has been seen dying with
  ~128 live threads (below). Decode the bytes here, never via `text=True`: EZ tools
  emit non-UTF8 and a strict decode turns a good parse into a crash.
- **A parent that vanishes mid-parse is a CPython bug.** On Python 3.10 for
  Windows the parent can die with `0xC0000005` and no traceback: the cyclic GC
  runs `memory_clear()` on a `memoryview` that still has a buffer exported
  (`Objects/memoryobject.c`), leaving a view with no buffer that the next release
  dereferences. The views come from the process pool's pipes
  (`multiprocessing.connection._send_bytes` → overlapped `_winapi.WriteFile`).
  Workaround: `parse_processes: false`. `gc.disable()` only moves the crash to
  interpreter shutdown. Diagnose from
  `%LOCALAPPDATA%\CrashDumps\python3.10.exe.<pid>.dmp`.
- **Dirty ESE databases.** ESE DBs collected live (SUM `.mdb`, the Search
  `Windows.edb`) are in a dirty-shutdown state; SumECmd refuses them yet exits 0.
  `art_sum` copies them to a temp dir and runs `esentutl /r` (with `/d` on the
  copy) + `/p` before SumECmd. SIDR reads a dirty `Windows.edb` as it lies, so
  `art_search_index` runs it there first and takes the repaired-copy route only
  when SIDR fails, with a warning; Windows 11's SQLite `Windows.db` is always read
  from a copy.

### Idempotency and re-runs

- **The marker.** Success writes `ctx.out/.<id>.done` holding a fingerprint of the
  manifest core plus, for a Python handler, the source of its **whole transitive
  first-party import closure** (`runner._handler_closure`, walked with `ast`). A
  present marker with the same fingerprint → `cached`, unless `--force`. Editing a
  shared helper re-parses everything that reaches it; the closure reaches
  `core.runner`, `procs`, `models` and `logging_setup`, so a cosmetic edit to any
  of those re-parses the whole set: batch core changes. The package's
  `__version__` line is left out (`runner._module_source`), so a release alone
  re-parses nothing.
- **Dependencies.** A parser whose `depends_on` parser has a newer marker -- it
  completed again, earlier in this run or in an earlier one -- is re-run forced:
  its tables were built from the old ones. A dependency that ran and ended skipped
  or failed changed nothing.
- **Assets** (`core/asset_state.py`, outside `runner` because every handler imports
  it). Indicator lists and rule sets are not in the fingerprint. The assets a
  parser's code or command line names in full are hashed once per parse pass, the
  first time a task needs that set, and kept in `.<id>.assets` after each `ok` run
  (`-` when it reads neither a list nor `internal_networks`, so a list that appears
  later counts). A parser cached on its code whose assets changed re-runs, forced,
  with its dependents. The IP-origin databases and the Tor list are not followed.
  See [CUSTOM_DETECTIONS.md](CUSTOM_DETECTIONS.md).
- **A result that never landed is not marked.** A parser writes into a private
  `.work_<id>` dir which is then merged into the category folder; if a file cannot
  be moved (the analyst has last run's CSV open in Excel), the run is `error`
  naming the file and **no marker is written**.
- **What a re-run no longer writes is removed** (`core/outputs.py`). A run records
  each top-level name it merged and its modification time in `ctx.out/.<id>.outputs`;
  the next `ok` run removes a recorded name it did not produce if the file is still
  exactly the one recorded (`write_csv` writes no file for zero rows, so a
  detection that stopped matching would otherwise keep last run's table). Names
  are compared without case; a file changed since is another parser's and stays; a
  `skipped` or `error` run removes nothing but records what it merged (and, on a
  parser's first run, its declared outputs), so the next `ok` run cleans a partial
  table; a locked file stays in the record and is retried. A parser with no record
  yet is judged by the names its manifest declares directly in `{out}`: one it did
  not produce, last modified before this run began, is removed. Because an `ok`
  run can remove a table, `art_usn` and `art_sum` fail when their tool exits
  non-zero without writing one.
- **Renamed parsers** name the old id under `replaces:` (`{old_id: [names it wrote
  in {out}]}`); each `ok` run of the successor removes those names whatever their
  modification time, unless the successor itself just wrote one, then the old
  record and `.done`. One it cannot remove (open in Excel) ends the successor's run
  `error`, with no marker.
- **Removed parsers** with no successor, or folded into one in another category
  folder (which `replaces:` cannot reach), are listed in
  `data/retired_parsers.yaml` (`{id: {os, category, outputs}}`, globs allowed).
  `core/retired.sweep`, first thing in `scheduler.run_all`, retires each the same
  way in every machine of its OS: names, `.outputs`, `.done` and `.assets`. Never a
  loaded parser's: an id a parser still has is skipped, and so is a name a loaded
  parser of that folder writes. An entry can also name a table a live parser
  stopped writing. A file it cannot remove keeps the record, is retried next run
  and is an `error` of that id.

### Consolidation

- **No size filter.** Every CSV goes into the `.db` and, when asked, the `.xlsx`.
  Only sheets beyond Excel's hard limits (1,048,576 rows / 16,384 cols, e.g. a
  multi-million-row MFT or USN) are left out of the `.xlsx`. Table/sheet names are
  clamped to 31 chars. A CSV with no header (a tool that wrote nothing for a log
  with no hits) → no table.
- **Every value as written** (`core/tableload.py`). A CSV is read once with the
  `csv` module into a staging database beside the output
  (`.<unit>.aeng-stage.db`, removed after), each column judged a batch at a time,
  then copied into its table by one `INSERT ... SELECT` that gives each value its
  column's type. Only an empty cell is NULL (`NA`, `NULL`, `None` stay words); a
  column is INTEGER or REAL only when every value reads back as the text it was
  (`0001`, `+0100`, `1.50`, `-0.0`, integers next to floats, a value past 64 bits
  keep the column TEXT); `True`/`False` stay words. A column where a host has no
  value at all is TEXT there. A line with more fields than the header has no
  column to go to: it is not in the table, and it is COUNTED -- `report.txt` names
  the tables, the run's verdict is incomplete, and the consolidation marker keeps
  the count for a cached re-run. Duplicate or empty header names are named as
  pandas would (`Unnamed: 1`, `a.1`). A merged unit stages each volume as TEXT and
  types the union once; a column is a number only when every volume's is.
- **Outputs.** `emit_db` (on) / `emit_xlsx` (off by default) pick what is built.
  Every sheet is read back out of its table (an `.xlsx`-only build loads into a
  scratch `.<unit>.aeng-merge.db`), so no table is held whole in memory. The `.xlsx`
  pass dominates consolidation time (xlsxwriter writes cell by cell), so
  `emit_xlsx: false` is the biggest speed-up. The `.db` is rebuilt every run and
  opened with `synchronous`/`journal` `OFF` (a derived artifact).
- **Parallel.** Across units, a **process pool** (the `.xlsx` pass is GIL-bound).
  Inside a unit with more than one table, each CSV -- in a merged unit, each
  artifact's volumes, folded -- is loaded by a worker process into a database of
  its own under `CSVs/.aeng-parts/` and copied into the `.db` by SQLite, in the
  order a serial build writes them, so names and contents are the same. A unit
  gets the workers the units leave (`max_workers` divided by the units
  consolidating at once; one with `parse_processes: false`). The biggest single
  CSV is the floor. A failure costs only its table; parts are removed when the
  build ends, however it ends.
- **Never write a sheet with `DataFrame.to_excel`.** The workbook is opened in
  xlsxwriter's `constant_memory` mode, which flushes a row the moment a later one
  is touched; a column-by-column writer loses every column but the first.
  `_sheet_open` + `_append_rows` write whole rows in order. Hand xlsxwriter Python
  natives: it falls back to `float()` for types it does not know, which rounds a
  `uint64` Amcache ID, and refuses NaN.
- **A locked output degrades, it does not stop**: a locked `.db` still produces the
  `.xlsx`, and the reverse; the unit is reported in `broken_units` and gets no
  marker.
- **Indexes and views** (`core/dbnav.py`, once every table is written; in a merged
  build after the `VACUUM`). A table of `INDEX_MIN_ROWS` (100,000) or more is
  indexed on its time columns (`dbnav.time_columns`: the `_utc` ones, else the
  names an external tool uses or a bare `timestamp`, else `_local`; four at most)
  and on its pivot column (`_KEY_COLUMNS`, `_KEY_PREFIXES`). `db_indexes: false`
  leaves them out, and is part of the unit's fingerprint. Three views are built
  when their tables exist: `v_alerts` (the same definition of a finding as
  `report.txt`, `findings.finding_columns`), `v_logons` (Security 4624/4625/4648 or
  `art_logins` in one shape) and `v_timeline` (those two and the sources in
  `dbnav._TIMELINE_SOURCES` in one UTC order -- SQLite's datetime() applies a
  value's offset; an alert table timed only by a `_local` column, an empty time
  and one before 1980 stay out). An index or view that cannot be created is logged
  at debug and skipped. Whatever lists a `.db`'s contents (`findings`, `coverage`,
  `sweep`, the MCP `list_tables`) asks for `type='table'`, and the `.xlsx` pass
  reads only the tables it wrote, so a view's rows are never counted twice. A new
  view goes in `dbnav.create_views`.

### Merging a host's shadow copies (`merge_vss`)

With `avoid_vss: false` every `VSS<n>` is its own machine, so a host with ten
snapshots produces eleven databases. `merge_vss` (default **on**) folds them into
one unit per host (a memory unit of the same host stays a unit of its own, §10):
`consolidate.plan_units` groups machines by *(collection folder, host name)*, and
`_build_merged` writes `<coll>/HOST.db` beside `C/` and `VSS1/`. The per-volume
`CSVs/` are never touched — merging produces a consolidated *view* — and
`lateral.py` keeps reading the CSVs per volume.

- **Artifacts are paired by their path under `CSVs/`**
  (`EventLogs/art_evtx_security.csv`), not by basename: two artifacts sharing a
  basename in different categories stay two tables.
- **Deduplication happens in SQLite**: the volumes are appended to a staging table
  and collapsed with `GROUP BY <every non-provenance column>`, bounded by disk
  rather than RAM, with `temp_store=FILE` for the sorter.
- **The key is the whole row, deliberately.** A cleared log restarts its record
  IDs, so an identifier key would merge two different events. Whole-row means the
  worst case is "a duplicate survives", never "an event is lost".
- **Provenance columns are excluded from the key**, sniffed from the data (a value
  embedding the volume's own path), not a name list: EZ tools write the parsed
  file's full path into every row, and with it in the key nothing deduplicates.
- **`volumes`** records which volumes carried each surviving row, in volume order.
  `WHERE volumes='VSS3'` is "what does only this snapshot still hold", and
  `report.txt` gains a contribution table with that count per volume.
- **VACUUM at the end** of a full build (dropping the staging table only frees its
  pages to the free list); skipped on an incremental build.
- Outputs a previous *unmerged* run left inside `VSS<n>/` are **reported, never
  deleted**. `write_stale_list` puts their exact paths in
  `<case>/stale-outputs.txt`, one per line and nothing else, rewritten every run
  and truncated once nothing is stale. A hand-written filter gets this wrong: the
  same folders hold outputs the run does rebuild.

---

## 13. Shared detection pieces

The parsers themselves -- what each reads, writes and depends on -- are in
`docs/atlas.html` (§4b) and `aeng list-parsers`; this section and the next keep
the design of the pieces several parsers share.

### Community threat lists (`handlers/_awesome.py`)

Reads the mthcht/awesome-lists CSVs (MIT) that `setup` and `update` fetch into
`assets/awesome/`. They are ENRICHMENT everywhere: a parser without them keeps its
own structural detectors and loses only the tool name and the reference.

What makes them usable is `metadata_tool_type`. A large share of the entries are
`greyware_tool` (PDQ, RMM agents) and fire constantly on a managed estate, so a
consumer FLAGS what the list calls `offensive_tool` and REPORTS greyware.

Patterns are a shell-glob dialect (`*foo*`, `Live_*`, a bare name) translated to an
ANCHORED regex by `_awesome.to_regex`. The anchoring is the trap: the list carries
`\Defender` as a backdoor's task name, and matched as a substring it covers every
Defender task on every healthy machine.

**`_awesome.match` is indexed.** It scans every entry and does not stop at the
first hit (it is looking for an `offensive` one further down), which per value is
one regex per entry. Most patterns have shape -- no `*` at all, or `*X` ("ends
with X") -- so `Patterns` indexes them as a set, one trie regex over the REVERSED
suffixes, and one alternation for the rest, and answers *could anything match*
before the scan runs. The scan still decides WHICH entry matched (list order,
`offensive`); the index only ever says no. Its one dangerous failure is saying no
where the scan would say yes -- a detection lost in silence -- so the
classification is exact, and two tests hold it there.

Only the lists the engine has an artifact to match are fetched, each with a
consumer: the services list feeds `art_service_installs`, the scheduled-task list
`art_task_installs`. Deliberately absent: the user-agent list (it would swamp the
curated `web_suspicious.txt`) and the named-pipe / mutex lists, which need live
handle enumeration no collector here performs.

EZ Tools coverage is complete for disk triage: EvtxECmd, RECmd, AmcacheParser,
AppCompatCacheParser, PECmd, SrumECmd, MFTECmd ($MFT + $J), SBECmd, LECmd, JLECmd,
RBCmd, SumECmd, RecentFileCacheParser. Deliberately excluded: bstrings / rla /
VSCMount / iisGeoLocate (utilities, not artifact parsers) and SQLECmd (a generic
map-driven framework).

### Exfiltration command lines (`core/lol_exfil.py` + `handlers/_exfil.py`)

LOLExfil's `endpoint_detection_patterns` are loose globs written for people.
`lol_import exfil` runs `lol_exfil.to_regex` once, when it generates the asset:
tokens in order, a later one possibly inside a longer word; `a|b` inside a token
an alternative, ` | ` with spaces the shell's pipe, ` | *` a pipe into anything; a
trailing `(comment)` dropped; a bare first token also matches with `.exe`. Prose
(`via`, `with`, `OR`...) and patterns with fewer than 5 fixed characters are left
out. The asset stores each regex and its `literal` -- the longest fixed run every
match contains -- so the run only compiles and searches. The regexes carry no
leading `.*?` (a lookbehind keeps the word edge), no `.*` at either end, a bare
`*` between words is one lazy gap, and a pattern whose literal is not in the line
is never run (a long script block line must cost milliseconds).

`_exfil.collect` first reduces the input to distinct lines (per source and
account, a text split into its lines, each capped at 2,000 characters) with a
count and first / last UTC time. Sources: `cmd_hunt` on Windows (PowerShell
history, the live response's Pslist on the live volume, scheduled tasks, service
ImagePaths, Windows PowerShell 400/800 HostApplication, PowerShell Operational
4104 ScriptBlockText (less module manifests) and 4103 Payload, Sysmon 1 --
`handlers/_commands.py`; Security 4688 is not read, its table runs to hundreds of
MB), `alert_exfil_commands_linux` (shell history + UAC `ps`) and
`alert_mem_exfil_commands` (mem_findings' process assembly). One table, one
header; per command line and tool the most telling match is kept (`exfil_action`
high, `bulk_transfer_or_staging` / `remote_destination` medium, `tool_execution` /
`tool_configuration` low), and mem_findings raises each memory row as an
`exfil_command` alert. On Windows the same distinct lines also go through every
`suspicious_tools.txt` category into `alert_suspicious_commands` (categories joined
with `+`).

### Remote-access and tunnel domains (`core/lol_tunnels.py` + `handlers/_domains.py`)

LOTTunnels is GPL-3.0, so `downloader.fetch_lottunnels` (from `setup` and
`update`) downloads the repository archive, `lol_tunnels.from_zip` reads only the
`_lottunnels/Binaries/*.md` pages, and the derived list is written to
`assets/lottunnels/tunnels.yaml` -- gitignored and excluded from package data,
never committed. Its `files` are each command's program and each `Full_Path` name
as `<name>.exe`, less carriers (`ssh`, `curl`, `python`, `docker`...), scripts and
names two tools claim; `win_rmm` reads it after the two LOLRMM lists.
`_domains.Matcher` normalises the domains of `rmm_lolrmm.yaml` and that list once:
`*.x` is `x` and below, another `*` part of one label, ports and paths dropped,
placeholders, IPs and shared hosts (`github.com`, `*.amazonaws.com`, suites like
Zoho) left out; the earliest claim names the tool. `alert_remote_access_domains`
(depends on `art_browser`) matches the host of every `art_browser_history` /
`art_browser_downloads` URL and, outside VSS, every name in the live response's
DNSCache, one row per tool, domain, source and user.

### Process network (`handlers/_procnet.py`)

One table shape, one row per socket with its owner and the owner's parent, and one
row per process that holds no socket -- so it is also the host's process table.
Written by four parsers with one header, each reading its own source and importing
the join, so no parser depends on another's output layout:

- `art_process_network_lr`: Velociraptor Pslist + Netstat, or ListeningPorts (the
  live response reads its processes / netstat JSON for its own flags and
  `correlation.json` but writes no table of them);
- `art_process_network` (UAC): `ss`/`netstat`, `ps`, `/proc/<pid>`,
  `hash_executables`; a socket several processes share is a row per process;
- `art_mem_process_network`: mem_findings' process assembly + netscan, or netstat;
- `art_linmem_process_network` (`handlers/mem_linux_network.py`):
  `art_linmem_pslist` + `psaux` + `process_spoofing`'s binary, sockets from
  `art_linmem_sockstat` (IPv4/IPv6 only, once per process, descriptor and socket);
  the account is `uid N`.

Ranked public, then internal (`internal_networks`), then private, then no peer,
then the processes with no socket; public peers get the offline
country/origin/ASN. A memory image has no hashes and UAC no SHA256, and only
Velociraptor gives `elevated`, `signature` (Authenticode `Trusted`) and `signer`:
those columns stay empty rather than guessed.

---

## 14. Sigma engines (`core/sigma_engine.py`)

`core/sigma_engine.load_rules()` compiles every rule to a SQLite query with
`pysigma` + `pysigma-backend-sqlite` (cached). The table the query reads is
substituted on the query's own shape (`_retable`), not the backend's placeholder,
because the backend changed it between major versions (`FROM <TABLE_NAME>`, then
`FROM logs`) and a query left on the backend's default table matches nothing --
which reads like a quiet host. A shape this build does not recognise raises and is
counted as skipped, and a ruleset that compiled NOTHING is a warning. The
dependency is capped at `<3` for the same reason. A field a table does not hold is
added as NULL (`_run_rule`): a condition on it is never true and its `NOT` is
NULL, so it can cost a match but never make one. `informational` rules are dropped
everywhere (context, not alerts).

Each loader below lives in its own module because the others are in other Sigma
parsers' fingerprint closures.

### Linux logs (`lin_sigma` → `alert_log_sigma`)

Rules: the analyst's fork as `aeng update` mirrors it into
`assets/sigma_disk_linux/` (less its `not-adaptable.txt`), else the bundled
snapshot (`data/sigma/linux/`, pinned in `data/sigma/VERSION`). Run over the **raw
UAC logs**, not the consolidated `.db`:

- Rules route by logsource: auditd / process_creation / network / file → the
  **auditd** table; everything else → the **syslog** table. Unbound "keywords"
  are mapped onto a `message` column as `LIKE` substrings; syslog rules that name
  a `service` are constrained by the parsed `proc`, so a broad keyword (cron's
  `REPLACE`) can't match unrelated daemons.
- **auditd** is flattened: records grouped by serial, hex EXECVE args decoded,
  syscall number→name, `Image`/`CommandLine`/`CurrentDirectory`/`User`
  synthesised so process_creation rules match. `audit.log*` is read newest
  rotation first, each file on its own (the serial is unique only within one
  file), capped at 500 k lines.
- **syslog** (auth/syslog/messages/secure incl. `.gz`; dated archives skipped) is
  the most RECENT 500 k lines, read from EOF (`_lincommon.tail_lines`), smallest
  files first so a multi-GB `messages` can't crowd out auth.log/secure. More
  archive would buy no more window, only more decompression: lifting it needs a
  time window, not a wider pattern.
- **The process table** (`lin_sigma._process_rows`): every command of every shell
  history (`lin_bash.iter_history_timed`; a line split into the commands it chains
  with `|`, `;`, `&`, `&&`, `||` outside quotes and groups, a `#` comment dropped,
  and the commands inside its `$(...)`, backquotes and `(...)` added) and every
  process UAC's `ps` captured, with its parent from `/proc`. A bare command name
  is written `Image` = `/name`, the form `Image|endswith: '/curl'` expects. Only
  the process_creation rules read this table, in addition to auditd; keyword and
  auditd-record rules never see a typed command. A command typed and the same one
  seen running are two facts: `source` says `art_shell_history` or `processes`.
- The file_event rules also run over `art_bodyfile` (`TargetFilename`, regular
  files and links, in gated batches) and the network_connection rules over
  `art_process_network` (`Initiated` as alert_win_sigma's, ports as integers, no
  `DestinationHostname`).

`alert_log_sigma.csv` → `Detections/`, level-sorted: one row per rule, source and
distinct text (one per rule and source for the bodyfile and network rows), with
`count` and the earliest and latest match as `first_seen_utc` / `last_seen_utc`
(§5).

**Coverage depends on the collected logs.** auditd-record rules need auditd with
execve auditing; syslog rules need the relevant service logs. The process_creation
rules also read the shell histories and `ps`, which see what was typed and what
was running, but not a command run by a service with no shell. To get more out of
Sigma, collect auditd (execve) and / or Sysmon-for-Linux in UAC.

### Web (`alert_web`, `sigma_engine.load_web_rules()`)

Rules: SigmaHQ's `rules/web` -- the analyst's fork as `aeng update` mirrors it
into `assets/sigma_disk_web/`, less the rules its `not-adaptable.txt` lists, else
the bundled snapshot (`data/sigma/web/`) -- over Apache/nginx access logs: the
UAC's `var/log/apache2|httpd|nginx`, any the server config names elsewhere, and
the loose `weblogs` drop, through the shared `iter_records` pass (§10). Only the
**webserver** rules: the `category:proxy` rules target OUTBOUND forward-proxy logs
and, on inbound access logs, their exact-UA matches fire on old browsers and
Googlebot, so the loader skips them.

Each request a rule could match is loaded into an in-memory `web` table whose
columns are the Sigma webserver field names (`cs-method`, `cs-uri-query`,
`cs-user-agent`, `sc-status`, …), so the rule SQL binds directly; `keywords` map
onto `message` = the raw request URI. An absent UA/referer (`-`) is NULL (so
`IS NULL` filters work), status is an INTEGER. Rows stream in 100 k batches;
matches aggregate to ONE row per (rule, client IP) -- `count`, first/last seen,
sample URI, offline IP origin -- because every request is already in
`art_web_access`.

**The prefilter** (`core/sigma_prefilter.py`): a request enters the table only if
some rule could match it. It reads each compiled rule's WHERE clause and derives,
per column, literals one of which every match must contain (a LIKE's longest fixed
run; for OR, both sides'; for AND, the narrower side; text preferred over an
equality like `cs-method = 'GET'`). A clause it does not recognise -- `NOT`, `IS
NULL`, a number, any other operator, a column name that does not resolve to one of
the table's (without case, as SQLite resolves it) -- yields nothing, and a rule
left with nothing reads every request. The literals are matched as one
trie-shaped regex per column over the lowered value. `tests/test_sigma_prefilter.py`
checks, for every bundled rule and on rows built from its own patterns, that each
row it matches passes the gate.

**`web_suspicious.txt`**, the analyst-editable indicator list (scanner UAs,
web-shell filenames, backup leaks, miners, CVE fingerprints no Sigma rule has),
runs in the same pass: `label = regex`, one per line, read every run through
`handlers/_indicators.py`. Each hit is a row like a Sigma one -- rule
`web_suspicious.txt: <label>`, level medium, one per label and source IP. Path
indicators match the path+query (`path?query`, so `$` is the end of the path) on
served (200) requests only -- probes would be most of the table -- and UA
indicators at any status. Keep additions low-FP: anchor to a web-executable
extension or a specific tool, never a bare `shell.` (matches `shell.png`). The
list is asked first for the fixed text its regexes need (`core/regex_literals.py`,
read off `re`'s own parse tree: `/\.(env|git)\b` needs `/.env` or `/.git`), as one
trie over the lowered request, and the regexes run only for requests that pass (a
regex with no such set, or whose set passes most requests, runs on every one);
where a regex offers several sets, the first 2,000 requests measure which lets
fewest through. The answer is the regexes' own.

### Windows tables (`core/sigma_wincat.py` + `handlers/win_sigma.py` → `alert_win_sigma`)

The SigmaHQ rules that ask about a program, a file, a registry value or a
connection, evaluated over what the other parsers already wrote. NOT over EVTX
(hayabusa does that, `alert_hayabusa`, with SigmaHQ's originals) and NOT over
memory (`alert_mem_sigma`, below). One row per (rule, source), with the same
header as `alert_log_sigma`: level, rule, source, mitre, first_seen_utc,
last_seen_utc, count, match, rule_id.

| source | table | Sigma category | fields |
|---|---|---|---|
| `prefetch` | `art_prefetch` | process_creation | `Image` = the `FilesLoaded` entry ending in the executable's name, `\VOLUME{...}` and Windows 7's `\DEVICE\HARDDISKVOLUMEn` read as `C:` (none: not evaluated) |
| `amcache` | `art_amcache_*_files` | process_creation | `Image`, `Hashes` = `SHA1=...`, and the file's version resource as Sysmon reads it: `OriginalFileName`, `Description`, `Product`, `Company`, `FileVersion` (a renamed binary keeps its original name); not a program a clean System32/SysWOW64 ships (below) |
| `shimcache` | `art_reg_shimcache` | process_creation | `Image`; not a program a clean System32/SysWOW64 ships (below) |
| `liveresponse` | Velociraptor Pslist | process_creation | `Image`, `CommandLine`, `User`, ids, parent by PPID |
| `powershell_history` / `task` / `service` | PSReadLine ConsoleHost_history, `art_tasks`, service ImagePaths in `art_reg_services` (`_commands`) | process_creation | `CommandLine` (the saved line), `Image` (its first word: the quoted or unquoted path, a bare name as `\name.exe`; a cmdlet, alias or expression in a history line is powershell.exe), `User` (profile / run-as), `ParentImage` powershell.exe for a history line that starts a program. The leading path is expanded as Windows runs it (`%SystemRoot%`, `\SystemRoot\`, `system32\`, `%ProgramData%`, `%ProgramFiles%`), a bare name resolves to System32 when the volume or the fork's `aeng/system32_names.txt` holds it there, a script is its host (wscript.exe / cmd.exe), an `.msc` is mmc.exe. Not the PowerShell or Sysmon event logs: hayabusa |
| `run_mru` / `autostart` / `jumplist` | `art_reg_run_mru` (Win+R), the command values of `art_reg_persistence` (run, winlogon_shell, winlogon_userinit, logon_script, ifeo_debugger, cmd_autorun, and an active_setup row only when flagged `suspicious`, since Windows' own StubPaths are listed too), `art_jumplist_automatic` entries with arguments | process_creation | as the saved commands above; a Run dialog entry has `ParentImage` explorer.exe and a share, URL or folder typed there is not a process; a custom jump list (tasks a program offers, run or not) is not read |
| `mft` | `art_mft` | file_event | `TargetFilename` (`C:` + parent + name; live files only, no directories) |
| `usn` | `art_usn` | file_event / file_delete | `TargetFilename` (folder from the MFT when the record has none), by `FileCreate` / `FileDelete` in the reasons |
| `registry` | every value of the hives under the volume (SYSTEM, SOFTWARE, SAM, SECURITY, each NTUSER.DAT and UsrClass.dat; python-registry), the RECmd-format `art_reg_*` tables only when no hive reads; values a clean install holds dropped (below) | registry_set / event / add | `TargetObject` (hive prefix, `ROOT\` dropped, `ControlSet00N` as `CurrentControlSet`, value name appended), `Details`, `EventType` = `SetValue` |
| `netstat` | `art_process_network` | network_connection | `Image`, `User`, `CommandLine`, addresses and ports, `Initiated` (a remote address, not LISTEN, local port not one the same process listens on), `DestinationHostname` (the name the live response's DNS cache resolved the remote address from; an alias whose CNAME leads there wins; not on a VSS volume) |

**Rules**: from the analyst's fork of SigmaHQ (`sigma_disk_repo`, its `aeng`
branch), which `aeng update` mirrors into `assets/sigma_disk/`: plain Sigma,
adapted to these tables, read for every category it holds. Its `aeng/` files come
too (`assets/sigma_disk/aeng/`):

- the rules listed in `not-adaptable.txt` are not run;
- a registry value equal to a line of `registry_baseline.tsv` -- what a clean
  install holds and a rule matches, built from VanillaWindowsRegistryHives -- is
  dropped before the rules run;
- `system32_names.txt` lists a clean System32's programs, for the saved command
  lines, and for amcache and shimcache: those say a file was there, not that it
  ran, so a listed program straight in System32 or SysWOW64 is not read as a
  process from them (it would make "Execution of Hostname" fire on every host);
  prefetch keeps it.

Without the fork (or for a category it lacks): process_creation is the set
`mem_sigma` uses; the other categories come from SigmaHQ's copy that hayabusa
ships (`rules/sigma/sysmon`), whose rules carry one extra selection naming the
channel and a condition `<it> and <original>`. The loader takes that selection out
and unwraps the condition; one it cannot unwrap without changing its meaning (a
top-level `or`, the selection named again) is skipped and counted. The analyst's
`sigma_custom/windows/<category>` rules are added as written.

**State is not an event.** Reading a disk's state with rules written for events
needs these rules of its own:

- **A path without its folder is not evaluated.** A bare `\NAME.EXE` satisfies
  `Image|endswith` and fails every `startswith C:\Windows\...` filter: a false
  "system binary outside its folder". Prefetch takes the path from `FilesLoaded`
  or skips the entry; a USN record takes its folder from `ParentPath` (which
  `art_usn` carries when the volume's `$MFT` was collected), else from `art_mft`
  by `ParentEntryNumber`, or is skipped. ShimCache's `SYSVOL\` and `\??\` prefixes
  are read as `C:\`; `\Windows\Sysnative\` as `\Windows\System32\`.
- **Not evidence:** the trees `exec_hunt` skips (the collector's own copy of the
  volume, marked by `art_collection`, and `\Windows\WinSxS`) plus
  `\Windows\servicing`, whose update payloads (`ntds.dit`, `WsmPty.xsl`, system DLL
  names) file rules name.
- **Registry state is not a change.** Many registry rules match any write to a
  key; over a hive the key is simply there, with its default. A registry match is
  kept only if the rule still needs the value: it is re-run with `Details`
  emptied, and a match that survives is dropped. Values are written as Sysmon
  writes them (`DWORD (0x00000001)`), and a hive loaded offline loses its
  `CsiTool-CreateHive-{...}` root. A rule that fires on a default of every Windows
  Server is listed in `_STATE_NOISE` with the reason.

An MFT or a USN journal can hold millions of rows: each table is streamed, the rows
a rule could match (`core/sigma_prefilter.py`) are gathered in batches of 50,000
into an in-memory SQLite table, the rules run per batch, and the matches are folded
across batches (count, first and last time, a sample of the first row). Rules with
no necessary literal read every row, also in batches.

### Memory processes (`core/sigma_windows.py` + `handlers/mem_sigma.py` → `alert_mem_sigma`)

SigmaHQ's `rules/windows/process_creation` -- the fork's copy when `aeng update`
has mirrored it into `assets/sigma_disk/` (without its `not-adaptable.txt`), else
the snapshot in `data/sigma/windows_process_creation` -- compiled into queries
against a `proc` table built per unit from pslist/psscan/pstree/cmdline/getsids,
with the Sigma field names (`Image`, `CommandLine`, `ParentImage`,
`ParentCommandLine`, `User` -- service SIDs spelled `NT AUTHORITY\...` as Sysmon
writes them -- `ParentUser`, `ProcessId`, `ParentProcessId`).

Paths go through `mem_findings.drive_paths` first: Volatility gives some in device
form (`\Device\HarddiskVolumeN\...`) or as `\SystemRoot\...`, and the rules expect
the drive letter Sysmon logs. The letters come from the image's own
object-manager links (`art_mem_symlinkscan`) and NtSystemRoot (`art_mem_info`);
the one inference, for a volume with no link, is that a path continuing into the
system root's directory is on the system root's drive; anything else keeps its
device form (a device path read as-is makes "System File Execution Location
Anomaly" fire on system binaries).

The published bundle leaves out the few upstream files that hold a term the
project's publication filter blocks (kept on the maintainer's machine through a
local git exclude); `data/sigma/VERSION` records the count.
