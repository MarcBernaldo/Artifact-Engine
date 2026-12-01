# Artifact-Engine — Architecture & Contributor Guide

Single-sheet context for the project. Read this and you have enough to extend it.
DFIR triage tool: it takes a folder of acquisitions (KAPE on Windows, UAC on
Linux), extracts them, detects each machine, runs a set of forensic parsers in
parallel, and consolidates everything per machine into `.db` (+ `.xlsx` when `emit_xlsx`) +
`report.txt`.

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
aeng sweep -p <dir> -q <value> --raw             # ...and of every evidence file (AE-135)
aeng list-parsers          # every loaded parser (id, os, cmd/py, description)
aeng list-profiles         # every loaded detection profile
```

`aeng` == `artifact-engine` == `python -m artifact_engine`. Flags: `-c config.yaml`,
`-v` verbose.

**Where the config comes from** (`config.config_candidates`): the tool's own folder
first, then the current directory, each reading `config.yaml` then
`config.local.yaml`, with later files overriding earlier ones key by key. The current
directory is skipped -- config, `parsers/` and `profiles/` alike -- when it is the case
folder or inside it (`Config.trust_cwd`, v0.7.202, AE-109), and a value that cannot be
used is a `ConfigError` (exit 1), not a default kept in silence.
Searching only the cwd — what it did until v0.6.3 — made the settings depend on
where you were standing: launched from a case folder, or from the right-click menu
whose working directory is not yours, the file beside the tool was never found and
the run fell back to defaults whose `avoid_vss` is the opposite of a typical
config. That is a different acquisition, not a different preference, so
`cli._log_config` now names every file applied and the flags they resolved to, and
`aeng setup` writes its starting config beside the tool rather than wherever it was
invoked. The tool folder is identified by the `pyproject.toml` next to `src/`, so
an installed wheel never adopts whatever sits above `site-packages`.

**Current state**: 202 parsers (120 Windows / 82 Linux), 7 detection profiles.

---

## 2. Pipeline (cli.py `cmd_run`)

| Phase | Module | What it does |
|------|--------|--------------|
| *(before 0)* Arrival | `core/arrival.py` | Ask every delivered container (case root and drop folders, and since v0.7.129 the `Velociraptor/<zip>` sub-collections phase 1b opens, at the root or one level down, unless they came out of an extraction) that no run has opened whether it has finished arriving (v0.7.82). A `<archive>.sha256` seal -- what the Artifact-extract collector writes -- must match, whatever the two files' ages and whichever was copied first; an unsealed archive must have gone unchanged for `settle_seconds`. With no window (`0`, the default) there is nothing to wait out and the archive is opened whatever the clocks say, because a file just written can carry an mtime *ahead* of the clock that reads it (measured on Windows: 452 of 3,000 writes under Python 3.10, none under 3.13) and a share is stamped by the file server's clock. What has not arrived is neither hashed nor extracted -- it is listed in `waiting_acquisitions`, keeps the run `incomplete`, and a later run opens it. This runs BEFORE phase 0 because phase 0 is append-only: a file hashed mid-copy would stay in the custody record under the hash of a truncated file, and an archive extracted mid-copy stays `partial` for good, since extraction is the phase a re-run skips. |
| 0 Integrity | `core/hashing.py` | SHA256 of every original file that has arrived → `traces.txt` (one it cannot read, or a folder it cannot list, is written there as `NOT HASHED`, kept out of `traces.csv` so the next run tries it again, and makes the run incomplete -- v0.7.201, AE-104) (before touching anything else; what is still arriving is left for a later run, see the row above). Append-only: a later delivery is hashed into its own dated section rather than rewriting a chain-of-custody document. **An extraction destination is not an original** (v0.7.49) and is pruned by the marker phase 1 writes into it, or by the note (`.aeng_extract_failed`) it writes before the first member and removes only once the marker is there (v0.7.201, AE-103: a run killed mid-extraction left a tree with neither, hashed as originals next run) — on the first run there is none and nothing is pruned, which is the premise this phase rests on; on the second run a plain walk called every extracted file an original. Measured on a real case: 21 recorded acquisitions became 120,029 "new originals" on the next run, ~50 GB re-hashed, and the 21 rows that mattered buried under a hundred thousand derived ones — each of which came out of an archive already recorded here. A tree with neither (loose evidence the analyst copied in) is still hashed -- except a memory unit folder (`<stem>_memory/`, holding `memory.image`, v0.7.88), which holds only a pointer and outputs and is pruned; the image it points at lies beside it and is hashed there. A unit rooted AT the case root (a machine detected there, or a live volume merged with its snapshots in `<root>/C`, `<root>/VSS1`) writes its outputs there too; phase 0 reads the engine's own `run.json` files (at the root, or one level down for the merged layout) and skips exactly the names the engine writes for that unit (`report.txt`, `findings.csv`, `web_metrics.html`, `<unit>.db/.xlsx` and side files, its build marker), at the root only and without case (v0.7.132). Outputs written under an earlier name of the unit are still recorded once. The `case.db` / `case.html` (and their `.tmp`) that v0.7.200-v0.7.209 wrote at the root are left out as well, at the root only, when their bytes say they are the engine's (`core/retired_outputs.py`, v0.7.210: read as plain bytes, never opened with SQLite; a `.tmp` by its name, since a killed run can leave it empty); a delivered file of either name is hashed. |
| 1 Extraction | `core/extractor.py` | Decompress acquisitions (zip/tar/7z, nested up to `extract_depth`), parallel. Phase 1c (`extract_drops`) additionally unpacks containers dropped inside loose-drop folders (`weblogs*`/`fortigate*`/`evtx*`, see §10) in place. **A destination is never re-extracted destructively**: the `.aeng_extracted_ok` sentinel skips it, and a destination that lacks the sentinel but already holds run output (`CSVs/`, `JSONs/`, `report.txt`, `.db`/`.xlsx` — at its root or one level down per volume) is *adopted* and marked — unless an earlier extraction there FAILED or was interrupted (`.aeng_extract_failed`, v0.7.128; written as `in progress` before the first member since v0.7.201): then it is reported failed again on every run and left unmarked, since adopting it recorded a failure as a whole acquisition. A machine detected over a failed or partial acquisition says so at the top of its report.txt and is named under it in run-summary (`core/leftovers.py`). The clear-and-retry-with-7-Zip path re-checks the same condition and refuses to clear such a destination. Markerless finished cases are real (extracted before the sentinel existed, or it was lost), and without those two guards one failed re-extraction deletes the evidence tree and every result under it. A third (v0.7.201, AE-101): a non-empty folder at the destination with no results and neither the sentinel nor the note is not this engine's to touch -- the archive fails, the message saying it is either an extraction an older version did not finish (delete it to extract again; before v0.7.201 nothing on disk said one was running) or files the engine did not put there (move them aside), and nothing is extracted into it or cleared (a file at the destination name fails the same way). Archives whose destinations fold to one path are never extracted together, in phase 1 or 1c: the one the sentinel names, else the first by name, keeps it, and the others are told to rename on the first run too. Since v0.7.20 the sentinel also *records how the extraction went* (`ok` / `warnings` / `damaged` / `partial`, plus the 7-Zip detail), because extraction is the one phase a re-run skips: a truncated acquisition whose verdict lived only in the run that extracted it would be reported once and then never again. `extractor.incomplete_acquisitions` turns that into the list the run summary and the exit code are built from, and `damaged_acquisitions` the smaller claim beside it that does not touch the verdict — see §2. A recorded `partial` is re-read through `extractor._claim` on every run (v0.7.86, downgrade only), so a verdict an older engine wrote from 7-Zip's exit code does not outlive the reading that produced it. **A tarball damaged part-way keeps what came before the damage** (v0.7.80). Members are written as they are read: `getmembers()` walked the whole archive first, so damage at the END cost everything at the START. Measured on a real case: two UAC tarballs, one corrupt mid-stream and one cut short, extracted to nothing; streamed, they come out `partial` with 3,273 and 22,919 files. The member being read when the stream broke is removed (a cut file carries a real name over content that matches nothing on the host), damage before the first member is still a failure, and a host with a 7-Zip still hands the archive to it. Nor is the end of tar's member loop taken for the end of the archive: `TarFile` ends it without a word on a header it cannot read (a cut between members, a cut inside a header, a corrupt checksum), so the header that ended it is recorded, and a compressed stream is read to its last byte, where gzip keeps the CRC that tar stops short of. Checked on the six whole tarballs of the same case: all six still read as whole. **What this host cannot do is said before the run** (v0.7.81), not when extraction reaches the archive that needs it: whether a 7-Zip binary exists at all (`archiver_warning`, printed before phase 0 -- measured on a host without one, four of eleven acquisitions extracted to nothing, and all four said so halfway through phase 1) and whether the CASE ROOT can hold a path past 260 characters (`long_path_warning`, printed before the first member is written). The second is PROBED rather than read out of `LongPathsEnabled`, because that key is one of two conditions -- the running executable also has to declare `longPathAware` -- so a host where the key is 1 can still fail, and it is asked of the case root rather than the machine, since a case on a mapped drive or a UNC share answers differently from `C:`. Neither aborts the run: both already report loudly when they bite, and the point is that the analyst reads them while an installer or a reboot is still a cheap fix. Since v0.7.37 a member is also dropped, counted and reported when the DESTINATION cannot tell its name apart from one already written (`_Claims`): a Linux acquisition can legitimately hold `etc/Config` and `etc/config`, which on NTFS are one path, and extracting both used to leave a single file carrying the first member's NAME and the second member's CONTENT — a hash matching neither of the two files that were on the host, reported as a clean extraction. The first member is kept whole, the second is dropped, the pair is named in the case log and the acquisition is `partial`. Whether two names collide is PROBED on the destination rather than inferred from `os.name` (an exFAT stick folds case under Linux; an NTFS directory can be flagged case-sensitive), so on a filesystem that can hold both nothing is dropped and nothing is reported. Since v0.7.73 two names are compared character by character the way the destination folds them: ASCII letters without case, and a non-ASCII character as its uppercase (its titlecase where the uppercase is two letters) only once a probe file (written and removed at once) has shown that the destination treats the two as one. Python's `casefold()`, used before, merged pairs NTFS keeps apart (`ß`/`SS`, the Kelvin sign/`k`, `ſ`/`s`, and ten more of 17 measured), dropping members that fitted. The 7-Zip *binary* fallback writes members itself and is not covered. |
| 2 Detection | `core/detector.py` | Walk the tree, match `data/profiles/*.yaml`, produce `Machine` objects (OS, collector, volumes). VSS snapshots are pruned, optionally attached as their own machines. Console labels encode provenance so a hostname is never shown bare-and-repeated: `HOST` (live disk), `HOST-VSS<n>` (shadow-copy snapshot), and a `-LR` tag when the host also carries Velociraptor LiveResponse (parsed on the live volume, not a separate machine); same-host collisions fall back to the acquisition date. A LiveResponse shipped **without** KAPE artifacts beside it matches no profile, so a reconciliation pass registers it as its own `-LR` machine (`windows_liveresponse`) — otherwise a whole host's live state would be dropped in silence. |
| 3 Parsing | `core/scheduler.py` + `core/runner.py` | One global pool runs every (machine × volume × parser) task, each task is ready as soon as its own `depends_on` dependencies on the same machine have finished (v0.7.130; before, one level at a time across every machine), and ready tasks are handed to the pools only as workers free up — `weight: heavy` parsers first, then machine by machine, so each machine's outputs are complete as it finishes (v0.7.133; before, everything was submitted at once and ran round-robin, and all machines finished together at the end). Pure-Python handlers run in a process pool (`parse_processes`, real parallelism past the GIL); `command:` parsers stay on threads, because Ctrl+C needs `procs.cancel_all` to reach their `Popen`s (handlers that run a tool themselves — hayabusa, SUM, USN, Search, memory — get the same escalation inside the worker, `scheduler._worker_init`). **A worker cannot write to the run log.** `setup_logging` runs in the parent and a spawned child starts from an empty logging config, so until 0.7.14 a handler's log call there reached a logger with no handlers at all — at best one unformatted line on stderr, never `aeng-run.log`. The runner now installs a collecting handler around the parser (only when the logger has none, which is the worker signature) and the diagnostics travel back as data on `ParserRun`: `trace` for a failure, `logs` for everything the handler chose to say. The parent replays them at the level they were raised, so `ctx.log` behaves for a handler author exactly as if it had worked there. |
| 4 Consolidation | `core/consolidate.py` + `core/report.py` | Parallel across **units** (process pool when >1 unit + `parse_processes`, else threads; live per-unit progress bars), and with `parse_processes` on a unit's CSVs load in their own process pool of `max_workers` divided by the units consolidating at once: every `CSVs/**/*.csv` (excluding any nested `VSS<n>/` subfolder -- VSS snapshots are their own machines) and LiveResponse `JSONs/*.json` → `<machine>.db` (SQLite) and `<machine>.xlsx` (same set, except sheets past Excel's row limit → `.db` only), selectable via `emit_db`/`emit_xlsx`, plus `report.txt`. A *unit* is one machine, or — with `merge_vss` — a host's live volume together with all its shadow copies folded into a single `<coll>/HOST.db`/`.xlsx`/`report.txt` with the rows the volumes share collapsed (see §12). Then a root-level `run-summary.{txt,json}` rolls up all machines. `report.txt` also carries a **Findings** section (`core/findings.py`, v0.7.23): every row the parsers flagged `suspicious` or rated in a `severity`/`level` column (v0.7.168, §5), read back out of the `.db` that was just built, in tiers — critical/high, flagged without a rating, medium, and low as one count line — and inside a tier ranked by FLAG RATE ascending — the most selective flag first, because a rule firing on most of its own table is a rule and not a finding; a table of rule hits is shown per rule, rarest first — with `table + rowid` on every row and a `findings.csv` beside the report carrying all of them with their `level` (capped per table and tier, and it says when it capped). It also NAMES the tables that have neither column (MFT, the EvtxECmd channels: an external tool's schema), because a short findings list over uncovered tables reads as a short case. Above it sits a **Log coverage** section (`core/coverage.py`, v0.7.24), read back from the `art_log_coverage` table (Windows: `win_log_coverage`; Linux since v0.7.168: `lin_log_coverage` over the parsed logs) and, on Linux, the `rotations` rows of `art_log_integrity` under it: per channel, the window it actually spans and the verdict qualifying it. It is printed first on purpose — a finding is only as good as the window it could have been found in — and is absent on a machine whose coverage parser did not run, because an unmeasured window must not render as a full one -- except on a KAPE, UAC or evtx machine, whose logs the tool is built to read: there it says `Log coverage: NOT MEASURED` (v0.7.189), since silence read as a quiet host. Beside it, a **Collection artifacts** block (v0.7.26) names the copies of the machine that live on the machine (`art_collection`) and says which of them `aeng sweep` hides by default; since v0.7.168 it prints one line per FAMILY of copies — paths that differ only in an id segment (a container layer, snapshot or task), with the trees nested inside them, and never mixing copies the sweep hides with ones it searches, so the `-` mark holds for the whole line — because a container host's thousands of rootfs copies were thousands of report lines. |
| 5 Lateral movement | `core/lateral.py` | Cross-machine logon correlation (Security 4624/4625/4648, Kerberos 4768/4769) → `lateral_movement.csv` (full edge list) + `lateral_movement.html` (self-contained force-directed graph, no libraries). Hosts matched by IP/name from `art_machine_info.json`; RDP / explicit-cred / failed / case-to-case / anonymous-logon edges flagged; external sources kept. Account labels are canonicalised (`<NETBIOS_UPPER>\<user_lower>`, so `CORP\Administrator` / `corp\administrator` / `CORP.LOCAL\Administrator` merge into one edge/actor, while a different domain stays distinct). A null-session network logon (`ANONYMOUS LOGON`) gets reason `anonymous_logon` (enumeration / SMB-relay IOC). Off-case graph nodes split by role — `server` (reached by NAME, an internal box the admin hit) vs a bare source IP, itself split into `public` (globally routable and NOT declared as the organisation's own — attacker origin / internet-facing access) and `external` (an internal host: private RFC1918/CGNAT, or any address inside a `internal_networks` range from the config, however routable — see `core/netclass.py`; a declared range reclassifies a source and loses it `rdp_public`, it never removes a row, and `lateral_movement.csv`'s `src_scope` column records which side each source was on) — so targets, internal sources and internet sources read apart; the HTML has a **public-IP-only** filter to isolate the last group in one click. The top-`_MAX_EXTERNAL` volume cap never culls an external that authenticated SUCCESSFULLY on a high-signal edge (`_HIGH_SIGNAL`: anonymous / pivot / explicit-cred / untrusted-cert / `rdp_public` / `brute_success`), so a one-shot attacker IP always stays; a peer seen only on FAILED logons never got in, so past `_MAX_BRUTE` only the loudest of a spray campaign are drawn and the rest are COUNTED in the page header (the CSV stays complete). A **routine successful inbound RDP carries no reason at all** — like a routine inbound SSH — because flagging every session on a Windows estate put 89% of edges under `suspicious=yes`; only `rdp_public` (globally-routable source) and `case_to_case` make one notable, while failures/anonymous/chains add their own reasons. RDPClient dial-outs (1024/1102) attribute their account by resolving the event's `UserId` SID through the machine's ProfileList (`art_reg_profile_list.csv`) — the channel logs in the user's session, so `UserName` is always empty. A 4769 service ticket for a host SPN (`HOST$`) is drawn source→that host rather than source→DC. **Pivot chains**: an inbound logon onto an acquired host paired with outbound activity from it by the same account within a window (X→B→Y) marks both edges `chain` and is listed in the graph's "Attack paths" panel. The HTML is interactive: direction arrows on curved edges, search by user/host, filter by mechanism (colour-coded explicit/rdp/runas/kerberos/network) and, on a separate axis, by outcome (ok/failed, a failure drawn dashed) and a UTC calendar for the time window (click a day, drag or shift-click for a range, ctrl/cmd-click for separate days, refined to half-hours at the ends; each day carries a bar for how many edges it holds) with chronological playback (v0.7.74), wheel zoom + pan, per-edge username + date labels, and a chronological timeline sidebar. VSS snapshots are skipped (point-in-time copies of the live host would duplicate every edge). Full detail: [LATERAL_MOVEMENT.md](LATERAL_MOVEMENT.md). |

Per-parser failures are isolated: one crash never aborts the run; it is recorded
in `run.json`, the machine's `report.txt`, and the root `run-summary.{txt,json}`
(per-machine ok/skip/err, slowest parser, full error list).

**An acquisition that did not extract whole is reported separately from those
counts, and changes the exit code (`2`).** It has to be, because it is the one
failure that produces no error to count: a parser whose input was cut out of the
archive does not crash, it finds nothing, self-gates, and lands in `skipped` —
beside every artifact the machine's distro genuinely does not have. A run over
half a tarball therefore ends `OK 2 | skipped 37 | errors 0`, `Errors: none`,
exit `0`, which is indistinguishable from a clean triage of a quiet host. Phase 1
records the verdict in the extraction marker (so a re-run, which skips extraction
entirely, still knows), `extractor.incomplete_acquisitions` collects it, and
`cmd_run` names the archives at the END of the run — phase 1 of a 60-machine
triage has scrolled away by then, and what gets acted on is the last screen.
Warnings alone do not count: 7-Zip finishing the job with complaints is a
different claim, and a flag that fires on the ordinary case stops being read.

**Which claim a complaint makes is read from the message, not from 7-Zip's exit
code** (v0.7.86). 7-Zip exits `2` — fatal — when a member grew between being
listed and being read, which is the *ordinary* state of a live acquisition: the
endpoint agent holds a `.lck` open, the registry holds `DEFAULT.LOG1`, OneDrive
holds a `.db-wal`. It exits `2` for an archive cut in half as well, and the code
above read the exit code, so the flag that fires on the ordinary case was firing
on it. Measured on three real cases (34 units): of the eighteen acquisitions
reported as not having extracted whole, **eight were one open file**, and one
whole case was `incomplete` on nothing else at all. So `extractor._claim` asks
the only question that matters — is content MISSING — of the message: a stream
that ended early (`unexpected end`, which is "of data" in a tar and "of archive"
in a zip) or a member that could not be read at all is `partial`.

The one complaint that is positive evidence of a whole tree is a member read
*past* the size the archive declared for it: a file still being written cannot be
truncation, which is the archive stopping early rather than a member overrunning
its own length. That is **`damaged`**, a fourth marker status — every member is on
disk and one of them is not a faithful copy. A FAILED CHECKSUM is the same claim
only once the archiver reached the end of the archive (its mild exit code),
because a cut `.zip` reports exactly `CRC Failed : <member>` about the member the
data ran out on, in the same words a whole-but-corrupt archive uses; under a fatal
exit it therefore stays `partial`, which is what v0.7.85 called it. In both cases
the exception is a member that is itself a nested container, whose subtree never
landed, so that is `partial`; a bare `.gz` or `.xz` is not a container this engine
opens, so a corrupt one costs that file. Every ` : `-separated part of a message
is asked whether it names a container, because a member name may legally contain
" : " and reading only the first part fails towards the smaller claim.

An unrecognised message is `partial` — the lists are what has been seen, not
everything 7-Zip can say. So is a detail that does not account for the whole
output: `_seven_errors` keeps four messages and 240 characters, which were a
DISPLAY cap and decide a verdict now, so when either bites it appends `_CUT_MARK`
to the text. The mark and not the length, because a marker is read back with
`.strip()`, and a cut landing on a space came back one character under the cap and
read as intact — the same evidence classified one way in the run that extracted it
and another on every run after. `damaged_acquisitions` is
reported beside `incomplete_acquisitions` and **does not change the verdict**,
but it is reported, because the two failures are opposites: a hole is quiet,
while a parser over a damaged member reads it, succeeds, and writes a table
carrying nothing that says the bytes beneath it were already wrong. A recorded
`partial` is also re-read through the classifier on every run — downgrade only,
and never past `damaged`: a recorded `warnings` was written by a 7-Zip that
reached the end of the archive, so there is no hole there to find, and reading a
recorded hole all the way down to a warning would drop it out of both lists. The
re-read cannot know whether the archiver finished, so it assumes it did not,
which is why a recorded checksum failure stays `partial`. Extraction is the phase a re-run skips, so
without that re-read a case extracted by an older engine would report a hole over
a lock file for as long as the case exists, and the only fix would be deleting the
tree and extracting the whole acquisition again to correct a sentence.

**An already-parsed parser is `cached`, not `skipped`** (v0.7.51). `skipped` is a
statement about the MACHINE — no such artifact here — and a cached parser is a
statement about an EARLIER RUN: it completed, its tables are on disk, and the marker
holding its fingerprint is the proof -- provided no parser it depends on ran after
it (v0.7.96, see Idempotency). Borrowing `skipped` made a re-run describe a
different case from the one the first run described — measured: a re-run where 198
of 308 tasks were cached reported `OK 60 | skipped 248` for a case whose first run
said `OK 258 | skipped 50`, same evidence and the same tables on disk.
`run-summary.json` describes the CASE, so a cached parser counts in `ok` and carries
its own `cached` number beside it, which is the one that says what this invocation
actually did.

**`run-summary.json` is a contract** (v0.7.78). Anything automated reads that file
and nothing should parse the log, so it carries a `schema_version`, the `engine`
that produced it (version, Python, OS and its release — no hostname: the analyst's
machine name is not something this file needs), `started_at`/`finished_at` as ISO-8601 UTC with a
`Z` beside the human `generated` line, a `duration_seconds`, and a top-level
`status` of `complete` or `incomplete`. While a run is going, and when it stops
before writing its summary, the file is a STUB (v0.7.201, AE-107): `status`
`incomplete`, `run_state` `running` or `stopped`, `stopped_in` the phase, a
`reason`, and the other keys empty. Rewritten as each phase starts and on every way
out short of the summary, it replaced a verdict that used to be written last and
never invalidated: a run that died left the PREVIOUS run's there, and `aeng mcp`
read it beside the new exit code. A full summary has no `run_state`. The version is bumped when a key changes
meaning or disappears, not when one is added — a reader that ignores unknown keys
is unaffected — and its keys had already grown once without notice (`totals.cached`
in v0.7.51; `phase_seconds`, how long each phase took, in v0.7.203, AE-112 --
`start` is the arrival survey before phase 0). It is `7` since v0.7.210:
`findings_per_host` is gone, with the `case.db` it was read from and `case.html`
(AE-131); each host's findings are in its `report.txt`. It was `6` from v0.7.202,
when `status` also turned `incomplete` for what
the run did not cover (`not_covered`, AE-108 -- a lateral output not written, a
memory image left out, a parser manifest dropped, an event log left unstaged;
each was one log line under a `complete`). It was `5` from v0.7.201, when
`status` began to turn `incomplete` for an
original phase 0 could not hash (`not_hashed`, AE-104 -- a locked file, or a
directory it could not list; before, the first aborted phase 0 with nothing
written and the second was skipped without a line). It was `4` from v0.7.86, also
a change of MEANING and not an addition: `status` no longer turns `incomplete` for
an acquisition holding a member that was copied while it was open, so a reader that
learned what `complete` covers from version 3 would be reading the new answer under
the old definition. **`status` is where the verdict is decided, once:** `cmd_run` derives
its exit code from it rather than recomputing the same test beside it, because two
expressions of one verdict are two that can drift, and the file is what somebody
reads days later while the exit code is what a script reads now.

`complete` means: at least one machine was triaged, every parser that ran finished,
every delivered acquisition arrived and extracted whole, every unit produced its
outputs, every CSV line reached its table (AE-123), every original was hashed, and
nothing was left uncovered. Six cases beyond
the obvious ones are `incomplete` on purpose -- the fifth, since v0.7.201, an original
phase 0 could not hash (`not_hashed`; a `NOT HASHED` line in `traces.txt`, AE-104), and
the sixth, since v0.7.202, anything `core/gaps.py` collected (`not_covered`, AE-108). A run that detected **no machine
at all** — the wrong folder, or an acquisition whose layout no profile covers — is not
clean; `complete` there would be a machine-readable all-clear over a case nobody
parsed. A summary that **could not be written** (`OSError`) marks itself incomplete and
carries `summary_write_error`: the exit code is derived from the in-memory dict while
what sits on disk is the previous run's verdict, which is the one disagreement this
file exists to prevent. And a **unit whose outputs were never built** (v0.7.79) —
consolidation or `report.txt` raised, or, more often, a `.db`/`.xlsx` that was locked
and silently skipped, the parsers having run fine — is carried in `broken_units` and
counts: its parsed CSVs are on disk, but the machine has no `.db`
to query, no `.xlsx` to open and no report to read, and a summary that called that
complete would send a reader to a file that is not there. It is `incomplete` rather
than an `error` because re-running rebuilds the outputs without re-parsing. And an
acquisition that **has not finished arriving** (v0.7.82) is carried in
`waiting_acquisitions` and counts: the run left it closed on purpose, so nothing
under it was hashed, extracted or parsed, and `complete` would be an all-clear over
evidence nobody has read yet. `schema_version` went to `3` for it, by the same test
as `2`: a v2 run that said `complete` may have left an archive waiting, a v3 run
cannot.

---

## 3. Layout

```
src/artifact_engine/
  cli.py                 entry point (run/setup/list-*)
  config.py              Config + path resolution (tools/parsers/profiles/assets dirs)
  models.py              pydantic manifests: ParserManifest, ProfileManifest, Tool, ToolSource
  registry.py            load + validate the YAML manifests
  core/
    hashing extractor detector scheduler runner consolidate report
    pipeline.py          the phase steps `run` and `lateral` share, so a command
                         calls the sequence instead of restating it
    sweep.py             search every machine's .db for a value, and report the
                         machines that could NOT be searched
    dbnav.py             what a SQLite browser needs from a machine's .db: indexes
                         on its big tables, the views v_alerts, v_logons and v_timeline
    sqlite_ro.py         open an engine .db read-only through a percent-encoded URI
                         (a raw path ended at a '#' and read another, empty file)
    retired_outputs.py   the case.db / case.html v0.7.200-v0.7.209 wrote at the root,
                         told apart by its bytes (never opened) from a delivered file
                         of that name; a .tmp a killed run left, by its name
    memory_os.py         which kernel a memory image holds -> linux_memory or
                         windows_memory (v0.7.113)
    memgrep.py           `sweep --memory`: every value in a memory image's raw
                         bytes, ASCII and UTF-16LE, by offset (v0.7.108)
    rawgrep.py           `sweep --raw`: the same over every evidence file of every
                         machine, gzip inflated, one hit per file with its count
                         (AE-135)
    lateral.py           phase 5: cross-machine logon graph (csv + html)
    sigma_engine.py      compile SigmaHQ rules to SQLite queries (pysigma)
    sigma_prefilter.py   what a compiled rule needs a row to contain, so
                         alert_web drops the rest before the table (v0.7.109)
    regex_literals.py    the fixed text a regex needs, asked before the regex:
                         the web_suspicious.txt gate (v0.7.110)
    downloader.py        fetch_tool() + asset fetchers for `aeng setup`
    procs.py             subprocess wrapper (timeouts, Ctrl+C cancel, whole process trees)
    progress.py          live bars (one per host while parsing, one per unit while
                         consolidating); degrades to one line when not a TTY
    console_groups.py    which machines share a console line, and its label
  handlers/              Python parser handlers (win_* / lin_*), see §6
  data/
    parsers/windows/*.yaml
    parsers/linux/*.yaml
    profiles/*.yaml
    sigma/{linux,web,windows_process_creation}/   bundled SigmaHQ rule snapshots (pinned in sigma/VERSION)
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
timeout: 600                    # seconds
on_vss: true                    # false = skip on VSS snapshot machines (heavy parsers
                                # whose output ~equals the live volume's, e.g. art_mft)
weight: normal                  # heavy = dispatched ahead of ordinary ready tasks (a long
                                # pole: art_mft, hayabusa); scheduling only, outside
                                # parser_fingerprint (v0.7.133)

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

**`source` and `kind` are documentary too**, and they are what `docs/atlas.html`
renders — see §4b. Every bundled manifest carries both, enforced by a test, and its
`kind` must agree with its table prefix (`alert_` → `alert`, `art_` → `artifact`). A
parser an analyst adds of their own falls back to an empty `source` and the kind its
prefix says; one written before v0.7.187 with `alert: detect|flag|context` still
loads, the old key dropped.
Neither is part of `parser_fingerprint` (`core/runner.py` hashes
`id/command/handler/short/subtypes/requires/tool.binary`, `retry` when set, and the
handler's import closure),
so writing either of them re-parses **nothing** — the map can be corrected on a
finished case without touching a single table.

**`provides` and `outputs` are documentary — nothing orders by them** (`outputs`
is read in one place only: the names it declares directly in `{out}` stand in for
a parser's record of what it wrote until it has one, see Idempotency). Ordering comes
from `depends_on` alone (`scheduler._topo_order` / `_levels`; `registry.
_check_dependencies` warns about an id that doesn't exist). So declaring
`provides: [amcache_csv]` and expecting another parser to wait for it does
*nothing* — name the producing parser in `depends_on` instead, as `exec_hunt`
does with `art_amcache`, `art_prefetch`, `art_reg_shimcache` and the other execution parsers.

`requires` paths are relative to the **volume root** (e.g. the `C` drive folder, or
the UAC root). They gate triggering; the handler/tool should still no-op cleanly if
the artifact turns out to be absent or empty.

---

## 4b. The atlas (`core/atlas.py` → `docs/atlas.html`)

The overview of every parser — where it reads from, what its tables hold, which
folder they land in — is **generated from the manifests**, not
written beside them. It was a hand-written page once: accurate the day it was written,
ageing from the next parser on, with nothing in the repository to notice.

Every figure, row, category and acquisition card on the page comes from
`data/parsers` and `data/profiles`. `tests/test_atlas.py` regenerates it and compares
it with the committed copy, so **a parser added without regenerating turns CI red**,
and a second test fails a bundled manifest that carries no `source:` or `kind:`, or
whose `kind:` contradicts its prefix. After touching a manifest:

```bash
python -m artifact_engine.core.atlas
```

Two absences are deliberate. The page carries **no version and no date**: every commit
here bumps the version, so a stamp would mean regenerating on every commit and a red CI
on every one that forgot — and the page cannot be stale anyway, which is the whole
point. And it lists **no output filenames**: only a minority of the manifests declare
`outputs`, the rest being known to the handler alone, so what it names is the folder
each table lands in (derived from the category) and the parser id the table is named
after.

The catalogue is **two tables, Alerts and Artifacts**, split by `kind` (v0.7.187;
until then one table with three verdict labels, detect/flag/context, which did not
match the table names). An artifact that flags rows is not a third kind: its
`suspicious` rows reach the report's Findings and `findings.csv` from where they are,
and its description says what it flags. An alert's description names its fields.

It is built from the BUNDLED manifest directories, not from `Config.all_parser_dirs` —
that list starts with `./parsers`, which would make the committed page depend on the
directory the test ran in and would put an analyst's own parsers into the repository's
copy of the map. Self-contained by the same rule the other two reports follow: no
external request, no library, no fetched font. It holds no case data; every string on
it comes from the repository.

`windows_liveresponse` is on the page without a manifest behind it: a LiveResponse
collection arriving on its own becomes a machine `core/detector.py` builds, so a page
generated purely from `data/profiles` would omit an acquisition the tool accepts.

---

## 5. Naming conventions (IMPORTANT — follow exactly)

### Handler files (`handlers/`, one flat dir → need an OS prefix)
`win_<artifact>.py` or `lin_<artifact>.py`, short artifact name, exposing `def run(ctx)`
(or named functions for a shared source — `win_wmi.py` has `persistence` + `ccm_rua`).
Shared non-handler helpers use a leading underscore (`_lincommon.py`).

Examples: `win_browser.py`, `win_wmi.py`, `win_pca.py`, `win_wer.py`,
`lin_bash.py`, `lin_users.py`, `lin_tasks.py`, `lin_ssh.py`, `lin_logins.py`,
`lin_process_network.py`, `lin_machineinfo.py`, `lin_anomalies.py`.

### Table names: `<type>_<source>[_<detail>]` (v0.7.171)
Every table -- the CSV, the `.db` table and the `.xlsx` sheet share the name --
says what KIND of table it is, then where it comes from:

- `art_` -- the facts one source holds (`art_evtx_security`, `art_mft`,
  `art_reg_shimcache`, `art_log_auth`, `art_shell_history`, `art_mem_pslist`).
  A `suspicious` column may ride along (`art_persistence`, `art_users`): the row
  is a fact the parser also judged. It stays there rather than being copied to an
  `alert_` table of its own: the front page reads it where it is (`findings.py`),
  and a copy would hold the same row twice and count it twice. An inventory a
  check produces is still `art_` when it lists every entry with the verdict in a
  column (`art_linmem_check_syscall`, `art_mem_pebmasquerade`, `art_collection`).
- `alert_` -- tables whose every row is a finding, whether the engine or the tool
  made the judgement (`alert_web`, `alert_hayabusa`, `alert_log_sigma`,
  `alert_yara`, `alert_rmm`, `alert_exfil_commands`, `alert_mem`, and the
  Volatility checks that list only hits: `alert_mem_malfind`, `alert_mem_svcdiff`,
  `alert_linmem_check_creds`). The prefix is the table's kind (§4b), and
  `tests/test_atlas.py` fails a manifest whose `kind:` says otherwise.

Lowercase, `_` between words, at most 31 characters (Excel's sheet-name limit;
`tests/test_naming.py` checks). The live response's JSON files become
`art_lr_<file>`, its two verdict files `alert_lr` and `alert_lr_correlation`.
Case-level files (`lateral_movement.*`, `findings.csv`, `run-summary.*`) and the
HTML panels keep their names.

### Parser ids and YAML files (`data/parsers/{windows,linux}/` — already OS-foldered → NO OS prefix)
A parser's id is its main table, and its file is `<id>.yaml`. The three that
write several tables of different kinds keep a name of their own (`exec_hunt`,
`cmd_hunt`, `liveresponse`); `art_firewall`, `art_packages`, `art_containers`,
`art_browser`, `art_sysvol` write a family under the id's prefix.

**Ids and filenames must be unique across BOTH OS folders.** `registry._load_yaml_dir`
dedups by basename (the override mechanism: a user parser dir replaces a bundled
parser by same filename), so `windows/x.yaml` and `linux/x.yaml` would collide
and one is silently dropped. Where the same table exists on both OSes the Linux
id carries `_linux` (`alert_yara` / `alert_yara_linux`, `art_collection` /
`art_collection_linux`, `art_machine_info` / `art_machine_info_linux`,
`art_tasks` / `art_tasks_linux`); the table keeps the one name.
`test_bundled_parsers_load` guards this (every yaml → a loaded parser; no
duplicate filename or id).

Renaming a parser leaves its old tables in every case parsed before: its
manifest names the old id and its tables under `replaces:`, and the successor's
first `ok` run removes them (`outputs.retire`). Every v0.7.171 rename does.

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
category folder. So parsers of the same category running in parallel (the global
pool) can never rename each other's outputs — a `short` parser only ever touches
its own files.

### IDs
Match the artifact (`art_shell_history`, `art_wmi_persistence`, `art_evtx_security`), and on
Linux the main table the parser writes: `art_log_auth` writes `art_log_auth.csv`
(v0.7.158 renamed fifteen whose id did not say what they read). Must be globally
unique across both OS folders. A renamed parser names its old id under
`replaces:`, so the table it left in parsed cases is removed, not consolidated
beside the new one. Since v0.7.171 the file is always `<id>.yaml`; where one
table exists on both OSes the Linux id carries `_linux` (`art_machine_info_linux`).

### Field names: one concept, one column name (v0.7.185)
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
| flagged by the parser, and why | `suspicious` (`yes` or empty) and `reason` | -- | `flag` (AE-125) |
| how many times an aggregated row happened | `count` | `event.count`-like | `hits` (AE-125) |

`level` in `art_web_errors` and `art_fortigate` is the log's own level (ECS `log.level`:
`error`, `notice`, `warning`), not a rating; the Findings section tells the two apart
by value (below).

`tests/test_field_names.py` reads every handler's header with `ast` and fails on a
name in the "Was" column, so a new parser cannot bring one back -- except `host`,
`source` and `target`, which stay legitimate names for another concept (the machine
that wrote the record, the artifact a row came from, an iptables rule's target); those
renames were made by hand. Out of scope, on
purpose: the tables an external tool writes (EvtxECmd, MFTECmd, the EZ registry
tools, SRUM, Volatility, hayabusa's raw timeline, the live response's `art_lr_*`)
keep the tool's own column names, which are what that tool's documentation and
the analyst's muscle memory use; and the case-level `lateral_movement.csv` keeps
its graph-edge `src` / `dst`. Readers that a case parsed earlier can still reach
(`aeng lateral`, the art_tasks and art_pca readers) accept the old name too.

### Timestamp columns: label the basis with a suffix
A date/time column carries a `_utc` or `_local` suffix so the analyst never has to
guess the zone (no concrete TZ in the header — `art_machine_info.timezone` resolves what
"local" is for that host):
- `_utc` — value is rendered UTC: derived from an epoch (`fromtimestamp(sec,
  tz=timezone.utc)`), or for the syslog-derived columns below converted from the
  as-logged time with the host's zone: `art_logins.timestamp_utc` (its wtmp and btmp rows,
  its lastlog rows, and since v0.7.172 its last/lastb rows -- see `_local`),
  `alert_log_sigma.{first,last}_seen_utc` (AE-125: an auditd epoch, and a syslog line or
  `ps` start through the host's zone as below, empty without one; the earliest and
  latest match), `art_packages.install_time_utc`, `art_shell_history.timestamp_utc` (bash's HISTTIMEFORMAT `#<epoch>` / zsh's `: <epoch>:` prefix,
  empty where the shell recorded none), `art_log_auth.timestamp_utc`, `art_log_cron.timestamp_utc` and
  `art_log_sudo.timestamp_utc` (v0.7.147, `handlers/_syslogtime.py`: the as-logged syslog
  time with its year recovered -- the dateext rotation day, else the acquisition
  from `uac.log`, as the newest the line can be -- and the host's IANA zone from
  /etc/timezone, `timedatectl status` or /etc/sysconfig/clock; empty when no zone
  is found, or for a yearless line when neither a dateext name nor `uac.log`
  bounds its year),
  `art_bodyfile.{atime,mtime,ctime,crtime}_utc`, `art_fortigate.timestamp_utc`
  and `art_collection.{first_created,last_created}_utc` (the earliest and
  latest crtime under a mirrored tree — on a collection tree, the acquisition),
  `art_tasks.{modified_utc,last_run_utc}` (the schedule file's mtime from the
  bodyfile, and the last matching execution in `art_log_cron.timestamp_utc`, v0.7.168),
  `art_users.pw_changed_utc` (a date: shadow's days since 1970-01-01, or the text
  `change forced at next login` where that field is 0, v0.7.170).
- `_local` — passthrough of a tool or device that renders in its own local zone with
  no offset in the string: `last`/`lastb` (`art_logins.{timestamp,end}_local` on its rows
  from that text -- since v0.7.172 their `timestamp_utc` is filled too, from the host's
  zone and the latest year, not after the acquisition, whose date has the printed
  weekday; `lastlog`'s `timestamp_local` is its text as printed, which carries its offset
  and year, so its `timestamp_utc` is that moment whenever the date parses). Every
  local-to-UTC conversion here (and `ps`'s, and `_syslogtime`'s) reads the hour a
  daylight-saving change repeats as its first occurrence: a time in it may be an
  hour early, and nothing in the source says which,
  `ps` (`art_process_network.start_local`, from `lstart`), package logs
  (`art_log_pkg.timestamp_local`), the sudo log (`art_log_sudo.timestamp_local`) and the
  FortiGate's own `date`+`time` fields (`art_fortigate.timestamp_local`, alongside the
  `timestamp_utc` computed from `eventtime`).
- No suffix when the basis is source-dependent or the offset is already in the
  value: `art_web_access.timestamp` (the `+ZZZZ` offset is kept in every
  value by `_webcommon._iso_time`) and, inheriting that same basis, the aggregate
  web columns `alert_web.{first_seen,last_seen}`;
  `art_log_auth.timestamp` and `art_log_cron.timestamp` (syslog local **or** RFC3339 with
  offset — as-logged, and classic syslog carries no year either),
  `art_machine_info.boot_time` stays as-is: it is
  a key/value row sitting next to the `timezone` field, and its JSON key is a
  `core/report.py` contract.

`art_process_network` (v0.7.98) carries both start columns and fills the one its
source knows: `start_utc` from Velociraptor's `CreateTime` (RFC 3339, `Z`) and
Volatility's `CreateTime` (`... UTC`), `start_local` from UAC's `ps` as above --
and, since v0.7.172, `start_utc` from it too when the acquisition names the host's
zone (`_syslogtime.host_zone`; no zone, no guess). `alert_exfil_commands` on Linux
takes the same start for a process, and the shell's own marker for a history line.
Its `socket_created_utc` (v0.7.162) is when the socket was opened: Velociraptor
Netstat's `Timestamp` (RFC 3339, `Z`) or Volatility netscan's `Created`
(`... UTC`); UAC's `ss`/`netstat` and Linux memory give none.

A full sweep of the ~35 `lin_*` handlers confirms these are the only date-bearing
columns; the rest (anomalies/services/persistence/etc.) carry no timestamp column.
Re-run it after adding a parser — regex every CSV header in `handlers/` for a name
containing `time|date|seen|stamp|visit|exec|modif|creat|instal|latest`, and check
each hit appears in one of the three lists above.

The same sweep over the `win_*` handlers gives:

- `_utc` — `alert_win_sigma.{first,last}_seen_utc` (AE-125: every source's time in UTC,
  the earliest and latest match), `art_browser_history.last_visit_utc`, `art_browser_downloads.{start,end}_utc`
  (WebKit/PRTime epochs), `art_win_timeline.{start,end,last_modified}_utc` (Unix epoch),
  `art_wer.timestamp_utc` and `art_wmi_ccm_rua.{timestamp1,timestamp2}_utc` (FILETIME,
  whose 1601 epoch is UTC), `art_wmi_ccm_rua.last_used_time_utc` (CIM_DATETIME — its
  trailing `sUUU` offset from UTC is *applied*, not discarded), and
  `alert_byovd.first_seen_utc` and `alert_{rmm,lolbas,suspicious_tools}.{first,last}_seen_utc`
  (AmcacheParser's `FileKeyLastWriteTimestamp`, PECmd's last run, BAM/UserAssist,
  SRUM, the service key, RECmd's LastVisitedPidlMRU open time, Sysmon 1's and
  4688's `TimeCreated`, MFTECmd's `Created0x10` for an MFT record (when the file
  was created there, not an execution) and the live process start -- EZ tools
  render UTC and this
  engine passes no `--dt` offset anywhere; ShimCache's file mtime and PCA's and
  the tasks' local clocks are left out), plus
  `art_log_coverage.{first_event,last_event,gap_start,
  gap_end}_utc` (EvtxECmd's `TimeCreated` on Windows; on Linux the parsed logs'
  `timestamp_utc`, and the web access `timestamp` converted from its offset; truncated to
  the day for the two gap columns), `art_collection.{first_created,last_created}_utc` (MFTECmd's
  `Created0x10` over the mirrored subtree — on a collection tree, the acquisition
  window), `art_service_installs.timestamp_utc` / `alert_defender.timestamp_utc`
  (EvtxECmd's `TimeCreated`, verbatim) and
  `art_task_installs.{registered,deleted,last_run}_utc` (the same `TimeCreated`, off
  events 106 / 141 / 200-201; `lifespan_minutes` beside them is the difference
  between the first two and not a timestamp), and
  `art_smb_client.{first_seen,last_seen}_utc` (EvtxECmd's `TimeCreated`
  over the events aggregated into one destination),
  and `art_av_products.{first_modified,last_modified}_utc` (the earliest and
  latest `st_mtime` under an endpoint product's log directory — the window its
  logs cover, which is the figure that says whether they could have seen the
  intrusion at all), and the RECmd registry tables (UTC, as every EZ tool renders):
  `art_reg_compat_store.key_last_write_utc`, `art_reg_installed.key_last_write_utc` and
  `art_reg_persistence.key_last_write_utc`
  (the key's last write -- for the Compatibility Assistant store one key holds every
  program, so it dates the newest, not each), and
  `art_reg_file_dialogs.opened_utc` / `art_reg_recent_docs.opened_utc` (the time the
  plugin can give: the newest entry of an MRU list, empty for the others).

  One caveat on the sweep that keeps this list honest
  (`test_every_date_column_declares_its_basis_in_the_docs`): it matches the BARE
  column name, so a name already documented for another table — `timestamp_utc` is,
  for `art_logins` — passes for a new table without being listed. It also only
  looks for `time|date|seen|stamp|visit|modif|creat|instal|latest`, which
  `registered_utc` and `last_run_utc` do not contain. Those entries were added by
  hand for exactly that reason.
- No suffix, because the offset is already in the value —
  `alert_hayabusa.{first_seen,last_seen}` (hayabusa's `Timestamp`, passed through
  as written: `2026-05-19 11:22:33.000 +00:00`, and the handler renders UTC only
  because it passes `-U`, which is a flag and not a property of the column), and
  `art_mem_processes.{start,end}` with every time column of the `mem_*`
  Volatility tables (written `YYYY-MM-DD hh:mm:ss.ffffff UTC`; the process-network tables
  built from them, `art_mem_process_network` and `art_linmem_process_network`, write
  their `_utc` columns `YYYY-MM-DD HH:MM:SS` like every other source of that table,
  AE-125). Not an offset but no
  zone to state either: `art_reg_installed.install_date` is the installer's own
  `YYYYMMDD`, a date with no time, written `YYYY-MM-DD` (AE-125; anything else an
  installer wrote stays as written).
- `_local` — `art_pca.last_executed_local` (Windows writes `PcaAppLaunchDic.txt` in the
  host's zone with no offset in the string) and `art_pca_general.timestamp_local` (the
  same service's run records, written the same way: Microsoft documents neither), `art_tasks.created_local`
  (Task Scheduler `RegistrationInfo/Date`, stamped in the registering user's local
  zone) and `alert_av.timestamp_local` (every endpoint-security product here
  writes a wall clock with no offset; McAfee's is passed through in the host's
  own **locale order**, because `10/12/2021` is October or December depending on
  the machine and nothing in the file says which — Symantec's hex timestamp is
  unambiguous and is rendered ISO). All verbatim passthroughs; convert via
  `art_machine_info.json`'s timezone before comparing them with a `_utc` column.
  Since v0.7.179 that zone comes from the SYSTEM hive (`Control\TimeZoneInformation`
  of the current control set), so a disk-only acquisition and a snapshot have it
  too: `timezone` is the zone's name, `timezone_utc_offset` its standard offset
  (`+01:00`), `timezone_dst` true when the zone has a daylight-time rule and
  automatic adjustment is not switched off. A live response's zone is an
  abbreviation of the moment it was read: beside a hive's zone it is kept as
  `timezone_at_collection`; with no zone in the hive it is `timezone` itself, as
  before. Either way `timezone_offset_s` is the offset in force at collection.
- **A companion column, not a date**: `alert_av.timestamp_kind` says what the
  value beside it IS — `event` for a per-detection time, `scan_start` for a
  product that logs one time for the whole scan and no time per detection (the
  on-demand scanners). A scan start read as an event time is a wrong timeline,
  and the two cannot share a column without a column that says which.

### The `suspicious` column: `yes` or empty, never `no`
Forty-three handlers (plus `core/lateral.py`) carry a `suspicious` column — all
forty-three of the ninety win/lin handlers that do spell it out; outside those
handlers, `mem_findings` (v0.7.92) writes one
in `art_mem_processes` — and every one of them writes the
literal `yes` or the empty string — nothing else. The empty value is what makes
"show me everything flagged in this case" a single filter (`suspicious` is not
blank) across every CSV at once, and it is what the `rows.sort(key=lambda r: r[N]
!= "yes", ...)` idiom in each handler sorts on. A parser that wrote `no` for the
negative case (`art_auditd_config` did, alone, until v0.5.3) would put every one of its
rows into that filter's results.

Since v0.7.23 the convention finally has a CONSUMER: `core/findings.py` reads the
column out of the consolidated `.db` and puts the flagged rows into `report.txt`
and `findings.csv`. Until then nothing in `core/` read it at all — every parser
wrote the flag and the only way to see one was to open the database and write
SQL. Two consequences for a new parser: writing the column is now what puts a
finding in front of the analyst, and writing it too readily is now what buries
everyone else's (see the ranking below).

Since v0.7.168 it also reads the detection tables that RATE their rows instead of
flagging them: a `severity` or `level` column whose every value is a severity word
(`critical`/`crit`, `high`, `medium`/`med`, `low`, `informational`/`info`, empty).
`level` is also the log level in EvtxECmd, nginx and FortiGate output, which is
why the whole column must pass and why the `evtx_*` channels are excluded by
name. The page prints critical/high, then flagged-without-rating, then medium,
and low as a count; hayabusa's timeline is named and not counted where
`alert_hayabusa` holds it aggregated.
A parser that rates rows should use those words and no others.

`lateral_movement.csv` follows the same rule (`first_seen_utc` / `last_seen_utc`),
and `lateral_movement.html` states "all times UTC" in its header — its JS anchors
every value to UTC before parsing so the viewer's own zone can never shift the
displayed hours.

---

## 6. Python handler contract (`runner.ParserContext`)

```python
def run(ctx) -> None:
    # ctx.evidence : Path  volume root, READ-ONLY (never write here)
    # ctx.out      : Path  output folder for this category (create + write CSVs here)
    # ctx.tools    : Path  binaries dir
    # ctx.assets   : Path  rules/wordlists dir
    # ctx.machine_name, ctx.volume : str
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
the attacker: one row per failed SSH attempt (`art_log_auth`), per failed login record
(`art_logins`, its btmp rows), per request (`art_web_access`), per cron execution (`art_log_cron`). Nothing that
grows with those may be held whole — including a de-duplication set, which is why
`lin_auth` reads rotations oldest-first (`_lincommon.sort_rotations`) and
de-duplicates through a bounded window instead of remembering every event.
`sort_rotations` knows both logrotate conventions, and each of them breaks a
plain sort differently: numbered (`auth.log.2.gz`) is not monotonic past nine
rotations, and `dateext` (`messages-20260519.xz`, the SUSE and RHEL default)
sorts the file being written now *ahead* of every archive. Where an aggregate genuinely must be
kept in memory, cap it and *report* what the cap dropped (`lin_web_metrics`,
`lin_sigma`).

**Parsing XML?** Use `handlers/_xml.fromstring`, not `ElementTree` directly: it
refuses documents that declare entities. See the module docstring — SYSVOL and the
task store are written by whoever owns the DC.

**Configuration inside a handler.** `ParserContext.internal_networks` (v0.7.34) carries
the config's declared CIDR ranges into a parser worker; a handler passes them to
`core.netclass.parse`. It is the ONLY channel configuration has into a handler, and adding
it re-fingerprinted every python parser (`runner._handler_closure` hashes the whole
first-party import closure, and every handler imports `runner`) -- so the field was added
once, deliberately, rather than one field at a time. Command/EZ-tool parsers hash the
manifest only and were unaffected. The ranges themselves are not in the fingerprint:
a parser whose closure reads them (`asset_state.reads_networks`, 13 parsers) has them
folded into its `.assets` record, so changing them re-runs those parsers and what
depends on them, and an empty setting leaves every record as it was (AE-128).

---

## 7. Categories → output folders (`scheduler._CATEGORY_DIR`)

```
filesystem→Filesystem  execution→Execution  eventlogs→EventLogs
registry→Registry  systeminfo→SystemInfo
shellbags→FilesystemAccess (no parser since v0.7.161; kept for core/retired)
shell→Shell  browser→Browser  persistence→Persistence  search→Search
network→Network  processes→Processes  detections→Detections  web→Web
containers→Containers  memory→Memory
```

A category not in the map becomes a folder of that literal name. **Add new
categories here** so the output folder is named nicely. Consolidation globs
`CSVs/**/*.csv` recursively, so a new folder needs nothing else. Special case:
`liveresponse` writes to `JSONs/` (sibling of `CSVs/`, JSON-native, consolidated
from there).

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
release. Instead `setup` writes `tools/tools.lock.json` recording the sha256 + size
+ source of every ready binary — an audit trail of exactly which tool builds ran
(DFIR defensibility), without blocking updates. It is written **after** every fetch
and also covers the binaries obtained outside the manifests (`cli._EXTRA_BINARIES`,
today hayabusa): its parser is a Python handler with no `tool:` section, so walking
the manifests alone left the one downloaded executable we run unrecorded.

Besides `tool` sources, `setup` also fetches (best-effort, all optional at run
time): the **offline geo assets** for the web/netstat origin columns
(`fetch_web_assets`: db-ip country + ASN lite mmdb, Tor exit list → `assets/`),
the **YARA signature-base** ruleset (`fetch_yara_rules` →
`assets/yara/signature-base/`), the **YARA-Forge** `extended` package (`fetch_yara_forge`
→ `assets/yara/yara-forge/`, one file per source repository whose licence is in
`FORGE_LICENCES`), and **hayabusa** (version-stamped release asset
resolved via the API → `tools/hayabusa/`). Missing assets degrade gracefully
(country `?`, no Tor tag, bundled-rules-only YARA).

**The EZ tools need a .NET runtime they do not carry.** Their builds come from
`https://download.ericzimmermanstools.com/net/<Tool>.zip` (the site's `/net9/`
path is gone; a fresh `setup` against it fetched nothing), which targets .NET 10.
Each build names what it needs in `<Tool>.runtimeconfig.json`, and .NET rolls
forward only within a major, so a .NET 9 build does not run on a host with .NET 10
alone, or the reverse. `downloader.missing_dotnet` reads those files for the
installed tools and asks `dotnet --list-runtimes` (only when some tool declares a
runtime); `setup` and `run` print each missing major with the tools that need it
and where to get it, `run` before phase 0, and `setup` then exits 1. Without the
runtime every one of those parsers would fail at launch, run after run, as a
parser error. The .NET 4 builds the site also offers need no install, but
AmcacheParser has none, so the engine uses one family for all of them.

---

## 9. Adding a parser — step by step

### A. Python handler (preferred for SQLite / INI / text / binary carving, or when the reference tool is Python-2)

1. Create `handlers/win_<artifact>.py` (or `lin_<artifact>.py`) with `def run(ctx)`.
   Write `<artifact>.csv` (+ extra sub-artifact CSVs) into `ctx.out`.
2. Create `data/parsers/<os>/<artifact>.yaml`:
   ```yaml
   id: <artifact>
   name: "..."
   description: "..."
   os: windows
   category: execution
   requires: ["relative/path/that/must/exist"]
   handler: "artifact_engine.handlers.win_<artifact>:run"
   ```
3. New category? add it to `scheduler._CATEGORY_DIR`.
4. Add a unit test in `tests/test_parsing.py` (build a tiny fixture under `tmp_path`,
   call the handler with `_ctx(...)`, assert on the CSV).

### B. External binary (compiled tools with no Python equivalent: the EZ tools)

1. Create `data/parsers/<os>/<artifact>.yaml` with `tool` + `command` (list form).
2. Single output → `--csvf <artifact>.csv`. Multi output → `short: <artifact>`.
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
`parent_dir | dir_name | file | acquisition`.

### Memory images (`windows_memory` profile, `core/memory.py`, v0.7.88)

Every other unit is a directory; a memory image is one file, usually at the case
root beside other evidence, so it cannot be the machine (its CSVs would land in
the case root; its `.db`/`.xlsx` are written beside the image on purpose since
v0.7.89, named after the unit folder -- see Outputs below). `pipeline.detect` (only when `stage_drops`, i.e. a full
run, never `aeng lateral`) calls `memory.stage_images`, which gives each image a
sibling folder `<stem>_memory/` holding two small files: `memory.image` (the
image's bare file name -- a pointer, never a path, so it cannot reach outside the
folder's parent) and `memory.name` (the stem, read by `machine_name: {strategy:
file}`). The profile is an ordinary `exists: memory.image` clause. The image is
never moved, copied or linked; phase 0 hashes it where it lies and prunes the unit
folder (`hashing._iter_original_files`), which holds only the pointer and outputs.

What counts as an image: extension in `IMAGE_SUFFIXES` (`.raw .mem .vmem .lime
.dmp .mddramimage`) AND at least `MIN_IMAGE_BYTES` (256 MiB) for `.dmp`, which is also
a process minidump, a quarter of it (64 MiB) for the others (v0.7.114: a VM given
256 MB dumps a little less than 256 MiB, and was not taken). `.img`/`.bin` are left out on purpose (as often disk images).
Looked for at most two folders down: deeper, `MEMORY.DMP` inside an extracted
`Windows/` is a crash dump, not the acquisition. Two images with one stem in one
folder: the first (sorted) keeps the unit, the second is reported, never analysed
under the first one's name. Three more rules, all from the review of the first
cut: a folder is known to be a unit by its POINTER, never by its `_memory` name (an
image zipped as `X_memory.zip` extracts into a folder of that name, which used to
be skipped in silence); a disk tree (`$MFT`, `Windows/System32`, UAC `[root]`) is
not searched, because detection never descends into a matched machine -- an image
there is reported as not analysed and no folder is written into the evidence; and
an existing folder of the unit's name that is not a unit is never adopted, since a
pointer written into it would prune the analyst's files in it from custody for
good. As a last net, `pipeline.detect` reports any staged unit detection did not
reach.

A memory unit queues ONLY the parsers that require `memory.image` and are of its
own OS (`scheduler._applicable`; the OS filter since v0.7.113): the disk parsers
would only queue to skip. And the other way round since v0.7.115: a disk or
collection machine queues no parser that requires `memory.image` -- until then
every Linux machine queued the 32 `linmem_*` and every Windows machine (and VSS
snapshot) the memory ones, all to skip, and a skip is decided again on every
run (in the parent since v0.7.203, AE-111: a missing `requires` artifact is
answered without a worker). Each of the
45 Volatility parsers is one plugin (`handlers/mem_volatility.py`, and `alert_mem_yara`), all `depends_on:
[art_mem_info]` (`mem_findings`, which is not a plugin, depends on the tables it reads) so the kernel's symbols are resolved (and, for a new build, downloaded)
once rather than forty times into one cache. Two silent losses are closed there:
the child runs with UTF-8 forced (`PYTHONIOENCODING`/`PYTHONUTF8`) because a Python
child whose stdout is a file on Windows encodes with the ANSI page and dies on the
first name it cannot encode -- measured, 12 of the first 33 plugins on a real image,
`filescan` after 16 rows; and a plugin that exits non-zero keeps NO table (its
prefix would read as the whole answer). A third, found in v0.7.90: Volatility's
CSV renderer escapes with a backslash, so every backslash in a value is written
twice, and the consolidation (which reads plain CSV) put every path and command
line in the `.db` with its separators doubled -- a search for a Windows path found
nothing. The handler rewrites the table through `csv.reader(escapechar="\\")`, the
exact inverse, before it is saved. Since v0.7.91 two answers of Volatility's are
told apart from a failure: when automagic finds no kernel it can read ("Unable to
validate the plugin requirements" -- some 32-bit images, a non-Windows or truncated
one) `art_mem_info` fails with that said in words and every other plugin SKIPS naming
it (`kernel_found` reads `art_mem_info`'s `.done` marker), so the unit reports one error
rather than 44 identical ones; and a plugin that declines the Windows build it
found ("This version of Windows is not supported", e.g. cmdscan/consoles on
Windows 7) is a skip that says so, a coverage gap rather than a failed run. A
third since v0.7.117: once `art_mem_info` has read the kernel, a plugin that cannot
be validated against it ("Unable to validate", seen for scheduled tasks on an x86
XP image) or raises saying it is unsupported is a skip naming Volatility's reason,
and any other failure carries that reason (the shared launcher, see Linux images).
Not when automagic logged an exception ("Automagic exception occurred"): it
catches whatever it meets while stacking the layers -- an image another process
holds open, a dropped volume, a MemoryError -- and the plugin then says "unable to
validate" too; that stays an error, "could not read the image" (`kernel_gap`,
found by review; the Linux plugins share it). A
`.done` left by an earlier successful `art_mem_info` under an older fingerprint still
counts, which only restores the previous behaviour (each plugin fails on its
own). Stdout is written to a file by the handler
itself, not via `procs.run`, because `procs` is in every handler's fingerprint
closure. Volatility runs from the engine's interpreter when importable
(`sys.argv[0]` is reset: under `python -c` it is `-c`, which Volatility parses as
its `--config` option), else a `vol` on PATH, else the parsers skip.

Outputs (v0.7.89): a memory unit's `.db`/`.xlsx` are written BESIDE the image,
as `<folder>/<unit folder>.db` (`Machine.outputs_at`, read through
`Machine.out_base` and `Unit.output`), not inside the unit; `report.txt`, the
CSVs and the consolidation marker stay inside it. They are named after the unit
folder, not the host, so each output pairs with one unit however it is renamed --
which is also how phase 0 skips them (`X.db`/`X.xlsx` beside a folder `X` holding
`memory.image` is never an original) and how `aeng search` finds them at the case
root (`sweep.find_case_databases`, which otherwise treats a root `.db` as the
case's own state -- unless the root's `run.json` names that unit: a machine
detected at the root, or a live volume merged with its snapshots there, AE-132).

Naming: after phase 3, `memory.name_memory_units` (called beside
`name_evtx_drops`, both from `pipeline.detect` and `rename_parsed_drops`) renames
the unit to the most frequent `COMPUTERNAME` in `art_mem_envars.csv`. A renamed unit
may then share its folder's parent and its name with that host's disk and
snapshots, which are exactly the two keys `consolidate.plan_units` merges VSS by;
a memory unit is therefore never a merge candidate.

Linux images (`linux_memory` profile, `core/memory_os.py`, `handlers/mem_linux.py`,
v0.7.113). The profile is chosen before phase 3, so the image is asked first, the
way Volatility's automagic asks it: right after staging, `memory_os.classify`
reads it whole, once, in 64 MiB blocks, for a Windows kernel's PDB name
(Volatility's `KERNEL_MODULE_NAMES` + `.pdb`) and for Linux banners (`Linux version
X.Y.Z ...`, counted where they start, so one across a block boundary is counted
once and whole). A banner and no Windows name means Linux, a Windows name and no
banner Windows, neither leaves the unit Windows as before. Both is common in
either direction -- a Windows host running WSL2, Docker Desktop or a Linux VM
holds a banner; a Linux hypervisor with Windows guests, or a server with Windows
files in its page cache, holds a Windows kernel's name -- and nothing this cheap
tells them apart, so it goes Windows with a WARNING naming both and saying how to
overrule it (found by review: the first cut stopped at the first Windows name,
silently). The answer is a file written once, `memory.linux` (the most frequent
banner) or `memory.windows`, never re-scanned, and renaming one into the other
overrules it. Read once per image, at staging: 8 s for a 4 GB image, 5 min for
16 images (49 GB) on a spinning disk -- a unit staged by an older version pays
it on its next run. `profiles/linux_memory.yaml` detects
`memory.image` AND `memory.linux`; it is checked before `windows_memory` because
profiles load in file-name order and the first match wins -- which a
`windows_memory.yaml` override in a profile folder searched first would break, so
`memory_os.check_profiles` warns about a unit recorded Linux that a non-Linux
profile took. `scheduler._applicable` gives a memory
unit only the parsers of its own OS. All of this lives outside `core/memory.py`
on purpose: the Windows memory handlers import it, and editing it would
re-fingerprint their 44 parsers and re-run them on every memory case.

The 32 `linmem_*` plugin parsers (all but `art_linmem_process_network`, which joins
their tables) are the Windows ones' counterpart (`mem_linux.run_plugin`
reuses `mem_volatility`'s child, scratch file and un-escaping), run with
`--remote-isf-url` at a public index of prebuilt ISFs, because a Linux kernel's
symbols come from its own debug package and Volatility has no server to ask.
`art_linmem_info` (`linux.boottime`, which needs the symbols, plus the banner) runs
first and alone; when it fails -- no ISF for the kernel, or offline -- it says so
with the banner, and the rest skip naming it. A plugin that cannot be validated
AFTER `art_linmem_info` read the kernel is a skip (a structure this kernel lacks).
So, since v0.7.114, is one that RAISES saying the kernel is unsupported: Volatility
prints only "unexpected situation" and keeps the exception for `-vvv` (megabytes
of debug), so it is started through a launcher (`mem_volatility._LAUNCH`, shared
by the Windows and Linux plugins since v0.7.117) which hooks
`CommandLine.process_exceptions` to write the exception's words to stderr on one
marked line first; the error message carries them too. Measured on Debian 7 and
10 kernels: `kthreads` (>= 5.8 only), `capabilities` (4.19's layout) and `ebpf`
(3.2 has none) were errors and are skips.
`linux.sockscan` and `linux.kmsg` raise inside Volatility 2.28 on a 6.5 kernel and
are not shipped; `linux.library_list` repeats `linux.elfs`. Measured on a 4 GB
Ubuntu 22.04 desktop image: 32 ok, 0 errors, 16.6 min, `sockstat` the tail at
about 15. Volatility's `lsof` and `sockstat` read the open files of every THREAD,
though the threads of a process share one file table; since v0.7.163 both run the
engine's own plugins (`volplugins/aeng_linux.py`, loaded with `-p`), which read
each table once and build sockstat's network-device map once per namespace. On a
4 GB desktop image of 179 processes and 1,322 threads: sockstat 1,057 s -> 92 s
(29,332 rows -> 1,618, the same 1,618 sockets), lsof 410 s -> 93 s (80,464 ->
4,897, the same 4,897 descriptors). Volatility's own runs when the engine's fails
with an error other than a timeout; a skip (a kernel gap) is not run again
(`mem_volatility.with_stock`, shared with alert_mem_yara since v0.7.164). A plugin that
times out is ended with every process it started (`procs.kill_tree`: the
processes naming it as parent AND created strictly after it and before the
snapshot, checked and terminated through one handle, then waited for; snapshot
after snapshot until one shows nobody new (at most 8), and once more after the plugin itself
is killed (`procs.end_rounds`, v0.7.206: on a loaded host a process was still
being created as the one snapshot was taken, and survived) -- Windows
reuses PIDs, and `taskkill /T` follows the PID alone; not a job object, which a
process in a breakaway-permitting job never joins): in a Windows venv
`python.exe` is a launcher, and killing it alone left Volatility running with the
scratch file open. Every tool `procs.run` starts is ended the same way on a
timeout, and Ctrl+C (`procs.cancel_all`) ends what each running tool started
before the tool itself, while it is still there to name its children -- telling
them to end without waiting, since a child stuck in I/O on a dead share could
otherwise hold the Ctrl+C for thirty seconds per child. Naming: `memory_os.name_linux_units` (beside `name_memory_units`) takes
the host in `SESSION_MANAGER` from `art_linmem_envars.csv` (never the literal `unix`
GNOME writes there on RHEL/CentOS 7 -- v0.7.114, a unit was named "unix"); not
`HOSTNAME`, which bash
rarely exports and which Docker/Kubernetes set to the container id or pod name in
every container's processes (found by review). No Linux findings table yet.

Findings (`handlers/mem_findings.py`, v0.7.92) read the unit's tables, never the
image, and write `alert_mem` (one row per alert, all rules in one table, ranked
high > medium > low) and `art_mem_processes` (one row per process with its story and
the `suspicious` flag findings.py ranks). Every rule tolerates a missing table and
each missing one becomes a `coverage` row. Calibrated on one real server image and
five lab images, where the first cut flagged 125 of 156 processes on the server:
`peb_masquerade` compared Volatility's verdict, which calls a path spoofed when the
kernel's and the PEB's spellings differ (`\Device\HarddiskVolumeN` vs `C:` vs
`\SystemRoot`, case) -- 15 of 15 such rows were one file written two ways, so the
paths are compared reduced; `-`/`N/A` are absent values, not paths; a carved
process is `hidden_process` (high) only when psxview still sees its threads, else
`carved_process_not_in_list` (medium), and carved bytes that are not a printable
name are not a process; "no VAD at the image base" is how a protected process
looks to hollowprocesses, so medium; an RWX private region with no PE header is
`low` (296 on the healthy server, 134 in svchost). After: 2 flagged processes of
156 on the server, 1 per lab image (the acquisition tool, from Downloads).

YARA in memory (`handlers/mem_yara.py`, v0.7.93): `lin_yara._compile_rules` (the
disk scan's set) compiled once, saved to a temporary file and passed to
`windows.vadyarascan` as `--yara-compiled-file` (a `file:` URI, which is what
Volatility's resource accessor opens). Since v0.7.164 through the engine's copy,
`volplugins/aeng_windows.py`: Volatility 2.28's renderer passes a match's end
where `layer.mapping` takes a length, the mapping can come back empty, and its
StopIteration ended the whole scan -- on a Windows 10 image exit 1 at row 1,243
of 3,507, 1,529 of them affected. The engine's renders each match as it is found,
with Volatility's renderer, and on that error marks the missing bytes from the
match's own range; the text is otherwise the same. Volatility prints one row per matched
string; the kept table `alert_mem_yara` is one row per (pid, process, rule) with the
count, five samples and the rule's meta (description, score, author, reference), and the
per-string table is deleted. Measured on the real 18 GB server: 10.6 min, 733
string matches, 732 of them inside the endpoint product's own processes (its
signatures) and one in the acquisition tool -- so `in_security_product` lowers
such a match to `low` in mem_findings rather than dropping it. The products are
an editable asset, `data/assets/security_processes.txt` (process-name prefixes,
read at run time), so a product missing from the shipped list is one local line --
in `security_processes.local.txt` (v0.7.95), read after the shipped list and
gitignored (`data/assets/*.local.txt`): a product name the repository must not
carry, or one only this host has, lives there without leaving a tracked asset
modified or being lost to an update. Forensic acquisition and collection tools
(FTK Imager, winpmem, DumpIt, Magnet/Belkasoft RAM capture, Velociraptor) are a
separate list in `mem_findings` (`_ACQUISITION`, v0.7.117): their memory holds
what they copy, or the rules they run -- FTK Imager matched an `lsadump` rule and,
corroborated by a suspicious thread, ranked high. A match in one is `low`, or
`medium` when another rule flags the process: unlike a security product, an
intruder runs these too, under their own names (found by review).

Calibrated on seven lab images (v0.7.97), where 118 of ~210 matches outside a
security product were in `MemCompression` -- the compressed-memory store, which
holds pages of every process, the product's signatures among them -- and 62 in one
`msedgewebview2`. The precedence: a security product is `low`; then a match in a
process another non-YARA rule flags at medium or above is `high` (so
`_yara_rules` runs last) -- a flagged browser included; then a match in a
content-holding process (that store, `Registry`, browsers; stems compared
allowing for the 14-character ImageFileName) is `low`; then the score; and mem_findings re-reads the security lists itself,
so adding a product re-ranks without a new 10-minute scan -- matching a cut
name against the start of a longer prefix. `suspicious_threads` writes a row per
thread AND per reason, so it is folded to one alert per process (22 and 27 rows
-> 3 and 2 on two images); a process whose every thread starts at the
unresolvable base 0x0 is `low`. After: WannaCry's `tasksche.exe` is `high` by
corroboration, and the lab images went from 200 to 15 medium/high YARA alerts;
the real server is unchanged.

Exfiltration command lines (`core/lol_exfil.py` + `handlers/_exfil.py`, v0.7.101):
LOLExfil's 898 `endpoint_detection_patterns` are loose globs written for people;
`lol_import exfil` runs `lol_exfil.to_regex` once, when it generates the asset,
turning 855 of them into regexes (tokens in
order, a later one possibly inside a longer word; `a|b` inside a token is an
alternative, ` | ` with spaces the shell's pipe, ` | *` a pipe into anything; a
trailing `(comment)` dropped; a bare first token also matches with `.exe`) and
leaves out prose (`via`, `with`, `OR`...) and patterns with fewer than 5 fixed
characters. The asset stores each regex and its `literal` -- the longest fixed run
every match contains -- beside its pattern, so the run only compiles and searches.
Since v0.7.104 the regexes carry no leading `.*?` (a lookbehind keeps the word
edge), no optional path prefix and no `.*` at either end, a bare `*` between words
is one lazy gap, and a pattern whose literal is not in the line is never run: one
500-character line went from 9.6 s to milliseconds, which a 20 KB script block
needs. `_exfil.collect` first reduces the input to distinct lines (per source and
account, a text split into its lines, each capped at 2,000 characters) with a
count and first / last UTC time, which the table carries.
`cmd_hunt` (Windows, v0.7.104: PowerShell history, LiveResponse Pslist on the
live volume, scheduled tasks, service ImagePaths, Windows PowerShell 400/800
HostApplication, PowerShell Operational 4104 ScriptBlockText (less module
manifests, which declare commands and run none) and 4103 Payload,
Sysmon 1 -- `handlers/_commands.py`; Security 4688 is not read, its table runs to
hundreds of MB per machine), `alert_exfil_commands_linux` (shell history + UAC `ps`) and
`alert_mem_exfil_commands` (mem_findings' process assembly) write one table with one
header; per command line and tool the most telling match is kept
(`exfil_action` high, `bulk_transfer_or_staging` / `remote_destination` medium,
`tool_execution` / `tool_configuration` low), and mem_findings raises each memory
row as an `exfil_command` alert. On Windows the same distinct lines also go
through every `suspicious_tools.txt` category into `alert_suspicious_commands`
(categories joined with `+`), the action categories included.

Remote-access and tunnel domains (`core/lol_tunnels.py` + `handlers/_domains.py`,
v0.7.102): LOTTunnels is GPL-3.0, so `downloader.fetch_lottunnels` (from `setup`
and `update`) downloads the repository archive, `lol_tunnels.from_zip` reads only
the `_lottunnels/Binaries/*.md` pages, and the derived list is written to
`assets/lottunnels/tunnels.yaml` -- gitignored and excluded from package data,
never committed. Its `files` are each command's program and each `Full_Path`
name as `<name>.exe`, less carriers (`ssh`, `curl`, `python`, `docker`...),
scripts and names two tools claim; `win_rmm` reads it after the two LOLRMM
lists. `_domains.Matcher` normalises the domains of `rmm_lolrmm.yaml` and that
list once: `*.x` is `x` and below, another `*` part of one label, ports and
paths dropped, placeholders, IPs and shared hosts (`github.com`,
`*.amazonaws.com`, suites like Zoho) left out; the earliest claim names the
tool. `alert_remote_access_domains` (depends on `art_browser`) matches the host of every
`art_browser_history` / `art_browser_downloads` URL and, outside VSS, every name in the
LiveResponse DNSCache, one row per tool, domain, source and user.

Alerts by artifact (`alert_groups` / `alert_groups_linux`, v0.7.99) restated the
rows of the detections that read one artifact in one shape, one `alerts_*` table
per artifact. They were removed in v0.7.170: the front page reads every table's
own flags and severities, so the groups only repeated rows (`alerts_bodyfile`
copied all 14,007 timestamp rows of one host, 16,005 of 16,464 rated low).

Process network (`handlers/_procnet.py`, v0.7.98): one table, `art_process_network`,
one row per socket with its owner and the owner's parent, and (v0.7.162) one row
per process that holds no socket -- the host's process table: the live response
writes no processes / netstat / listening-ports JSON beside it (it still reads them
for its flags and `correlation.json`), and UAC's `processes` and
`network_connections` parsers are gone. Written by four
parsers with one header -- `art_process_network_lr` (Velociraptor Pslist + Netstat,
or ListeningPorts), `art_process_network` (UAC: `ss`/`netstat`, `ps`, `/proc/<pid>`,
`hash_executables`; a socket several processes share is a row per process) and
`art_mem_process_network` (mem_findings' process assembly + netscan, or netstat)
and, since v0.7.116, `art_linmem_process_network` (`handlers/mem_linux_network.py`:
`art_linmem_pslist` + `psaux` + `process_spoofing`'s binary, sockets from
`art_linmem_sockstat` -- IPv4/IPv6 only, once per process, file descriptor and socket,
because Volatility's own sockstat, still the fallback, repeats a socket for every
thread; the account is `uid N`).
Each reads its own source and imports the join, so no parser depends on another's
output layout. Ranked public, then internal (`internal_networks`), then private,
then no peer, then the processes with no socket; public peers get the offline
country/origin/ASN. A memory image has no hashes and UAC no SHA256, and only
Velociraptor gives `elevated`, `signature` (Authenticode `Trusted`) and `signer`
(the subject's CN): those columns stay empty rather than guessed.

Sigma over memory processes (`core/sigma_windows.py` + `handlers/mem_sigma.py`,
v0.7.94): SigmaHQ's `rules/windows/process_creation` -- since v0.7.207 the fork's
copy when `aeng update` has mirrored it into `assets/sigma_disk/` (the one
`alert_win_sigma` reads, without its `not-adaptable.txt`), else the snapshot bundled in
`data/sigma/windows_process_creation` -- is compiled by the existing backend into queries against a `proc` table built per
unit from pslist/psscan/pstree/cmdline/getsids, with the Sigma field names
(`Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User` -- service
SIDs spelled `NT AUTHORITY\...` as Sysmon writes them -- `ParentUser`,
`ProcessId`, `ParentProcessId`). A field memory does not hold is added as NULL by
`core/sigma_engine._run_rule`: a condition on it is never true and its `NOT` is NULL, so it
can cost a match but never make one. The loader is its own module because
`core/sigma_engine.py` is in the Linux/web Sigma parsers' fingerprint closure.
Paths go through `mem_findings.drive_paths` first: Volatility gives some in device
form (`\Device\HarddiskVolumeN\...`) or as `\SystemRoot\...`, and the rules
expect the drive letter Sysmon logs. The letters come from the image's own
object-manager links (art_mem_symlinkscan) and NtSystemRoot (art_mem_info); the one
inference, for a volume with no link, is that a path continuing into the system
root's directory is on the system root's drive; anything else keeps its device
form. Measured: before the translation the rule set raised two `high` "System File
Execution Location Anomaly" hits across six images, both a system binary in
device form; after, none, and the one remaining hit is `low`. 1,180 rules compile
in 3.5 s and evaluate a unit in under a second. The PUBLISHED bundle carries
1,157 of the 1,180: 23 upstream files hold a term the project's publication filter
blocks and stay out of the repository (kept on the maintainer's machine through a
local git exclude); `data/sigma/VERSION` records the count.

Measured on one real 18 GB Windows image: 50 candidate plugins, 12 at a time,
5.8 min wall; the slowest are `malfind`, `hollowprocesses`, `suspicious_threads`
and `etwpatch` at ~4 min each. Linux images are not handled yet.

Sigma over the engine's own Windows tables (`core/sigma_wincat.py` +
`handlers/win_sigma.py`, `alert_win_sigma`): the rules of SigmaHQ that ask about a
program, a file, a registry value or a connection, evaluated over what the other
parsers already wrote. NOT over EVTX (hayabusa does that, `alert_hayabusa`) and NOT
over memory (`alert_mem_sigma`). One row per (rule, source), with the same header as
`alert_log_sigma`: level, rule, source, mitre, first_seen_utc, last_seen_utc, count,
match, rule_id.

| source | table | Sigma category | fields |
|---|---|---|---|
| `prefetch` | `art_prefetch` | process_creation | `Image` = the `FilesLoaded` entry ending in the executable's name, `\VOLUME{...}` and Windows 7's `\DEVICE\HARDDISKVOLUMEn` read as `C:` (v0.7.198; none: not evaluated) |
| `amcache` | `art_amcache_*_files` | process_creation | `Image`, `Hashes` = `SHA1=...`, and the file's version resource as Sysmon reads it: `OriginalFileName`, `Description`, `Product`, `Company`, `FileVersion` (v0.7.209: a renamed binary keeps its original name); not a program a clean System32/SysWOW64 ships (below) |
| `shimcache` | `art_reg_shimcache` | process_creation | `Image`; not a program a clean System32/SysWOW64 ships (below) |
| `liveresponse` | Velociraptor Pslist | process_creation | `Image`, `CommandLine`, `User`, ids, parent by PPID |
| `powershell_history` / `task` / `service` | PSReadLine ConsoleHost_history, `art_tasks`, service ImagePaths in `art_reg_services` (`_commands`) | process_creation | `CommandLine` (the saved line), `Image` (its first word: the quoted or unquoted path, a bare name as `\name.exe`; a cmdlet, alias or expression in a history line is powershell.exe), `User` (profile / run-as), `ParentImage` powershell.exe for a history line that starts a program. The leading path is expanded as Windows runs it (`%SystemRoot%`, `\SystemRoot\`, `system32\`, `%ProgramData%`, `%ProgramFiles%`), a bare name resolves to System32 when the volume or the fork's `aeng/system32_names.txt` holds it there, a script is its host (wscript.exe / cmd.exe), an `.msc` is mmc.exe. Not the PowerShell or Sysmon event logs: hayabusa |
| `run_mru` / `autostart` / `jumplist` | `art_reg_run_mru` (Win+R), the command values of `art_reg_persistence` (run, winlogon_shell, winlogon_userinit, logon_script, ifeo_debugger, cmd_autorun, and an active_setup row only when flagged `suspicious`: v0.7.211 lists Windows' own StubPaths too), `art_jumplist_automatic` entries with arguments (v0.7.209) | process_creation | as the saved commands above; a Run dialog entry has `ParentImage` explorer.exe and a share, URL or folder typed there is not a process; a custom jump list (tasks a program offers, run or not) is not read |
| `mft` | `art_mft` | file_event | `TargetFilename` (`C:` + parent + name; live files only, no directories) |
| `usn` | `art_usn` | file_event / file_delete | `TargetFilename` (folder from the MFT when the record has none), by `FileCreate` / `FileDelete` in the reasons |
| `registry` | every value of the hives under the volume (SYSTEM, SOFTWARE, SAM, SECURITY, each NTUSER.DAT and UsrClass.dat; python-registry), the RECmd-format `art_reg_*` tables only when no hive reads; values a clean install holds dropped (below) | registry_set / event / add | `TargetObject` (hive prefix, `ROOT\` dropped, `ControlSet00N` as `CurrentControlSet`, value name appended), `Details`, `EventType` = `SetValue` |
| `netstat` | `art_process_network` | network_connection | `Image`, `User`, `CommandLine` (v0.7.209), addresses and ports, `Initiated` (a remote address, not LISTEN, local port not one the same process listens on), `DestinationHostname` (the name the live response's DNS cache resolved the remote address from; an alias whose CNAME leads there wins; not on a VSS volume) |

A field a table does not hold is NULL, so a rule can miss but never fires on it.
Rules (v0.7.194): from the analyst's fork of SigmaHQ (`sigma_disk_repo`, its `aeng`
branch), which `aeng update` mirrors into `assets/sigma_disk/`: plain Sigma, where
rules are adapted to these tables, read for every category it holds. Its `aeng/`
files come too (`assets/sigma_disk/aeng/`): the rules listed in `not-adaptable.txt` are
not run, and a registry value equal to a line of `registry_baseline.tsv` -- what a
clean install holds and a rule matches, built from VanillaWindowsRegistryHives -- is
dropped before the rules run: over a hive's state that is Windows as shipped.
`system32_names.txt` lists a clean System32's programs, for the saved command lines,
and since v0.7.207 for amcache and shimcache: those say a file was there, not that it
ran, so a listed program straight in System32 or SysWOW64 is not read as a process
from them (it would make "Execution of Hostname" fire on every host); prefetch keeps
it. The fork's rules are also what `alert_mem_sigma` runs (v0.7.207). Hayabusa keeps
SigmaHQ's originals for the EVTX. Without the fork (or for a category it lacks):
process_creation is the set `mem_sigma` uses; the other categories come from
SigmaHQ's copy that hayabusa ships (`rules/sigma/sysmon`), whose rules carry one
extra selection naming the channel and a condition `<it> and <original>`. The loader
takes that selection out and unwraps the condition; one it cannot unwrap without
changing its meaning (a top-level `or`, the selection named again) is skipped and
counted. The analyst's `sigma_custom/windows/<category>` rules are added as written.
`informational` rules are dropped in every group. The loader is its own module
because `core/sigma_engine.py` and `core/sigma_windows.py` are in other Sigma parsers'
fingerprint closure.

Calibrated on one real four-host case, where a first pass gave ~100 rows and most
were artefacts of reading state as if it were events:

- **A path without its folder is not evaluated.** A bare `\NAME.EXE` satisfies
  `Image|endswith` and fails every `startswith C:\Windows\...` filter: a false
  "system binary outside its folder" on each one. Prefetch takes the path from
  `FilesLoaded` or skips the entry; a USN record takes its folder from `ParentPath`,
  which `art_usn` carries since AE-124 when the volume's `$MFT` was collected (MFTECmd
  fills it only when given the MFT), else from `art_mft` by `ParentEntryNumber` (a
  table parsed before AE-124), or is skipped. ShimCache's `SYSVOL\` and `\??\` prefixes are read as `C:\`;
  `\Windows\Sysnative\` as `\Windows\System32\`.
- **Not evidence:** the trees `exec_hunt` skips (the collector's own copy of the volume,
  marked by `art_collection`, and `\Windows\WinSxS`) plus `\Windows\servicing`, the
  update packages, whose payload (`ntds.dit`, `WsmPty.xsl`, system DLL names) file
  rules name.
- **Registry state is not a change.** Many registry rules match any write to a key
  ("every change here is suspicious"); over a hive the key is simply there, with its
  default. A registry match is kept only if the rule still needs the value: it is
  re-run with `Details` emptied, and a match that survives is dropped. Values are
  written as Sysmon writes them (`DWORD (0x00000001)`), and a hive loaded offline loses
  its `CsiTool-CreateHive-{...}` root. One rule that fires on a default of every
  Windows Server is listed in `_STATE_NOISE` with the reason.

Result on that case: 50 rows over four hosts, none of the above (USN among them:
a secure deletion tool at work). Cost: 1 to 6 minutes per host, beside the other
parsers.

An MFT or a USN journal can hold millions of rows: each table is streamed, the rows a
rule could match (`core/sigma_prefilter.py`) are gathered in batches of 50,000 into an
in-memory SQLite table, the rules run per batch, and the matches are folded across
batches (count, first and last time, a sample of the first row). Rules with no
necessary literal read every row, also in batches.

### Loose drops (`weblogs` / `fortigate` / `evtx` profiles)

Logs don't always arrive inside an acquisition (a hosting export, a firewall
export a sysadmin hands over). Convention: drop them in a folder named
**`<kind>`** or **`<kind>-<label>`** at the case root; each folder becomes its
own machine and consolidates into its own `.db`/`.xlsx`:

```
C:\Cases\mi-caso\
  uac-server1-.../                  <- normal acquisition
  weblogs-www.client.com\           <- Apache/nginx access logs
    www_client_com.log              <- any file name works
    vhost-ssl\access.log.1.gz       <- subdirs + rotations too
    EXPORT_2026.zip                 <- zipped exports (any name) auto-extracted
  fortigate-site01\          <- FortiGate/FortiOS key=value logs
    LOGS_FW_2019.zip
  evtx-dc01\                        <- loose Windows event logs
    Security.evtx                   <- canonical channel names
    rdp\Microsoft-Windows-...%4Operational.evtx    <- subdirs too
```

- **weblogs**: `art_web_access` (full timeline) + `art_web_metrics` (audit aggregations,
  `web_metrics.html`) + `alert_web` (the web alert: SigmaHQ web ruleset and the
  analyst's `web_suspicious.txt`) run over EVERY file (non-CLF lines parse to 0
  rows); `web_hunt`, a second engine over the same requests, was removed in
  v0.7.170. **The logs are parsed once, not once per parser** (v0.7.87):
  `art_web_access` is the single pass and the other two `depends_on` it and read its `art_web_access.csv` through `_webcommon.iter_records`
  (or, over 256 MB, in slices through `_webshard` -- below),
  which is legitimate only because that CSV is a lossless round-trip of a
  `Record` — on an access-log row the first eleven columns are the ten slots plus
  the source file (the trailing `tls_protocol`/`tls_cipher`, v0.7.156, are filled
  only on mod_ssl rows, which the readers skip), and the
  header is CHECKED against the reader's copy of it rather than assumed, so a
  column moved on one side falls back to the raw logs instead of mapping a referer
  onto a user-agent and carrying it into a detection. Measured on a public web
  server: 90 access files, 6.8 GB of text, 52,493,215 requests; one raw pass is
  6.0 min at 145,700 req/s and reading the timeline back is 2.6 min at 334,800
  req/s, so each reader costs 3.4 min less -- there were three then, two since
  v0.7.170 -- and the volume then saved about 10 min of CPU in all (both sides timed the same way — streaming, discarding, over all
  90 files; timed differently they disagree threefold either way). Verified field
  by field against the raw logs over 400,000 real requests, no mismatch. It is NOT a fix for a long tail — it COSTS wall clock on the
  host that has one. The passes ran in parallel, so the saving is CPU; the
  price is the dependency: the readers cannot start until `art_web_access` is
  done on that unit. (Until v0.7.130 `scheduler.run_all` ran one level at a time
  across every machine in the case, so they also waited for the last level-0 task
  of the last unit; a task now starts when its own machine's dependencies have.)
  Deliberate: on a multi-host run the duplicated passes compete for the same
  cores as everything else. The parser that sets the tail there is `alert_web`,
  and profiled over 52.5 M requests its cost is `_scan` (per-batch insert + the
  16 rules) at 8.6 min against 2.6 min of reading — the reading was never the
  thing to fix. v0.7.109 fixed that one: a request no rule could match never
  enters the table (the derived prefilter under "Web ruleset" below).
  Since v0.7.112 `art_web_metrics` (and `web_hunt`, while it existed) read a timeline over 256 MB in
  slices (`handlers/_webshard.py`): 128 MB ranges of whole rows -- no field
  holds a line break, so any offset moved to the next newline starts a row --
  run by up to four processes (a quarter of the cores) and folded back in FILE
  order. web_hunt joined its slices' rows; art_web_metrics counts each slice with no
  ceilings and the merge applies them, which is exact because every ceiling
  keeps a key only if there was room when it was first seen, so what it keeps
  depends only on the order keys first appear. The one ceiling that is not like
  that (`_MAX_IPS` drops the whole request from every count) makes a merge that
  reaches it count again in one pass. On a 7.3M-request server: web_hunt 171 s
  -> 49 s, art_web_metrics 192 s -> 78 s, every output byte-identical. `alert_web`
  stays one pass -- its rows tie-break on the order (rule, IP) pairs first
  match, which its batch boundaries decide -- and the raw logs are never split
  (a gzip stream is read from its start). The raw-log fallback is deliberate and
  tested: `art_web_access` can be absent from a parser set, skip, or be the one parser
  an analyst removed to avoid a 13 GB CSV on a host like that, and a web attack
  view that silently reported nothing in that case would be the worst of the
  outcomes. Format = Apache/nginx CLF/combined
  (IIS W3C would be a new parser). **X-Forwarded-For**: behind a reverse proxy /
  CDN the connecting `%h` is the frontend, so a trailing `X-Forwarded-For="…"`
  field (when logged) is parsed and its leftmost hop becomes the row's `source_ip` (the
  real client) — the proxy is kept in a separate `edge_ip` column. Every consumer
  attributes to the client automatically; without XFF the connecting host is used
  as before. (`_webcommon.parse`; XFF is client-settable, extracted only from the
  tail after the combined fields so a URL/UA can't spoof it.) A LogFormat that
  logs it unquoted right after the proxy (`%h %{X-Forwarded-For}i %l %u …`,
  v0.7.141) is read from the fields before `%l %u` instead -- a position a URL or
  UA cannot reach either -- and Debian's vhost_combined (`%v:%p %h %l %u …`)
  parses with the vhost dropped: up to four extra fields before `%l %u`, whose
  leftmost address is the client.
  `alert_web` also reads the analyst-editable `assets/web_suspicious.txt`
  indicators (scanner UAs, web-shell filenames, backup leaks, miners, CVE
  fingerprints no Sigma rule has; `web_hunt` read them, with built-in payload
  signatures, until v0.7.170), each hit a row like a Sigma one -- rule
  `web_suspicious.txt: <label>`, level medium, one per label and source IP:
  matched on the path+query they
  count on served (200) requests only, matched on the User-Agent at any status
  (v0.7.144 -- at any status, probes were most of the table: secret and admin
  paths were 97% of the rows and were dropped in v0.7.142, a backup indicator
  5,882 probes against 9 served). The path is matched as a URI (`path?query`), so
  an indicator's `$` is the end of the path. That file is a plain list —
  `label = regex`, one per line, read every run — loaded via
  `handlers/_indicators.py` (reusable by any handler that wants its own IOC list).
  Keep additions low-FP: anchor to a web-executable extension or a specific tool,
  never a bare `shell.` (matches `shell.png`). Since v0.7.110 the list is asked
  first for the fixed text its regexes need (`core/regex_literals.py`, read off
  `re`'s own parse tree: `/\.(env|git)\b` needs `/.env` or `/.git`), as one
  trie over the lowered request, and the regexes only for requests that pass (a
  regex with no such set, or whose set turns out to pass most requests, is still
  run on every one); where a regex offers several such sets, the first 2,000 requests measure which
  lets fewest through. The answer is the regexes' own, unchanged -- what changes
  is that a case-insensitive alternation opening with `\b` is no longer tried at
  every position of every request: on a 7.3M-request server web_hunt went from
  561 s to 159 s, its CSV byte-identical. The Sigma side of `alert_web` is
  under §Sigma detections.
- **fortigate**: the `fortigate` parser (lin_fortigate) probes each file's
  first line for the FortiOS shape and builds one flagged timeline
  (`art_fortigate.csv`, category network): `timestamp_utc` from `eventtime` (any FortiOS
  epoch precision), glued records split, and `reason` = utm_<subtype> for
  firewall detections (blocked / high risk), admin_login[_failed], auth_failed,
  sslvpn_session -- `suspicious` on all but the VPN sessions, which are context. Two on-disk shapes are read transparently: raw syslog
  (`date=… key="value"`) and the **FortiAnalyzer CSV export** (one record/line,
  each field a quoted `key=value` cell, no header) — the latter parsed with the
  csv module (`csv_ok=True` keeps `.csv` in the fallback; string values keep and
  are stripped of their inner doubled quotes).

- **evtx** (os `windows`): loose Windows event logs when there is no acquisition
  around them. The **whole event-log toolchain runs unchanged** — EvtxECmd once
  per channel, hayabusa — because those parsers are all
  wired to `<evidence>/Windows/System32/winevt/Logs` and `detector.
  prepare_evtx_drops` (cli, right after detection) synthesises exactly that path:
  every `*.evtx` in the drop is **hard-linked** into it (copied only if linking is
  refused) and its original path is then removed, so the drop holds each log exactly
  once. That loses nothing — a hard link is a second NAME for one set of bytes, and
  an original is unlinked only once its bytes are confirmed at the staged path (same
  inode, or the same bytes compared in full on the copy fallback -- not the same
  size, since v0.7.201: event logs grow in fixed chunks, and a second export of one
  channel with the size of the staged one was deleted, AE-105); an unstaged file,
  e.g. a basename collision or such a second export, is always left alone, warned
  about on every run and not parsed. A copy cut short is removed, not left to be
  parsed as the channel. Emptied subfolders are kept: pruning directories out of an
  evidence tree is not worth the tidiness. Idempotent — what stays outside the
  staging dir is only what was never staged. Keep the canonical channel file names (`Security.evtx`,
  `Microsoft-Windows-Sysmon%4Operational.evtx`, …): EvtxECmd selects by name,
  while hayabusa sniffs content and reads renamed files too.
  Two logs sharing a basename (a drop mixing several hosts — use one folder per
  host) are reported, never overwritten. Unlike the other drops this one **is** a
  host: event logs are logon evidence, so the machine is renamed from the folder to
  the host its events name (`Computer` field) and it joins the lateral-movement
  graph on that host's node. The rename (`detector.name_evtx_drops`) runs **as soon
  as phase 3 finishes** — before anything is named after the machine — so `run.json`,
  `<machine>.db`/`.xlsx`, `report.txt`, `run-summary` and the graph all carry that one
  name. It is idempotent and repeated at the top of `lateral.build`, because
  `aeng lateral` re-detects from scratch and would otherwise see the folder name; since
  0.7.12 `pipeline.detect` also does it, so the machines are already named correctly
  when they reach the graph rather than being repaired on arrival.

Shared plumbing: detection = `dir_name` clause + non-empty (a `fortigate[-label]`
/ `weblogs[-label]` / `evtx[-label]` folder, numeric suffix allowed). Zipped exports
(`.zip/.tar.gz/.7z`, any name) inside a drop are auto-extracted in place by
`extractor.extract_drops` (cli phase 1c, one nested level, idempotent);
standalone `.gz` rotations stay compressed and are streamed. File discovery =
`iter_access_files`' fallback: when the evidence has no `[root]/` and the
standard `var/log` bases yielded nothing, the whole tree is offered (`error*`,
configs, containers, non-CLF text and the tool's own outputs excluded; binary
files sniffed out by a NUL-byte check; `.csv` kept for the fortigate parser via
`csv_ok`).

**Input contract (naming is the trigger).** A drop is recognised purely by the
FOLDER NAME matching `(weblogs|fortigate|evtx)(<num>|[-_]<label>)?`
(case-insensitive: `weblogs`, `weblogs2`, `weblogs-www.client.com`,
`fortigate-site01`, `evtx-dc01`). There is
deliberately **no content heuristic** — sniffing arbitrary folders for "looks
like a log" would misfire against the KAPE/UAC detection and raise false
positives; a one-word folder name is a cheaper, predictable contract. The two
delivery shapes converge on the same machine:

- **already a folder** (`weblogs-x/` with loose logs, subdirs, rotations, and/or
  inner `.zip`s): detected directly; inner containers opened by phase 1c.
- **a container at the case root** (`weblogs-x.zip`, `.tar.gz`, `.7z`): phase 1
  extracts it to `weblogs-x/` (dest = stem), which then detects identically -- unless a
  non-empty `weblogs-x/` this engine did not make is already there: then the archive is
  not extracted and the folder is left alone (AE-101).

So a folder named off-convention (`web-logs/`, `apache/`, `access_logs/`) is
**not** picked up — rename it to the convention. This is the whole contract.

**Phase 4 is cached per unit.** `build_unit` hashes the CONTENT of every CSV and
JSON the unit would read, plus the consolidation code's own import closure and the
settings that change what is produced, and writes the digest to
`.<unit>.consolidated` in the unit's folder (beside the outputs, except for a memory
unit, whose outputs sit beside its image -- §10). A later run with the same inputs skips
the unit entirely; `--force` rebuilds anyway, and a missing `.db`/`.xlsx` rebuilds
regardless of the marker, so deleting an output is never papered over. Since v0.7.79
the marker is **not written at all** when an output could not be produced: a locked
`.db` is still on disk, just stale, so the existence check would have passed and one
locked file would have become a unit that is never rebuilt and never says why. Content is
hashed rather than size+mtime because "almost always right" is the wrong standard
for a forensic deliverable. It matters because consolidation measured ~29% of a
53-minute run with 99.9% of that in a single merged host, which does not change
between runs unless its parsers did.
**When only some inputs changed, only their tables are reloaded** (AE-129). The
marker also records each table with the inputs it came from (and, merged, its
counts), the code-and-settings digest, and the `.db`'s size and time. A `.db`-only
build of the same code over that very `.db` keeps every table whose inputs are
the same files with the same content, drops the others and the views, loads the
changed and new inputs, and puts indexes and views back over the result -- the
same `.db` a full build gives (tested input by input against one). Anything it
cannot vouch for is a build in full: an `.xlsx` asked for, `--force`, other code
or settings, a `.db` changed since the marker or open in another program (which
a full build leaves as it was, said locked), a table or view in it the marker
does not record, or a kept table that would now get another name (a new input
sorting before it with the same name). The marker is removed before any output
is rewritten, so a build that stops part way is never taken for a finished one,
and a merged unit found unchanged reports the volume counts it was built with
(they were zero before). The run says how many tables it kept per unit.
Table names are unique WITHOUT case, as SQLite compares them: two inputs named
`Foo.csv` and `foo.csv` were one table, the second dropping the first.
Measured on a real 78-table unit: 104 s in full; 2 s when one small input
changed; 80 s when it was the biggest one, which dominates any build.

**Phase 0 is append-only.** It hashes the originals that are not in `traces.csv`
yet and appends them under their own dated `Added:` section, because a later
delivery was received at a different moment and the record should show that.
Lines already written are never touched. Until v0.7.2 the phase bailed out the
moment `traces.txt` existed, so evidence arriving into an open case was
extracted, parsed and reported on while the custody record still claimed to
describe the whole case — a record that is incomplete without saying so.

The record and its index stand or fall together (v0.7.201, AE-100). A `traces.csv`
that is there and cannot be read as the index -- empty, without a header or a
`rel_path` column (a spreadsheet re-saving it with `;`), undecodable -- or a
`traces.txt` whose `traces.csv` is gone, stops the run with exit 1 before
extraction, and nothing is written. Read as an empty index, it used to make the
phase hash every original again and open both files with "w": the record of
every earlier delivery was gone. A BOM in front of the header is accepted, and
each file is appended to whenever it exists, rows or not.

**Nothing is recorded or opened before it has arrived** (v0.7.82). Append-only has a
cost that an unattended host started by a timer exposes: an archive hashed while it
was still being copied would stay in `traces.csv` under the hash of a truncated file,
and one extracted then stays `partial` for good, because extraction is the phase a
later run does not repeat. Measured with a synthetic acquisition written at 60% and
then whole: with a 7-Zip on the host the zip kept 37 of 60 members and the tar.gz
none. `core/arrival.py` now decides first, for every delivered container (case root,
drop folders and, since v0.7.129, a bare `Velociraptor/` folder's sub-collections)
that no run has opened: a `<archive>.sha256` seal — what
Artifact-extract writes — must match, and an unsealed archive must have been still
for `settle_seconds`. With no window there is nothing to wait out, so `settle_seconds:
0` opens an unsealed archive whatever the clocks say — a file just written can carry
an mtime *ahead* of the clock that reads it (measured on Windows: 452 of 3,000 writes
under Python 3.10, none under 3.13), and a share is stamped by the file server's
clock. What has not arrived is neither hashed nor extracted, is listed in
`waiting_acquisitions`, and keeps the run `incomplete` until a later run opens it.
The marker also records the archive's size now, so an archive that changes after it
was extracted is reported as `partial` on every run instead of being read as the one
its tree came out of.

**Phase-0 integrity of drops.** Phase 0 runs *before* extraction, so a delivered
`weblogs-x.zip` is hashed as the single container it is (cheap). An *uncompressed*
drop folder is hashed file-by-file — thousands of rotated logs — because those
files ARE the evidence in a web/firewall case and their hashes belong in the
chain of custody (`traces.txt/csv`). Set `traces_include_drops: false` to skip
the files *inside* drop folders when that custody isn't required; only the first
path component is tested, so a real acquisition that merely contains a
`var/log/...` path is never affected, and root-level containers are always
hashed once they have arrived (see above). Default is `true` (custody-first).

---

## 10a. MCP server (`aeng mcp`, `core/mcp_tools.py` + `mcp_server.py`, v0.7.167)

`core/mcp_tools.Workspace` holds every tool -- reading (cases, machines, tables,
read-only SQL, findings, report, sweep, lateral) and launching (`aeng run` /
`aeng lateral` as a child process with the server's interpreter, its output kept
in a ring buffer for `run_status`, one per case). `mcp_server.build` only
registers those methods with the official SDK's FastMCP, so the logic is tested
without the SDK, which is an optional extra (`[mcp]`, in its own venv: it pulls
starlette/uvicorn, which clashed with other tools in the analyst's Python).
A `ToolError` raised by a tool reaches the client as an error result carrying
its message, written to say what to do instead. stdout is the protocol, so the
server sends logging to stderr. The SQL is guarded three times: only a statement
starting `SELECT`/`WITH`, an authorizer allowing read actions only, and a
`mode=ro` open; a progress handler interrupts it after `SQL_SECONDS`. Answers
are capped (`MAX_ROWS`, `MAX_CELL`, `REPORT_CHARS`) and paged, for the context of
a local model as much as a large one.

A case is one folder name under a root (`p.parent == root` after resolving), and
every file a tool opens must resolve inside the case, so a junction in the
evidence is not followed. A SQLite path on a share is written `file:////server/...`:
the `file://server/...` of `Path.as_uri` is an authority SQLite refuses. Work
does not overlap (`_refuse_busy`): no run or sweep on a case while a run or a
sweep is on it, on a folder inside it or on one around it -- two runs would write
one tree, and a run deletes and rebuilds the databases a sweep reads, which would
report a half-built machine as searched. A sweep reads every table of every
machine -- minutes on a large case, past any client's patience -- so it walks the
case and searches it in a thread of the server, folding hits into
per-(machine, table, column, value) counts as it goes; the call waits
`SWEEP_WAIT` and answers either the result or a `sweep_id` for `sweep_result`.

Machines are `sweep.find_case_databases`, which since v0.7.167 keeps only a
`.db` with a run's outputs beside it (`report.txt`, or `run.json` -- one level
down for a merged host, whose `.db` sits above its volume folders) or a memory
unit's: a UAC case held 487 SQLite files of the evidence besides its 4 machines,
each reported by `aeng sweep` as a machine it could not read.

`--raw` (AE-135, `sweep.raw_machines` + `core/rawgrep.py`) reads, for each of
those machines, the folder its `.db` sits in: the files under it less the
engine's outputs (`CSVs`/`JSONs`/`TXTs` trees and, in any folder holding a
`run.json`, the run's own files and the `.db`/`.xlsx` named after a machine),
less the folders of other machines found inside it (an unmerged snapshot) and of
memory units (`--memory` reads those images), without entering a linked folder.
Every file but a gzip one is split into `memgrep.CHUNK` ranges searched by one
process pool (`rawgrep.workers`, up to twelve) with `memgrep.scan_buffer`, so one
huge $MFT and fifty thousand small logs share the same workers; a gzip file is
one task of that pool, inflated and searched piece by piece. gzip is inflated by hand
(`rawgrep._inflate`: `gzip.open` drops what it inflated when the stream is cut
short), member after member, in pieces of at most `CHUNK`; other compressed
containers (`rawgrep.COMPRESSED`) are counted and passed over. Damage inside a
member loses only the last `rawgrep._SALVAGE` bytes of input before it: the
call that met it is fed again from a copy of the decompressor, a few bytes at a
time. A memory unit is not a disk machine (its `.db` lies in a folder that may
be another machine's, and its image is left out of that machine's files), and
two databases in one folder read its evidence once, under the name its
`run.json` gives. A machine whose database could not be opened still has its
evidence read.

## 10b. Staying current (`aeng update`)

`setup` and `update` answer different questions. **`setup` fills gaps**: the tool,
database, list and hayabusa fetchers return early when the file is already there,
which is what makes a second `setup` cheap — and what makes it useless for picking
up a new hayabusa rule. The two YARA syncs are the exception: `fetch_yara_rules`
re-syncs on every call, and `fetch_yara_forge` checks the release on every call. **`update`
refreshes what has gone stale**, which is why the fetchers grew a `force` flag
rather than a second copy of themselves.

When `sigma_rules_repo` is set, `update` also mirrors the analyst's own Sigma rules repository (`sync_custom_sigma`) into `assets/sigma_custom/` and hayabusa's `rules/aeng_custom/`, after the hayabusa refresh. Unlike the YARA sync, those two folders belong wholly to the mirror; an empty `sigma_rules_repo` removes them. When `sigma_disk_repo` is set (the default), `update` also mirrors the `rules/windows/{process_creation,file,registry,network_connection}` folders of that fork's branch (`sync_disk_sigma`, a shallow sparse clone in `assets/.sigma_disk_repo/`) into `assets/sigma_disk/`, and its `rules/web` into `assets/sigma_disk_web/` for `alert_web` (v0.7.198, with only the web lines of `not-adaptable.txt`), and its `rules/linux` into `assets/sigma_disk_linux/` for `alert_log_sigma` (v0.7.208, with only the Linux lines; the Windows mirror keeps only the Windows ones). All three belong wholly to the mirror as well, and an empty `sigma_disk_repo` removes the clone and the three mirrors. See `docs/CUSTOM_DETECTIONS.md`.

- **The engine** fast-forwards the checkout (`cli._update_engine`). It is
  deliberately timid: dirty tree, detached HEAD or local commits ahead of origin
  all stop it with an explanation and no change. The checkout may be somebody's
  working copy, and resolving that is not an update command's job. `git` runs with
  `GIT_TERMINAL_PROMPT=0` so a missing credential fails visibly instead of hanging
  on a prompt nobody is watching. The version is re-read **from the file** after
  the pull — `__version__` in memory is the pre-pull value.
- **A rule set is synced, not downloaded.** `fetch_yara_rules` deletes what
  upstream withdrew, because a retired rule is usually retired for firing on
  benign files: keeping the copy reproduces exactly the false positive that was
  removed. Only files a previous sync wrote are eligible — they are listed in
  `.aeng-signature-base.json` beside them — so an analyst's own rules in the same
  folder survive. Same reasoning purges `hayabusa/rules`;
  `hayabusa/config` is spared, being what an analyst tunes.
- **YARA-Forge is synced the same way, with a licence gate and a split.**
  `fetch_yara_forge` reads the release tag from the redirect of the download link,
  so no API call is needed. It skips the download only when that tag matches the
  one in `.aeng-yara-forge.json` and every file listed under `files` there is on
  disk; when the tag cannot be read, it downloads. The package is one file holding about 40 rule sets,
  one per source repository, and each set's header quotes that repository's
  licence. A set is kept only when its repository is in `FORGE_LICENCES`. A
  repository with no stated licence, or one a later release adds, is left out
  and named in the log. The signature-base set is skipped because the complete
  signature-base is synced separately; the package keeps none of the rules that
  match on file name or path. Each kept set is written to its own file with the
  package's `import` lines. Rules are compiled file by file, so one rule this
  yara cannot compile costs only its repository's rules, not all of them. The
  manifest records the release, the package's SHA256, and each file's
  repository, licence and rule count.
- **A rule file is read back after it is written.** An antivirus scanning the
  rule folder quarantines a file for the malware strings its rules quote, or
  denies every read of it; the write succeeds and the rules are lost to the scan
  later. Both syncs therefore read each file back (`_unreadable`) and name the
  ones that are gone or changed in a warning, and setup's summary counts them.
  YARA-Forge records them under `blocked` in its manifest, with the same fields,
  instead of `files`, so they do not count as missing: otherwise every setup
  would download the release again only for the antivirus to remove the same
  file. `aeng update` passes `retry_blocked` and downloads again while `blocked`
  has entries, which is how an excluded folder gets its rules back.
- **Destructive steps happen after the download, never before.** The archive is
  fully in hand before the old exe or rule tree is removed (`fetch_hayabusa`), so a fetch that fails leaves a working install
  rather than a gutted one.
- **Compare before fetching.** hayabusa's version is on its exe name, compared
  against the GitHub release tag — one small
  API call decides whether tens of megabytes are worth moving. An unknown local
  version counts as out of date. db-ip is re-cut monthly and stamps the cut it
  wrote (`<db>.mmdb.ym`), so a same-month refresh is skipped.
- **Report what moved, not what was attempted.** The geo row hashes before and
  after and says `current (unchanged)` when the bytes came back identical. In a
  tool whose output is evidence, a status that overstates is worse than no status.

---

## 11. Testing

```
python -m pytest -q          # from the repo root
python -m ruff check .       # must be clean
```

The `tests/` tree is published, and CI runs both gates on every push and pull
request (`.github/workflows/ci.yml`) — on Windows, against Python 3.10 and 3.13.
Both ends of the supported range are not redundant: a CPython wording change
between those two versions silently disabled the unraisable-hook filter once
already, and only a run on both would have caught it. Every fixture is
synthesised; nothing out of a real case belongs in the suite.

**The museum regression** (opt-in, not in CI) runs the engine over the
[DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum)'s public
samples: real hives, event logs, Prefetch, SRUM, Search and the rest from dozens
of Windows builds, dirty hives and torn databases among them — the variety the
unit tests' synthetic bytes stand in for. `tests/museum_layout.py` puts each sample
where a KAPE collection has it, one machine per source and version (its docstring
says how to fetch and unpack the samples, which are never committed); then

```powershell
$env:AENG_MUSEUM = "<case>"
python -m pytest -q tests/test_museum.py
```

re-parses the case with `--force` and asserts that the run exits 0 with no parser
error, and that every machine holding a file the test's `_FED` table names gets
rows in the tables that file feeds.

**Linting.** The rule set is ruff's own default plus what the config names, so `dev`
pins a **minor range** (`ruff>=0.16,<0.18`) rather than a floor: that default moves between versions, and
the same unchanged tree reported 126 findings on one and 75 on the next — "ruff is
clean" only means something when everyone runs the same range. Bumping the range
is a deliberate act with a visible diff. `pyproject` ignores only `S110`/`S112`
(try-except-pass/continue), which are the shape of best-effort parsing over
evidence rather than a smell; everything else that stays is an inline `noqa` with
the reason on the line above it.

On top of the default the config adds **`DTZ`** (naive datetimes: in the default up
to 0.16, not from 0.17, and named so both versions check it) and **`E501`**, so the
`line-length = 110` that
had been declared since the beginning is finally checked — it is not in ruff's
default set, so until now the number was decorative. Two files are exempt via
`per-file-ignores`: `_web_report.py` and `lateral_report.py` emit HTML/CSS/JS as
literal strings, and 42 of their 56 overlong lines carry markup. The second used to
be `lateral.py`, where the waiver covered a thousand lines of correlation logic as
well as the template; splitting the page out means the limit applies to the logic
again and is waived only where a wrapped line would change what the analyst sees. Re-wrapping those is not
formatting — it edits the text that becomes the page the analyst opens, and a
split inside a tag or a CSS declaration changes the output with no test to catch
it. Widening `select` beyond this is still a separate decision: the full families
report 310 findings.

`tests/test_parsing.py` covers argv building, idempotency, output-name cleaning,
consolidation, and each native handler; `test_scheduler.py` the pool planning and
topo-order; `test_lateral.py` the logon graph; `test_console.py`/`test_extractor.py`/
`test_hashing.py` the UX, extraction and integrity phases; `test_arrival.py`
whether a delivered archive has finished arriving. `test_bundled_parsers_load`
asserts every shipped manifest validates and loads (no duplicate filenames/ids
across OS folders) and key ids are present — **add your new id there** when you add
a parser. Handler tests build fixtures under `tmp_path` and call the handler
directly via `_ctx(evidence, out)`.

---

## 12. Best practices & gotchas

- **Evidence is read-only.** Handlers write to `ctx.out`, and to a temp dir for a
  copy they must work on (an ESE database to repair, a SQLite one whose log must be
  applied), never beside the evidence. Open evidence SQLite
  with `handlers/_sqlite.connect_copy`: a temp copy with its `-wal`/`-journal`
  applied. `?immutable=1` never writes either, but reads the main file alone, and on
  a live collection the newest rows — sometimes the schema itself — are in the WAL.
- **Filename uniqueness across OS folders.** `registry._load_yaml_dir` dedupes by
  *filename* across `windows/` + `linux/` (that's how cwd overrides work). Two
  parsers with the same filename collide — keep artifact names distinct.
- **Encoding.** Text artifacts (PCA, WER) are UTF-16-with-BOM: decode by BOM, never
  blindly try `utf-16` first (it guesses endianness). Binary carving (WMI) decodes
  the whole blob as `latin-1` (1 byte ↔ 1 codepoint) so NUL-delimited fields survive
  and re-encode losslessly for `struct`.
- **Idempotency.** Success writes `ctx.out/.<id>.done`; a present marker → skip
  unless `--force`, or unless an asset it names changed since its last run
  (v0.7.160, below), or unless a parser named in its `depends_on` has a newer marker
  -- it completed again, in an earlier run or earlier in this one (checked once the
  dependent's own dependencies have finished) -- and so its tables
  were built from the old ones: it is re-run forced (v0.7.96; before, a re-run
  `alert_mem_yara` left `mem_findings` cached on alerts from the previous tables). A
  dependency that is dispatched but ends skipped or failed changed nothing and
  leaves its dependents cached. The marker holds a fingerprint of the manifest core plus, for a
  Python handler, the source of its **whole transitive first-party import closure**
  (`runner._handler_closure`, walked with `ast`) — so editing a shared helper
  re-parses everything that reaches it, with no `--force` needed. Before v0.7.0
  only the handler's own module was hashed, which left every already-processed case
  serving output from a version known to be broken. The closure reaches `core.runner`,
  `procs`, `models` and `logging_setup`, so a cosmetic edit to any of those
  invalidates the whole set: batch core changes rather than paying a full re-parse
  per commit. The one line left out is the package's `__version__`
  (`runner._module_source`, v0.7.205): anything importing from `artifact_engine`
  itself reaches `__init__.py`, and until then a release re-ran 82 of the 168
  handlers (every memory parser) and every consolidation with no code of theirs
  changed. Asset files (indicator lists, rule sets) are NOT in the digest; since
  v0.7.160 the scheduler follows them beside it (`core/asset_state.py`): the
  assets a parser's code or command line names in full are hashed once per parse
  pass, the first time a task needs that set (AE-111), and kept in `.<id>.assets` after each `ok` run (`-` when it reads
  neither a list nor the configured `internal_networks`, so a list that appears or is
  deleted later counts), and a parser cached
  on its code whose assets changed re-runs, forced, with its dependents after it. The IP-origin
  databases and the Tor list are not followed (context `aeng update` refreshes,
  in a helper two dozen parsers import); a marker from before v0.7.160 adopts
  the assets as they are instead of re-running -- see CUSTOM_DETECTIONS.md.
  The code lives outside `runner` because every handler imports it. A parser writes into a private `.work_<id>` dir which is then
  merged into the category folder; if a file cannot be moved there — the analyst has
  last run's CSV open in Excel, which holds a Windows lock — the run is reported
  `error` naming the file and **no marker is written**, so the next run retries
  rather than trusting a result that never landed. What a re-run no longer writes
  is removed (v0.7.106, `core/outputs.py`): a run that merges files records each
  top-level name and its modification time in `ctx.out/.<id>.outputs`, and the
  next `ok` run removes a recorded name it did not produce if the file is still
  exactly the one recorded -- a detection that stopped matching used to leave last
  run's table (and `write_csv` writes none for zero rows), still consolidated.
  Names are compared without case; a file changed since is another parser's and
  stays; a `skipped` or `error` run removes nothing (a skip can be a missing tool
  rather than the evidence) but records what it merged -- and, on a parser's first
  run with no record, the declared outputs from before it -- so a failed run's
  partial table is cleaned by the next `ok` one; a locked file stays in the record and is
  retried. A parser with no record yet (everything parsed before v0.7.106) is
  judged by the names its manifest declares directly in `{out}`: one it did not
  produce, last modified before this run began, is removed -- the hunts declare
  theirs, so the `createdump` and module-manifest rows v0.7.103/104 stopped writing
  go on the first run of this version; a table no manifest declares stays until
  the parser has a record. A parser that no longer exists -- renamed, or folded
  into another -- has no run of its own to clean up after it: its successor names
  it under `replaces:` (`{old_id: [names it wrote in {out}]}`, v0.7.156), and each
  `ok` run of the successor removes those names whatever their modification time
  (they have no other owner: one saved from Excel, or re-stamped by a copy, is
  still the retired table) unless the successor itself just wrote one, then the
  old record and `.done`. One it cannot remove (open in Excel)
  ends the successor's run `error`, naming it, with no marker -- a marked parser
  is cached and would never come back to it. A parser removed with NO successor
  -- or folded into one in another category folder, which `replaces:` cannot
  reach because it looks only in the successor's own (`cron_jobs` into `tasks`,
  v0.7.168) -- is listed in `data/retired_parsers.yaml` (`{id: {os, category, outputs}}`,
  globs allowed) and `core/retired.sweep`, first thing in `scheduler.run_all`,
  retires it the same way in every machine of its OS: names, `.outputs`, `.done`
  and `.assets` record. Never a loaded parser's: an id a parser still has (a copy
  in a user parser dir) is skipped, and so is a name a loaded parser of that
  folder writes (`<id>.csv`, `<short>_*`, its declared outputs). An entry can also
  name a table a live parser stopped writing (`web_404_paths`), for a case whose
  record predates v0.7.106. A file it cannot remove keeps the record, is tried
  again next run and is an `error` of that id in the run's results, so the
  verdict says the table was consolidated anyway (v0.7.161). Because an `ok` run can now remove a table, `art_usn`
  and `art_sum`, which ignored their tool's exit code, fail when the tool
  exits non-zero without writing one. Consolidation degrades the same
  way: a locked `.db` still produces the `.xlsx`, a locked `.xlsx` still produces the
  `.db`.
- **Never build a shell string.** Parsers get an argv list, which `procs.run` passes
  straight to `CreateProcess` — no quoting to get wrong. The one exception,
  `win_deepblue` (a PowerShell pipeline), was removed with DeepBlueCLI in v0.7.131.
- **Consolidation: no size filter.** Every CSV goes into BOTH the `.db` and the
  `.xlsx`. Only sheets beyond Excel's hard limits (1,048,576 rows / 16,384 cols,
  e.g. a multi-million-row MFT or USN) are skipped from the `.xlsx` and stay in the
  `.db` (xlsxwriter `constant_memory` keeps big sheets from blowing up RAM). Table/
  sheet names are clamped to 31 chars. Genuinely empty CSVs (a tool that wrote no
  header for a log with no hits) have no header → no table.
- **Consolidation: every value as written** (`core/tableload.py`, AE-123, since
  v0.7.213; pandas before). A CSV is read once with the `csv` module into a
  staging database beside the output (`.<unit>.aeng-stage.db`, removed after),
  each column judged a batch at a time, then copied into its table by one
  `INSERT ... SELECT` that gives each value its column's type. Only an empty cell
  is NULL (`NA`, `NULL`, `None` stay words); a column is INTEGER or REAL only
  when every value reads back as the text it was (`0001`, `+0100`, `1.50`, `-0.0`,
  integers next to floats keep the column TEXT; a blank no longer makes an integer column REAL; a value
  past 64 bits makes it TEXT); `True`/`False` stay words (pandas stored 1/0). A
  line with more fields than the header has no column to go to: it is not in the
  table, and it is COUNTED -- `report.txt` names the tables, the run's verdict is
  incomplete, and the consolidation marker keeps the count for a cached re-run.
  The header is named by pandas itself (`Unnamed: 1`, `a.1`), so no table
  changed its columns. A merged unit stages each volume as TEXT and types the
  union once, from the text; a column is a number only when every volume's is.
- **Consolidation: outputs & speed.** `emit_db`/`emit_xlsx` (the `.db` on, the `.xlsx` off by default since v0.7.200) pick
  which artifacts to build. Every sheet is read back out of its table (an
  `.xlsx`-only build loads into a scratch `.<unit>.aeng-merge.db`, as a merged one
  always did), so no table is held whole in memory. Measured against the pandas
  loader on twelve real tables, 1.4 GiB: 45 s against 47 s; on every table of
  the 39 local machines of four real cases, the same tables, columns and rows,
  and no line dropped; what changed is booleans and NA words, now as written.
  The inputs are hashed once per build, before they are read: the cache check
  and the marker use the same digest (AE-129).
  **Inside a unit the tables load side by side** (AE-129): when it has more
  than one, each CSV -- in a merged unit, each artifact's volumes, folded -- is
  loaded by a worker process into a database of its own under `CSVs/.aeng-parts/` and copied into the `.db`
  by SQLite, in the order a serial build writes them, so names and contents are
  the same. A unit gets the workers the units leave (`max_workers` divided by
  the units consolidating at once; one with `parse_processes: false`). Measured
  on two real units: 195 s -> 118 s (1.9 GiB of CSV) and 418 s -> 292 s
  (11.5 GiB); the biggest single CSV is now the floor.
  The `.xlsx` pass dominates — ~68% of consolidation time, as xlsxwriter
  writes cell by cell — so `emit_xlsx: false` is the biggest single speed-up when
  only the `.db` is needed. Across machines the work runs in a **process pool** (the
  `.xlsx` pass is pure-Python/GIL-bound, so threads barely overlap; ~2× on 4 real
  machines), each writing its own `.db`/`.xlsx`. The `.db` is rebuilt every run, so
  it is opened with `synchronous`/`journal` `OFF` (a derived artifact — durability is
  irrelevant).
- **Indexes and views in the `.db`** (`core/dbnav.py`, called once every table is
  written; in a merged build after the `VACUUM`). A table of `INDEX_MIN_ROWS`
  (100,000) or more is indexed on its time columns (`dbnav.time_columns`: the `_utc`
  ones, else the names an external tool uses or a bare `timestamp`, else `_local`;
  four at most) and on its pivot column (`_KEY_COLUMNS`, `_KEY_PREFIXES`).
  `db_indexes: false` leaves them out, and is part of the unit's fingerprint.
  Three views are built when their tables exist. `v_alerts` reads the same
  definition of a finding as `report.txt` (`findings.finding_columns`), and both
  take every row of an `alert_` table that carries no `level`, `severity` or
  `suspicious` column (the report since v0.7.201, AE-006); `v_logons` is Security 4624/4625/4648 or `art_logins` in one shape;
  `v_timeline` (v0.7.200, AE-046) puts those two and the sources in
  `dbnav._TIMELINE_SOURCES` in one UTC order -- SQLite's datetime() applies a value's
  offset; an alert table timed only by a `_local` column, an empty time and one
  before 1980 stay out. None may fail a build:
  an index or a view that cannot be created is logged at debug and skipped.
  Whatever lists a `.db`'s contents (`findings`, `coverage`, `sweep`, the MCP
  `list_tables`) asks for `type='table'`, and the `.xlsx` pass reads only the
  tables it wrote itself, so a view's rows are never counted, searched or written
  twice; a view is still readable by name, through `aeng mcp`'s `query` too. A new view goes in `dbnav.create_views`.
- **A parent that vanishes mid-parse is a CPython bug, not ours.** On Python 3.10
  for Windows the parent can die with `0xC0000005` and no traceback. The faulting
  instruction is `--self->mbuf->exports` in `_memory_release()`
  (`Objects/memoryobject.c`) with `self->mbuf == NULL`: the cyclic GC runs
  `memory_clear()` on a `memoryview` that still has a buffer exported,
  `_memory_release()` returns -1, `memory_clear()` casts it to `(void)` and
  `Py_CLEAR`s `mbuf` regardless — leaving a view that is NOT flagged
  `_Py_MEMORYVIEW_RELEASED` but has no buffer, so the next release dereferences
  NULL. Reproduced on 3.10.11 (`BufferError: memoryview has 1 exported buffer`
  raised from `tp_clear`, then the same `0xC0000005`). The views come from the
  process pool's pipes: `multiprocessing.connection._send_bytes` calls
  `_winapi.WriteFile(..., overlapped=True)`, which holds a `Py_buffer` on the
  source until the write completes; an exception there puts the frame — and the
  pending view — into a traceback cycle for the collector to find. Workaround is
  `parse_processes: false` (no pool, no pipe traffic). `gc.disable()` is NOT a
  workaround: it only defers the collection, and the crash then lands at
  interpreter shutdown instead. Diagnose these from
  `%LOCALAPPDATA%\CrashDumps\python3.10.exe.<pid>.dmp`.
- **Never capture a tool's output through a pipe.** `procs.run` redirects stdout and
  stderr to temp files. `Popen.communicate()` on Windows starts a reader thread per
  pipe, so capturing both cost **two threads per tool** — ~64 in the parent at
  `max_workers: 32`, on top of the task threads (measured: 32 concurrent tools took
  +97 threads with pipes, +33 with files). The parent was seen dying on a null
  dereference inside the interpreter — same instruction in every dump, always at
  ~128 live threads. The fault is below this code and unproven, but the thread count
  is the one thing that correlates and two thirds of it came from here. Files also
  keep a chatty tool's output off the heap. Decode the bytes here, never via
  `text=True`: EZ tools emit non-UTF8 and a strict decode turns a good parse into a
  crash.
- **Never write a sheet with `DataFrame.to_excel`.** The workbook is opened in
  xlsxwriter's `constant_memory` mode, which flushes a row the moment a later one is
  touched and drops anything written back into it. pandas emits cells **column by
  column**, so `to_excel` fills column 0 for every row and then loses every other
  column on every row but the last — silently, in the file the analyst opens.
  `_sheet_open` + `_append_rows` write whole rows in order instead. Hand xlsxwriter
  Python natives (`.item()` off numpy scalars): it falls back to `float()` for types
  it does not know, which rounds a `uint64` Amcache ID, and refuses NaN outright.

### Merging a host's shadow copies (`merge_vss`)

With `avoid_vss: false` every `VSS<n>` is its own machine, so a host with ten
snapshots produces eleven databases — and finding one logon means opening all
eleven. `merge_vss` (default **on**) folds them into one unit per host (its disk;
a memory unit of the same host always stays a unit of its own, see §10):
`consolidate.plan_units` groups machines by *(collection folder, host name)*,
and `_build_merged` writes `<coll>/HOST.db` beside `C/` and `VSS1/` instead of
inside either. The per-volume `CSVs/` are never touched — merging produces a
consolidated *view*, not a rewrite of the evidence, and `lateral.py` keeps
reading the CSVs per volume exactly as before.

- **Artifacts are paired by their path under `CSVs/`** (`EventLogs/art_evtx_security.csv`),
  not by basename: two different artifacts sharing a basename in different
  categories must stay two tables.
- **Deduplication happens in SQLite**, not in Python: the volumes are appended to a
  staging table and collapsed with `GROUP BY <every non-provenance column>`, which
  is bounded by disk rather than RAM (a set over 2.6M rows is not). Set
  `temp_store=FILE` for that sorter — the default `MEMORY` would spike by GBs.
- **The key is the whole row, deliberately.** An identifier key would be cheaper,
  but a cleared log restarts its record IDs, and then two genuinely different
  events collide. Whole-row means the worst case is "a duplicate survives", never
  "an event is lost".
- **Provenance columns are excluded from the key**, sniffed from the data (a value
  embedding the volume's own path) rather than a name list. EZ tools write the
  parsed file's full path into every row; leaving `SourceFile` in the key made a
  whole-row match find **zero** duplicates across eleven volumes.
- **`volumes`** records which volumes carried each surviving row, normalised into
  volume order (`group_concat` emits in scan order). `WHERE volumes='VSS3'` is the
  "what does only this snapshot still hold" query, and `report.txt` gains a
  contribution table with that count per volume — which is what tells the analyst
  which snapshot is worth opening.
- **VACUUM at the end.** Dropping the staging table only frees its pages to the
  free list, so the file would keep the high-water mark of the biggest artifact it
  staged (measured: 214 MB of file for 94k surviving rows → 30 MB after).
- Merging is also **faster** than not merging — the `.xlsx` pass runs once per host
  rather than once per snapshot (measured on a synthetic 11-volume host, 627k rows:
  24.8s/34.5 MB merged vs 49.7s/208 MB per-volume).
- Outputs a previous *unmerged* run left inside `VSS<n>/` are **reported, never
  deleted** — removing files from inside a case is the analyst's call. (The one
  removal the engine makes is narrower: a table a parser recorded writing and
  stopped writing on its own `ok` re-run, in its own output folder -- see
  Idempotency, v0.7.106.) But a count
  and one example are not something anyone can act on: `write_stale_list` puts the
  **exact** paths in `<case>/stale-outputs.txt`, one per line and nothing else, so
  the list feeds a pipeline as it stands. Deriving it by hand is where it goes
  wrong — the same folders hold outputs the run *does* rebuild, and the two differ
  only by which volume directory they sit in, so a hand-written filter comes out
  too broad (catching a live machine's current `report.txt`) or too narrow (missing
  the per-snapshot `.db` files, which are the ones holding the gigabytes). The file
  is rewritten every run and truncated once nothing is stale, so it never outlives
  the files it names.
- **Dirty ESE databases.** ESE DBs collected live (SUM `.mdb`, the Search
  `Windows.edb`) are in a dirty-shutdown state; SumECmd refuses them yet exits 0 (a
  plain command parser would silently produce nothing). The `art_sum` handler
  copies them to a temp dir and runs `esentutl /r` (with `/d` on the copy, not the
  path the logs recorded) + `/p` before SumECmd — never touching the evidence.
  SIDR reads a dirty `Windows.edb` as it lies, so `art_search_index` runs it there
  first and takes the same repaired-copy route only when SIDR fails (a torn page),
  with a warning; Windows 11's SQLite `Windows.db` is always read from a copy.
- **Timeouts.** Set `timeout` realistically (SRUM/MFT are slow).
  It is applied to `command:` parsers only — `runner._run_handler` does not
  enforce it, so a pure-Python handler has no timeout of its own (one that runs a
  tool passes `procs.run` its own, as `art_search_index` and `art_sum` do) and a
  hang shows up as the scheduler heartbeat naming it while the run waits.

---

## 13. Community threat lists (`handlers/_awesome.py`)

The parsers themselves -- what each reads, writes and depends on -- are in
`docs/atlas.html` (§4b) and `aeng list-parsers`; this section and the next keep
the design of the shared pieces several parsers use.


`handlers/_awesome.py` reads the mthcht/awesome-lists CSVs (MIT) that `setup` and
`update` fetch into `assets/awesome/`. They are ENRICHMENT everywhere they are
used: a parser without them keeps its own structural detectors and loses only the
tool name and the reference, which matters because a fresh install has not
fetched them yet.

What makes them usable at all is `metadata_tool_type`. A large share of the
entries are `greyware_tool` — PDQ, the RMM agents — and on a managed estate those
fire constantly. So a consumer FLAGS what the list calls `offensive_tool` and
REPORTS what it calls greyware, which keeps the flag rate low enough that
`findings.py` ranks the table where it belongs.

Patterns are a shell-glob dialect (`*foo*`, `Live_*`, a bare name) translated to
an ANCHORED regex by `_awesome.to_regex`. The anchoring is the whole trap: the
list carries `\Defender` as a backdoor's task name, and matched as a substring it
covers every Defender task on every healthy machine in the case.

**`_awesome.match` is indexed, and had to be** (v0.7.48). It scans every entry and
deliberately does not stop at the first hit — it is looking for an `offensive` one
further down — so on a list of 738 extensions one value cost 738 regex searches,
and the ransomware detectors (removed in v0.7.161) asked three times per filename.
Measured on a real case's
8,831,237 filesystem rows: 162 µs per name, and **1,146 s of a 757 s run to produce
45 rows** — seven times the cost of building the entire bodyfile it was reading.
The patterns turned out to have shape: 224 of the 232 note names carry no `*` at
all, and 732 of the 738 extensions are `*X`, which is "ends with X". So
`Patterns` indexes them as a set, the suffixes and one alternation for
the handful left over, and answers *could anything match* before the scan runs.
The suffixes were a `str.endswith` tuple until v0.7.120, which made them one trie
regex over the REVERSED strings, asked at position 0 of the reversed name: on a
container node's 17 M bodyfile rows the 732-way `endswith`, twice per file, had
become that scan's largest cost (with the bodyfile read as tuples
rather than dicts: 23.4 s -> 16.9 s per 2 M rows, the same table).
Measured: **162 µs → 6.2 µs, 27×**, with zero disagreements against the old scan
over every pattern shape the lists contain. The scan still decides WHICH entry
matched, because that depends on list order and on `offensive`; the index only
ever says no. Its one dangerous failure is saying no where the scan would say
yes — a detection lost in silence — so the classification is exact rather than
heuristic, and two tests hold it there.

Only the lists this engine has an artifact to match against are fetched, each
with a consumer: the services list feeds `art_service_installs`, the scheduled-task
list `art_task_installs` (the two ransomware lists went with their detectors in
v0.7.161). Deliberately absent
altogether: the 431 KB user-agent list (it would swamp `web_suspicious.txt`,
nineteen curated low-FP indicators) and the named-pipe / mutex lists, which need live
handle enumeration that no collector here performs.

EZ Tools coverage is complete for disk triage: EvtxECmd, RECmd, AmcacheParser,
AppCompatCacheParser, PECmd, SrumECmd, MFTECmd ($MFT + $J), SBECmd, LECmd, JLECmd,
RBCmd, SumECmd, RecentFileCacheParser. Deliberately excluded: bstrings / rla
/ VSCMount / iisGeoLocate (utilities, not artifact parsers) and SQLECmd (generic
map-driven framework, not a single artifact).

---

## 14. Sigma engines (`lin_sigma`, `lin_web_sigma`, `core/sigma_engine.py`)


Runs the SigmaHQ Linux ruleset -- since v0.7.208 the analyst's fork as `aeng update`
mirrors it into `assets/sigma_disk_linux/` (less its `not-adaptable.txt`), else the
bundled snapshot (`data/sigma/linux/`, pinned in `data/sigma/VERSION`) -- over the
**raw UAC logs** — not the consolidated `.db` —
and, since v0.7.166, its process_creation rules over what the host ran:

- The **process** table (`lin_sigma._process_rows`): every command of every shell
  history (`lin_bash.iter_history_timed`; one line split into the commands it
  chains with `|`, `;`, `&`, `&&`, `||` outside quotes and groups, a `#` comment
  dropped, and the commands inside its `$(...)`, backquotes and `(...)` added --
  they run too) and every process UAC's `ps` captured, with its parent from
  `/proc` and its start time as sortable local time. First and last time of a
  match are its earliest and latest, not the first and last row read. `source` in `alert_log_sigma.csv` says
  `art_shell_history` or `processes`. A bare command name is written `Image` = `/name`,
  the form `Image|endswith: '/curl'` rules expect (a history names the command,
  not the binary). Only the process_creation rules read this table, in addition
  to the auditd table they are compiled for, and not the `informational` ones
  (context, not alerts: 95 of 167 new rows on a four-host UAC case, every `rm` a "File
  Deletion"); keyword and auditd-record rules never see a typed command. A match
  is one row per rule, source and text: a command typed and the same one seen
  running are two facts (both timed in UTC since AE-125, `ps`'s start through the
  host's zone).

- `core/sigma_engine.load_rules()` compiles every rule to a SQLite query with
  `pysigma` + `pysigma-backend-sqlite` (cached). Rules route by logsource:
  auditd / process_creation / network / file → the **auditd** table; everything
  else → the **syslog** table. Unbound "keywords" are mapped onto a `message`
  column as `LIKE` substrings (a small pipeline); syslog rules that name a
  `service` are constrained by the parsed `proc` so a broad keyword (cron's
  `REPLACE`) can't match unrelated daemons. The table the query reads is
  substituted on the query's own shape (`_retable`), not on the backend's
  placeholder: `pySigma-backend-sqlite` wrote `FROM <TABLE_NAME>` up to 1.x and
  `FROM logs` from 2.0.0, and a query left pointing at the backend's default table
  matches nothing and reports nothing, which reads like a quiet host. A shape this
  build does not recognise raises and is counted as skipped, and a ruleset that
  compiled NOTHING is a warning rather than a debug line (v0.7.76). The dependency
  is capped at `<3` for the same reason: a major release of it is adopted with the
  suite as evidence, not by whoever installs next.
- `lin_sigma` flattens auditd (groups records by serial, decodes hex EXECVE
  args, maps syscall number→name, synthesises `Image`/`CommandLine`/
  `CurrentDirectory`/`User` so process_creation rules match) and loads syslog
  (auth/syslog/messages/secure incl. `.gz`; dated archives skipped — unlike
  `lin_auth`, which reads them: this handler spends a fixed line budget from the
  newest line backwards, so more archive buys no more window, only more
  decompression. Lifting it needs a time window, not a wider pattern) into
  in-memory SQLite, runs each rule, writes `alert_log_sigma.csv` (level-sorted;
  one row per rule, source and distinct text, with `count` and the earliest and latest match in UTC, `first_seen_utc` / `last_seen_utc`
  (AE-125: an auditd epoch, a syslog line or `ps` time through the host's zone -- empty
  where none is found -- and history, bodyfile and socket times as they are);
  since v0.7.208 the file_event rules also run over `art_bodyfile` (`TargetFilename`, regular
  files and links, in gated batches) and the network_connection rules over `art_process_network`
  (`Initiated` as alert_win_sigma's, ports as integers, no `DestinationHostname`), one row per
  rule and source for those two)
  → `Detections/`. Syslog is the most RECENT 500 k lines (read from EOF via
  `_lincommon.tail_lines`), smallest files first so a multi-GB `messages` can't
  crowd out auth.log/secure. **auditd has the same 500 k ceiling** and reads
  `audit.log*` newest rotation first (each file parsed on its own — the audit serial
  that groups an event's records is only unique within one file). It was uncapped
  until v0.5.3, which on a host with audit rules loaded meant every line of a
  hundreds-of-MB `audit.log` became a dict, then a row, then an in-memory SQLite
  row — the one path in this handler that had no bound while its syslog twin did.

Validated on 4 UACs (one with 6.3 GB of logs): 6 hits on one (auditd ADD_USER
+ remote-file-copy), 3 on another, 0 on the rest — clean after the service
constraint removed the cron-on-kernel FPs. `sigma` and `bodyfile` are the
heaviest Linux parsers; per-machine sigma is ~2-20 s in isolation but ~90-115 s
wall-clock under a thread pool (CPU-bound work + the GIL). A full 4-UAC
run is ~4 min. Going faster needed a process pool for the parse phase (the GIL
serialises pure-Python parsers) — since shipped and on by default (`parse_processes`),
the same lever later applied to consolidation.

**Coverage depends on the collected logs.** auditd-record rules need auditd with
execve auditing (only one host had auditd here, and without execve rules); syslog
rules need the relevant service logs. The process_creation rules -- 122 of the
210 -- no longer need auditd since v0.7.166, except the 4 `informational` ones:
the other 118 also read the shell histories and UAC's `ps`, which see what was
typed and what was running, but not a command run by a service with no shell. To get more out of Sigma, collect auditd (execve)
and / or Sysmon-for-Linux in UAC.

**Web ruleset (`alert_web` + `sigma_engine.load_web_rules()`).** The same engine
runs SigmaHQ's `rules/web` -- the analyst's fork as `aeng update` mirrors it into
`assets/sigma_disk_web/` (v0.7.198), less the rules its `not-adaptable.txt` lists, else the
bundled snapshot (`data/sigma/web/`, same pinned commit) -- over Apache/nginx access logs — the UAC's `var/log/apache2|httpd|nginx`
plus any the server config names elsewhere (v0.7.151), and the loose `weblogs` drop, via the shared `iter_records` -- the one parse
pass, whose files `iter_access_files` discovers (v0.7.87). Only the
**webserver** rules are bundled (13 `category:webserver` + 3 apache/nginx
`service`): the 29 `category:proxy` rules target OUTBOUND forward-proxy logs and,
on inbound access logs, their exact-UA matches false-positive on legit old
browsers / Googlebot — so they are excluded (and the loader also skips any
`category:proxy` rule defensively). sqlmap/scanner UAs are covered by the
`web_suspicious.txt` indicators, read in the same pass. Each request a rule could match (see below) is
loaded into an in-memory `web` table whose columns are named after the Sigma webserver field taxonomy
(`cs-method`, `cs-uri-query`, `cs-user-agent`, `sc-status`, …) so the back-quoted
rule SQL binds directly — no field-mapping pipeline; `keywords` map onto
`message` = the raw request URI (rules already list both encoded and decoded
payloads). Absent UA/referer (`-`) → NULL (so `IS NULL` filters like ReGeorg
work), status stored as INTEGER (so `sc-status=404` compares). Rows stream in
100 k batches (bounded memory on multi-GB logs); matches aggregate to ONE row per
(rule, client IP) — count, first/last seen, sample URI, offline IP origin —
because the triage unit is "rule X fired N times from source Y", not every
scanner request (every request is in art_web_access). Since v0.7.109 a request
enters the table only if some rule could match it: `core/sigma_prefilter.py`
reads each compiled rule's WHERE clause and derives, per column, literals one of
which every match must contain (a LIKE's longest fixed run; for OR, both sides';
for AND, the narrower side; text preferred over an equality like `cs-method =
'GET'`). A clause it does not recognise -- `NOT`, `IS NULL`, a number, any other
operator -- yields nothing, as does a column name that does not resolve to one
of the table's (without regard to case, as SQLite resolves it), and a rule left
with nothing keeps reading every
request; all 16 bundled rules derive one today. The literals are matched as one
trie-shaped regex per column over the lowered value (`str.lower()`; the
literals are ASCII, so a run found in a value is still found once both are lowered). On 1 M synthetic
requests with 1 % attacks: insert + rules 10.3 s -> 1.8 s, identical output;
`tests/test_sigma_prefilter.py` checks, for every bundled rule and on rows built
from its own patterns in every method/status/UA/referer shape, that each row it
matches passes the gate. Output `alert_web.csv`
→ `Detections/`. Validated on a mixed scanner corpus (bWAPP/DVWA + acunetix/
netsparker/w3af exports): 14 detections — SQLi, XSS, SSTI, Windows-webshell,
path-traversal, source-code enumeration — no proxy-UA FP flood.
