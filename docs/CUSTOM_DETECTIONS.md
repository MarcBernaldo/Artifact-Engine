# Your own detections

The engine's detections come from three places:

1. **Logic inside the parsers** (encoded PowerShell, reverse shells, GTFOBins
   escapes, the web flags...). Changing it means changing code.
2. **Public rule sets**, downloaded and kept current by `aeng setup` and
   `aeng update`: SigmaHQ, Hayabusa, YARA (signature-base, YARA-Forge),
   LOLDrivers, LOLRMM, LOLBAS, LOLExfil, LOTTunnels.
3. **Lists and rules you can extend**, described here: text files the parsers read
   at run time, and your own Sigma rules.

A match is a **lead, not a verdict**: it marks a row for you to check in context.
Keep every entry specific. A broad pattern buries the real hits.

## The lists you can edit

They are in `src/artifact_engine/data/assets/` in your clone.

| File | Looks at | Hits go to |
|---|---|---|
| `web_suspicious.txt` | Web requests: the path and query of requests that were **served** (200), and the user agent of any request. | `alert_web`, one row per label and source IP. |
| `suspicious_tools.txt` | Command histories (PowerShell, bash and other shells, vim, REPLs); on Windows also every saved command line (processes, tasks, services, PowerShell and Sysmon events) and the file name of every program that ran or is on disk. | `alert_suspicious_tools`, `alert_suspicious_commands`, and the `suspicious` / `reason` columns of the history tables. |
| `rmm_tools.yaml` | Every program that ran on Windows, and the programs on disk: remote-access tools by file name or install folder. | `alert_rmm`. |
| `lolbas.yaml` | Legitimate Windows programs found in a place they should not be (Temp, Downloads, ProgramData). | `alert_lolbas`. |

### Format of the `.txt` lists

One pattern per line, matched as a case-insensitive regular expression:

```
# comments and blank lines are ignored
sqlmap                          <- the pattern is also its label
scanner_ua = nikto|nuclei       <- label = pattern
rce = /cgi-bin/.*bash    # note <- a comment after two spaces and "# " is removed
```

A wrong regular expression is reported and skipped; it never stops the run.

Web requests are decoded before matching (URL-decoded twice, lowercase), so
`%2e%2e%2f` matches the same rule as `../`. Command lines are matched as typed.

### What to put in them

- **`web_suspicious.txt`**: things odd to see answered by a server: scanner user
  agents, webshell file names, exposed backups, a specific CVE's path. Not
  injection payloads (the SigmaHQ web rules cover those), and not broad words:
  `/(shell|cmd)\.` also matches `shell.png`. Anchor to a file extension or a
  specific path.
- **`suspicious_tools.txt`**: named attacker tools (mimikatz, rubeus, chisel,
  rclone...) and unmistakable commands (`wevtutil cl`, `ssh -R`, `history -c`).
  Check that each one does **not** match the harmless form (`wevtutil qe`,
  `ssh -L`, `history`).
- **`rmm_tools.yaml`**: a remote-access tool by `files` (the program name,
  anywhere) or `paths` (part of its install folder, starting with `\`). A hit
  means "this tool was on the machine"; you decide if it was the authorised one.
- **`lolbas.yaml`**: a Windows program name worth flagging when it is outside its
  normal folder.

### When an edit takes effect

On the next `aeng run`, in every case: the parsers that read the edited file run
again, with no `--force`.

### Edits and `aeng update`

These files are part of your clone, so an edit is a local change. With one,
`aeng update` still updates the rules and lookup data, but leaves the engine
itself alone and says it is blocked. To update the engine too, put your changes
aside and back:

```powershell
git stash
aeng update
git stash pop
```

## Files you do not edit

- Generated from a public catalog and shipped with the engine:
  `rmm_lolrmm.yaml` (LOLRMM), `wtfbins.yaml` (legitimate programs that look like
  an intrusion), `exfil_lolexfil.yaml` (LOLExfil) and `loldrivers_hashes.json`
  (LOLDrivers). They change when the project regenerates them.
- Written on your machine by `aeng setup` / `update` and replaced on each update:
  `lottunnels/tunnels.yaml` (LOTTunnels), and the downloaded YARA and Sigma
  folders.

## Your own Sigma rules

`sigma_rules_repo` in `config.yaml` names a git repository (a URL or a local
folder) with your Sigma rules. By default it is the project's public
[artifact-engine-sigma](https://github.com/MarcBernaldo/artifact-engine-sigma)
repository. Point it at your own, or set it to `""` to turn it off. `git` must
be on PATH.

```yaml
sigma_rules_repo: https://example.local/team/sigma-rules.git
```

`aeng update` downloads it. Put the rules in these folders:

| Folder | Runs over | Hits go to |
|---|---|---|
| `rules/windows/process_creation/` | The event logs (Hayabusa); the programs and command lines the disk recorded (Prefetch, Amcache, ShimCache, tasks, services, PowerShell history...); memory processes. | `alert_hayabusa`, `alert_win_sigma`, `alert_mem_sigma` |
| `rules/windows/file_event/`, `file_delete/` | The event logs; the MFT and the USN journal. | `alert_hayabusa`, `alert_win_sigma` |
| `rules/windows/registry_set/`, `registry_event/`, `registry_add/` | The event logs; the registry hives' values. | `alert_hayabusa`, `alert_win_sigma` |
| `rules/windows/network_connection/` | The event logs; the process network table. | `alert_hayabusa`, `alert_win_sigma` |
| `rules/windows/builtin/<service>/` | The event logs only. | `alert_hayabusa` |
| `rules/linux/...` | auditd, syslog, processes. | `alert_log_sigma` |
| `rules/web/` | Web access logs. | `alert_web` |

The rules are copied into the engine on every update; a rule you place by hand in
those copies is removed. A changed rule re-runs only the parsers that use it.

### The adapted SigmaHQ rules

SigmaHQ's Windows rules are written for event logs. To run them over the disk
(where an MFT row names no process, and a registry hive holds state, not changes),
the engine uses an adapted copy from a SigmaHQ fork, set by `sigma_disk_repo` and
`sigma_disk_branch`, and fetched by `aeng update`. Hayabusa keeps using the
original rules over the event logs. You do not need to change these settings.
