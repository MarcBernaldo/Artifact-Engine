<p align="center">
  <img src="docs/img/logo.png" alt="Artifact-Engine logo" width="240">
</p>

<h1 align="center">Artifact-Engine</h1>

<p align="center"><i>DFIR triage &#183; parse &#183; detect &#183; connect</i></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-PolyForm%20Noncommercial-orange.svg" alt="License: PolyForm Noncommercial 1.0.0"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+"></a>
  <img src="https://img.shields.io/badge/evidence-Windows%20%7C%20Linux-lightgrey.svg" alt="Evidence: Windows and Linux acquisitions (the engine runs on Windows)">
  <img src="https://img.shields.io/badge/forensic%20parsers-202-brightgreen.svg" alt="Parsers">
</p>

Artifact-Engine turns a folder of forensic collections into one database per
machine, ready to investigate. Point it at a case and it:

1. hashes everything you received (chain of custody);
2. unpacks the collections: **KAPE** and **Velociraptor** (Windows), **UAC**
   (Linux), memory images, and loose web-server, FortiGate or event logs;
3. runs **202 forensic parsers** (120 for disk and logs, 82 for memory) in
   parallel;
4. builds a SQLite `.db` per machine with every result, ready-made views
   (alerts, logons, timeline) and a `report.txt` of what was found;
5. draws the lateral movement between machines.

Detections run on top: Sigma, Hayabusa, YARA, remote-access and tunnel tools,
misused Windows binaries, vulnerable drivers, exfiltration commands and
persistence. Parsers are declared in YAML, so adding one is easy.

<p align="center">
  <img src="docs/img/lateral_movement.png" alt="Cross-machine lateral-movement graph" width="900">
  <br>
  <sub><code>lateral_movement.html</code>: who authenticated where and how, and every
  pivot chain, in time order.</sub>
</p>

## Install

Windows, Python 3.10 or newer (3.13 recommended) and git:

```powershell
git clone https://github.com/MarcBernaldo/Artifact-Engine.git
cd Artifact-Engine
pip install -e .
aeng setup
```

`aeng setup` downloads the external tools, detection rules and lookup data. The
EZ Tools also need the .NET 10 runtime (`winget install Microsoft.DotNet.Runtime.10`).
For memory images, install with `pip install -e ".[memory]"`.

Keep it current with `aeng update`. `INSTALL.bat` adds an *Artifact-Engine* entry
to the folder right-click menu.

## Use

Put what you received in one case folder, then:

```powershell
aeng run -p "C:\Cases\my-case"
```

Then read, in this order:

1. `run-summary.txt` at the case root: every machine and how its run went.
2. `report.txt` beside each machine's `.db`: log coverage and findings.
3. `<machine>.db` in any SQLite browser, starting with the views `v_alerts`,
   `v_logons` and `v_timeline`.
4. `lateral_movement.html` at the case root.

Exit code `0` means complete, `2` means it ran but something is missing (the
summary says what), `1` means it could not run.

| Command | What it does |
|---|---|
| `aeng run -p <case>` | Process a case. Running it again only redoes what changed. `--force` redoes everything (use it after `aeng update`). |
| `aeng sweep -p <case> -q <value>` | Find an IP, user, hash or file name in every machine. `--ioc-file`, `--csv`, `--raw` (search the evidence files too), `--memory` (the memory images). |
| `aeng lateral -p <case>` | Rebuild only the lateral-movement graph. |
| `aeng update` | Update the engine, rules and lookup data. `--check` only reports. |
| `aeng setup` | Download what is missing. |
| `aeng mcp --root <folder>` | Let an AI assistant read and run your cases (MCP). |
| `aeng list-parsers`, `aeng list-profiles` | What the engine parses and recognises. |

## Documentation

- **[User guide](docs/GUIDE.md)**: everything needed to use the tool: preparing a
  case, the outputs, searching, memory images, detections, configuration, the MCP
  server and troubleshooting.
- [Parser map](docs/atlas.html): every parser, where it reads from and what it
  produces.
- [Custom detections](docs/CUSTOM_DETECTIONS.md), [lateral movement](docs/LATERAL_MOVEMENT.md),
  [web metrics](docs/WEB_METRICS.md).
- [Architecture](docs/ARCHITECTURE.md): how it works inside, for contributors.

## Bugs, contributions, security

Issues are public: replace host names, users, IPs, domains and paths with
placeholders (`HOST-01`, `jdoe`, `10.0.0.5`, `example.local`) before pasting, and
include `aeng -V`, the phase the run was in and the relevant lines of
`run-summary.txt`. See [CONTRIBUTING.md](CONTRIBUTING.md) to contribute, and
[SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Licence and third-party content

The engine is licensed under PolyForm Noncommercial 1.0.0 (see `LICENSE`). The
tools, rules and data it uses keep their own licences; no external binary is
shipped in this repository. They are listed in
[THIRD_PARTY.md](docs/THIRD_PARTY.md).

If you share a `web_metrics.html`, an `.xlsx` or an extract with the `country` /
`asn` columns outside your organisation, the db-ip credit (CC BY 4.0) has to go
with it. The HTML report includes it; add it yourself to anything you copy out.
