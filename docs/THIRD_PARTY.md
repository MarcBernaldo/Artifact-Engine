# Third-party content

The engine itself is PolyForm Noncommercial 1.0.0 (see [LICENSE](../LICENSE)). Everything it
*uses* keeps its own terms; the rows marked bundled ship in this repository, the
rest arrive at runtime — `src/artifact_engine/tools/`
is not part of this repository, and no external binary is redistributed here.

| What | Where it comes from | Note |
|---|---|---|
| **Linux symbol tables (ISF)** | Abyss-W4tcher/volatility3-symbols | No license stated. Fetched at run time by Volatility (`--remote-isf-url`), one file per kernel, cached by Volatility; never shipped or redistributed here. |
| **db-ip country / ASN lite** | download.db-ip.com | **CC BY 4.0 — attribution required.** The `art_web_metrics` report carries the credit in its footer. |
| **world_map.json** | Natural Earth 110m | Public domain, no attribution required. |
| **Sigma rules** (bundled) | SigmaHQ | Detection Rule License. Upstream commit recorded in `data/sigma/VERSION`; rule `author`/`id` metadata is preserved. |
| **Sigma rules** (adapted fork) | MarcBernaldo/sigma, `aeng` branch, a fork of SigmaHQ | Detection Rule License, inherited; adapted rules keep their `author` and `id`. Fetched by `update` into `assets/sigma_disk/`, never redistributed here. |
| **signature-base YARA** | Neo23x0 / Florian Roth | Detection Rule License. Fetched by `setup`/`update`, never redistributed here. |
| **YARA-Forge** (`extended` package) | YARAHQ/yara-forge, gathering public YARA repositories | **Each repository's own licence** (MIT, BSD, Apache-2.0, GPL-3.0, Unlicense, CC BY-SA 4.0, DRL 1.1). Fetched by `setup`/`update` into `assets/yara/yara-forge/` and never redistributed here. Only the repositories listed in `downloader.FORGE_LICENCES` are kept, each in its own file with its licence header. A repository that states no licence is left out. |
| **awesome-lists** (service / task names) | mthcht/awesome-lists | **MIT — attribution required.** Fetched by `setup`/`update` into `assets/awesome/`, never redistributed here. Rows that quote a list carry its `metadata_reference` back into the CSV. |
| **MalwareBazaar, ThreatFox, URLhaus** (known malware, C2, malicious URLs) | abuse.ch | **abuse.ch Terms of Use**: free for non-profit use; commercial use may need a paid subscription. Downloaded by `run` (when a day old) and `update` with the user's own key and reduced to a local index (`assets/threat_intel/`); never committed or redistributed here. |
| **LOLRMM** (bundled, `rmm_lolrmm.yaml`) | magicsword-io/LOLRMM (lolrmm.io) | **Apache-2.0.** Generated from the published `rmm_tools.json` by `core/lol_import.py`; source and retrieval date in the file's header. |
| **WTFBins** (bundled, `wtfbins.yaml`) | mttaggart/wtfbins (wtfbins.wtf) | **MIT.** Generated from the repository's pages by `core/lol_import.py wtfbins`; source and retrieval date in the file's header. |
| **LOTTunnels** (tunnel tools and domains) | LOTTunnels/LOTTunnels.github.io | **GPL-3.0.** Fetched by `setup`/`update` and turned into `assets/lottunnels/tunnels.yaml` on your machine; neither the pages nor that list are committed or shipped (`.gitignore`, `exclude-package-data`). |
| **WADComs** (reference only) | WADComs/WADComs.github.io | **GPL-3.0.** A reference for tool names only: the Active Directory tools in `suspicious_tools.txt` were chosen from the commands it lists; none of its pages or data are copied, fetched or shipped. |
| **LOLExfil** (bundled, `exfil_lolexfil.yaml`) | lolexfil/lolexfil.github.io | **MIT.** Generated from the published `tools.json` by `core/lol_import.py exfil`; source and retrieval date in the file's header. |
| **hayabusa, EZ Tools** | upstream releases | Invoked as separate processes, never linked. Fetched at runtime. |
| **Hindsight** (`hindsight.exe`) | RyanDFIR/hindsight (release v2026.11, sha256-pinned) | **Apache-2.0** as stated upstream. Invoked as a separate process, never linked. Fetched at runtime. |
| **Right-click menu icon** (bundled, `data/assets/artifact-engine.ico`) | "Forensics" icon by [Icons8](https://icons8.com) | Icons8 free license: **attribution required** -- this row is it. |

Reports quote YARA **rule identifiers**, never rule text, so a delivered report
is not a redistribution of a rule set.

One obligation is inherited by whoever *runs* the tool rather than by the code:
if you share a `web_metrics.html`, an `.xlsx` or any extract containing the
`country` / `asn` columns outside your own organisation, the db-ip credit has to
travel with it. It is built into the HTML report; for a spreadsheet or an extract
you copy out by hand, add it yourself.

Licence terms above are recorded from each project's published statement and are
not legal advice; check upstream before relying on them commercially.
