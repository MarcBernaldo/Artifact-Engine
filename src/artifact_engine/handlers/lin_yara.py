"""Handler: YARA scan of high-risk directories. Output: alert_yara.csv

Compiles every rule under <assets>/yara/ -- the small bundled set plus, when
`aeng setup` has fetched them, Florian Roth's signature-base (assets/yara/
signature-base/) and the YARA-Forge repositories with a reviewed licence
(assets/yara/yara-forge/), and any rules you drop there yourself -- and scans the
directories an attacker actually stages in: /tmp, /var/tmp, /dev/shm, the web
roots, user homes, /root and /usr/local/{bin,sbin} -- plus the binaries UAC
rescued out of /proc, which are the only copy of a payload that unlinked itself
and which no walk of the filesystem can reach by construction. Each rule file
is compiled on its own first so one bad file (missing module/external) can't
sink the set; LOKI/THOR external variables are supplied so signature-base rules
load.

FP discipline (the big trap on UAC data): the collector unpacks itself and the
THOR scanner under /tmp/<tag>/, and THOR ships thousands of malware signatures
and rule files -- scanning them would self-match massively. So the walk prunes
the collector/THOR/rule-repo trees, btrfs/zfs snapshots, EDR vendor dirs, and
anything over a size cap (implants/shells are tiny). category: detections.

Self-gates (HandlerSkip) when yara-python or the rules are unavailable, or when
there is neither a staging directory NOR a rescued binary to scan -- an
acquisition can carry one without the other.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from artifact_engine.core.runner import HandlerSkip
from artifact_engine.handlers._lincommon import root, write_csv
from artifact_engine.handlers.lin_recovered_exe import recovered_binaries

_SNAPSHOT = re.compile(r"/\.snapshots/\d+/snapshot/|/\.zfs/snapshot/")
_MAX_BYTES = 30_000_000          # implants/webshells are small; skip big blobs

# Directories to scan, relative to [root]. Webroots reuse the webshells set.
_SCAN_DIRS = ("tmp", "var/tmp", "dev/shm", "var/www", "srv/www", "srv/http",
              "usr/share/nginx", "root", "usr/local/bin", "usr/local/sbin")
_HOME = "home"                   # plus each user's home (one level down)

# Directory names whose subtree is never an attacker's loose drop, so scanning
# them only yields FPs: the collector + THOR + rule repos (self-match), EDR
# vendor trees, vendored dependency trees (legit code that trips generic rules),
# and config-management agents (Salt ships modules full of curl|bash, sockets).
_PRUNE_EXACT = {
    "signature-base", "yara-forge", "yara-rules", "yara", "sigma", ".snapshots", ".zfs",
    "__pycache__", "site-packages", "dist-packages", "node_modules", "vendor",
    "bower_components", "venv-salt-minion",
}
_PRUNE_SUBSTR = ("thor", "sophos", "crowdstrike", "falcon", "defender", "mdatp",
                 "salt-minion")

# Files that are never the target (compiled artefacts, shell history already
# parsed elsewhere, the collector's own log).
_SKIP_EXT = {".pyc", ".pyo", ".map"}
_SKIP_NAMES = {
    "uac.log", ".bash_history", ".zsh_history", ".sh_history", ".history",
    ".mysql_history", ".psql_history", ".python_history", ".lesshst",
    ".node_repl_history", ".rediscli_history",
}


def _prune(name: str) -> bool:
    low = name.lower()
    if name.startswith("uac-") or low in _PRUNE_EXACT:
        return True
    if name.startswith(".root_") and name.endswith("_salt"):   # Salt minion temp tree
        return True
    return any(s in low for s in _PRUNE_SUBSTR)


# External variables LOKI/THOR-style rules (signature-base) reference. Defined
# (empty) at compile time so those rules don't fail with "undefined identifier";
# the path-based ones are supplied per file at scan time.
_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "",
              "owner": "", "md5": "", "type": "", "imphash": ""}


def _externals_for(name: str, rel: str, ext: str) -> dict:
    e = dict(_EXTERNALS)
    e.update(filename=name, filepath=rel, extension=ext)
    return e


def _compile_rules(assets: Path, log):
    """The rule set, compiled. Called once there is something to scan: without
    yara-python or a rule that compiles, that something goes unscanned, so each is
    an error, not a skip (AE-138)."""
    try:
        import yara  # local: optional, only needed for this parser
    except ImportError as e:
        raise RuntimeError("yara-python not installed (pip install yara-python)") from e
    rule_dir = assets / "yara"
    if not rule_dir.is_dir():
        raise RuntimeError("no yara rules in assets/yara (run 'aeng setup')")

    # Recurse so downloaded sets (assets/yara/signature-base/) load too. Compile
    # each file alone first and keep only those that succeed (a single bad file
    # -- bad module, missing external -- otherwise kills the whole combined set).
    paths = sorted(p for p in rule_dir.rglob("*") if p.suffix.lower() in (".yar", ".yara"))
    ok: dict[str, str] = {}
    skipped: list[str] = []
    used: set[str] = set()
    for p in paths:
        try:
            yara.compile(filepath=str(p), externals=_EXTERNALS)
        except yara.Error:
            try:
                p.read_bytes()
                skipped.append(f"{p.name} (does not compile)")
            except OSError:                 # what an antivirus holding the file looks like
                skipped.append(f"{p.name} (unreadable: an antivirus?)")
            continue
        ns = p.stem
        while ns in used:                 # namespace per file -> dup rule names ok
            ns += "_"
        used.add(ns)
        ok[ns] = str(p)
    if not ok:
        raise RuntimeError("no compilable yara rules")
    if log:
        log.debug(f"yara: {len(ok)} rule file(s) loaded, {len(skipped)} skipped")
        # A warning, not debug: a skipped file is rules the scan silently runs
        # without, and none of the bundled or synced sets is expected to skip one.
        if skipped:
            more = f" and {len(skipped) - 5} more" if len(skipped) > 5 else ""
            log.warning(f"[!] yara: {len(skipped)} rule file(s) skipped, their rules are "
                        f"not in this scan: {', '.join(skipped[:5])}{more}")
    try:
        return yara.compile(filepaths=ok, externals=_EXTERNALS)
    except yara.Error as e:
        raise RuntimeError(f"yara rules failed to compile: {e}") from e


def _scan_roots(base: Path):
    """Existing target directories under [root] (homes expanded one level)."""
    for d in _SCAN_DIRS:
        p = base / d
        if p.is_dir():
            yield p
    home = base / _HOME
    if home.is_dir():
        for user in home.iterdir():
            if user.is_dir():
                yield user


_STAGING = ("tmp", "var/tmp", "dev/shm")


def _collector_tag_dirs(base: Path) -> set[str]:
    """Absolute paths of the collector's `<tag>` dirs under /tmp etc. (the dir
    that holds the uac-*/thor* unpack AND THOR's own *_thor_*.html/.txt reports,
    which quote malware signatures and would self-match). Prune the whole dir."""
    tags: set[str] = set()
    for s in _STAGING:
        sd = base / s
        if not sd.is_dir():
            continue
        for child in sd.iterdir():
            try:
                if child.is_dir() and any(
                        e.name.startswith("uac-") or "thor" in e.name.lower()
                        for e in child.iterdir()):
                    tags.add(str(child))
            except OSError:
                continue
    return tags


# Every row carries the rule's own meta. `author` is not optional: under the
# Detection Rule License (signature-base, SEKOIA and others in YARA-Forge) a
# message based on a match must keep the rule's author when the rule names one.
HEADER = ["level", "rule", "tags", "path", "size", "strings", "score", "author",
          "description", "reference", "suspicious"]

# `level` from the rule's own `score`, signature-base's 0-100 convention (YARA-Forge
# keeps it): 75 and up is high, the threshold alert_mem uses for a match in memory;
# 40 a notice, below it low. No score (the bundled rules): empty, and the row stays
# `suspicious` -- the front page lists it as flagged, not under a severity it was
# never given (v0.7.193).
_HIGH, _MEDIUM = 75, 40


def _level(match) -> str:
    try:
        score = int(str((getattr(match, "meta", None) or {}).get("score", "")).strip())
    except ValueError:
        return ""
    return "high" if score >= _HIGH else "medium" if score >= _MEDIUM else "low"


def _meta_cols(match) -> list:
    """score, author, description, reference of the rule that matched ("" if absent)."""
    meta = getattr(match, "meta", None) or {}
    return [meta.get("score", ""), str(meta.get("author", "")),
            str(meta.get("description", ""))[:300], str(meta.get("reference", ""))[:200]]


def _match_ids(match) -> str:
    ids: list[str] = []
    for s in getattr(match, "strings", []):
        ident = getattr(s, "identifier", None) or (s[1] if isinstance(s, tuple) else "")
        if ident and ident not in ids:
            ids.append(ident)
    return ",".join(ids)


def _scan_one(rules, f: Path, rel: str, rows: list[list], seen: set[str]) -> None:
    """Match one file and append a row per hit. Never raises: a rule that times
    out or a file that will not open is one file, not the end of the scan."""
    if rel in seen:
        return
    try:
        if not f.is_file() or f.is_symlink():
            return
        size = f.stat().st_size
        if size > _MAX_BYTES:
            return
        ext = f.suffix.lower().lstrip(".")
        matches = rules.match(str(f), externals=_externals_for(f.name, rel, ext), timeout=60)
    except (OSError, ValueError):
        return
    except Exception:  # noqa: BLE001 - yara timeout/error on one file
        return
    if not matches:
        return
    seen.add(rel)
    for m in matches:
        rows.append([_level(m), m.rule, ",".join(m.tags), rel, size, _match_ids(m),
                     *_meta_cols(m), "yes"])


def run(ctx) -> None:
    base = root(ctx.evidence)
    roots = list(_scan_roots(base))
    recovered = recovered_binaries(ctx.evidence)
    if not roots and not recovered:
        raise HandlerSkip("no target directory present")
    rules = _compile_rules(ctx.assets, ctx.log)

    collector = _collector_tag_dirs(base)
    rows: list[list] = []
    seen: set[str] = set()
    for start in roots:
        for dirpath, dirnames, filenames in os.walk(start):
            dirnames[:] = [d for d in dirnames
                           if not _prune(d) and os.path.join(dirpath, d) not in collector]
            if _SNAPSHOT.search(Path(dirpath).as_posix() + "/"):
                continue
            for fn in filenames:
                if fn in _SKIP_NAMES or Path(fn).suffix.lower() in _SKIP_EXT:
                    continue
                f = Path(dirpath) / fn
                try:
                    rel = f.relative_to(base).as_posix()
                except ValueError:
                    continue
                _scan_one(rules, f, rel, rows, seen)

    # The binaries UAC rescued from /proc, which live OUTSIDE [root] and so are
    # reached by nothing above. For a payload that unlinked itself these are the
    # only copy in the acquisition -- the case the on-disk walk cannot cover by
    # construction. Only `recovered_exe` is scanned, never the rest of the
    # per-PID tree: running malware rules over a dump of a process's memory
    # matches whatever that process was holding, which on an EDR agent is a
    # signature database.
    for pid, f in recovered:
        _scan_one(rules, f, f"live_response/process/proc/{pid}/recovered_exe", rows, seen)

    rows.sort(key=lambda r: (r[1], r[3]))
    write_csv(ctx.out, "alert_yara.csv", HEADER, rows)
