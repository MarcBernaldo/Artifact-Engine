"""Handler: NTFS USN change journal ($Extend/$UsnJrnl:$J) via MFTECmd.

KAPE saves $J under $Extend with varying names ($UsnJrnl%3A$J, $UsnJrnl$J, $J...);
find it and let MFTECmd (which auto-detects $J) parse it. Output: art_usn.csv

THE FOLDERS (AE-124). A USN record names its parent only by MFT entry number;
MFTECmd turns that into `ParentPath` only when it is given the volume's `$MFT`
(`-m`). Without it every row's folder was empty -- 7.3 M rows over nine real
databases. The `$MFT` beside the `$Extend` folder is passed when it is there;
measured, MFTECmd takes 17 s -> 30 s on a 0.5 GiB $MFT with 5.5 M records and
2 s -> 72 s on a 4.7 GiB one, the time it takes to load the $MFT, and every row
gets its folder. A collection without the $MFT parses as before, folders empty.
The folder is the parent's CURRENT path: a folder renamed or deleted since the
record was written shows its present name, or MFTECmd's own placeholder.
"""

from __future__ import annotations

from pathlib import Path

from artifact_engine.core import procs
from artifact_engine.handlers._tables import walk_files


def _find_usn(evidence: Path) -> Path | None:
    ext = evidence / "$Extend"
    if ext.is_dir():
        for p in ext.iterdir():
            if p.is_file() and p.name.endswith("$J"):
                return p
    return next((p for p in walk_files(evidence)
                 if p.name.lower().endswith("$j")), None)


def _find_mft(usn: Path, evidence: Path) -> Path | None:
    """The $MFT of the volume the journal came from: at the root beside `$Extend`
    (KAPE, and the engine's own extraction), else at the evidence root."""
    for p in (usn.parent.parent / "$MFT", evidence / "$MFT"):
        if p.is_file():
            return p
    return None


def run(ctx) -> None:
    usn = _find_usn(ctx.evidence)
    if usn is None:  # $Extend present but no journal collected -> nothing to do
        return
    mftecmd = ctx.tools / "MFTECmd" / "MFTECmd.exe"
    if not mftecmd.is_file():
        raise RuntimeError("MFTECmd.exe not found (run 'aeng setup')")
    ctx.out.mkdir(parents=True, exist_ok=True)
    cmd = [str(mftecmd), "-f", str(usn), "--csv", str(ctx.out), "--csvf", "art_usn.csv"]
    mft = _find_mft(usn, ctx.evidence)
    if mft is not None:
        cmd += ["-m", str(mft)]
    rc, _out, err = procs.run(cmd, timeout=1800)
    if rc != 0 and not (ctx.out / "art_usn.csv").is_file():
        # an `ok` with no table would remove the last good one (v0.7.106)
        raise RuntimeError(f"MFTECmd exit {rc} and no art_usn.csv: {str(err)[:200]}")
