"""What a tool-running parser reads, consulted only when its tool is not installed.

A command parser whose binary is missing ends in error: the machine holds
something the run could not read, and the run must not call itself complete. Most
command parsers `require` the exact file their tool reads, so by the time the
binary is looked for, that file is there and the error is earned.

The parsers below require a folder nearly every machine has (`Users`,
`Windows/prefetch`, `$Recycle.Bin`) and their tool reads only some files in it.
With the tool missing, the scheduler looks for those files: if none exists there
is nothing the run failed to read, and the task is `skipped`, not an error
(AE-136, the user's decision of 2026-12-08). With one, it runs and errors as before.

Kept apart from the manifests on purpose: a new manifest field changes
`models.py`, which most handlers reach in their fingerprinted import closure, so
it would re-parse most of every case. This module is read by the scheduler alone.
"""
from __future__ import annotations

import os
from fnmatch import fnmatch
from pathlib import Path

# parser id -> (folder under the volume, depth of the files below it or None for
# any depth, file name patterns). Names are matched without regard to case.
INPUTS: dict[str, tuple[str, int | None, tuple[str, ...]]] = {
    "art_lnk": ("Users", None, ("*.lnk",)),
    "art_jumplist": ("Users", None, ("*.automaticDestinations-ms", "*.customDestinations-ms")),
    "art_reg_userassist": ("Users", 1, ("NTUSER.DAT",)),
    "art_reg_run_mru": ("Users", 1, ("NTUSER.DAT",)),
    "art_prefetch": ("Windows/prefetch", 0, ("*.pf",)),
    "art_recyclebin": ("$Recycle.Bin", None, ("$I*",)),
}


def _raise(e: OSError) -> None:
    raise e


def holds_input(volume: Path, parser_id: str) -> bool:
    """True if the volume has a file `parser_id`'s tool reads.

    Raises OSError when a folder on the way cannot be listed: unlike `Path.glob`,
    which passes over a folder it may not read, and would answer "nothing here"
    for a profile whose permissions came with the image.
    """
    folder, depth, patterns = INPUTS[parser_id]
    root = volume / folder
    pats = [p.lower() for p in patterns]
    for top, dirs, files in os.walk(root, onerror=_raise):
        level = len(Path(top).relative_to(root).parts)
        if (depth is None or level == depth) and any(
                fnmatch(f.lower(), p) for f in files for p in pats):
            return True
        if depth is not None and level >= depth:
            dirs[:] = []
    return False
