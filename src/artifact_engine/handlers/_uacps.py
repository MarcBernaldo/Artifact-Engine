"""The process listings of a UAC collection, in the two forms UAC has written.

UAC 3.4.0 renamed them and put the user first:

    <= 3.3   ps -axo pid,user,lstart,args      ps -axo pid,user,cgroup
    >= 3.4   ps -eo user,pid,ppid,pcpu,pmem,tty,stat,lstart,args
             ps -eo user,pid,ppid,cgroup

The form is the file's, never guessed from a line: a user may be a number, and
its line then reads as one of the old form with the user as its PID.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import NamedTuple

from artifact_engine.handlers._lincommon import read_lines


class Proc(NamedTuple):
    pid: str
    ppid: str           # '' from UAC 3.3 and earlier, which did not ask for it
    user: str
    started: str        # `Tue Nov 14 22:13:20 2023`, the host's local time
    command: str


# lstart is five tokens: Www Mmm DD HH:MM:SS YYYY
_LSTART = r"(?P<started>\S+\s+\S+\s+\d+\s+\d+:\d+:\d+\s+\d{4})\s+(?P<command>\S.*)$"
# A name with a space in it (a directory account) is still the text before the PID;
# bounded, so a long line of another shape costs no more than a short one.
_USER_FIRST = r"^\s*(?P<user>\S.{0,255}?)\s+(?P<pid>\d+)\s+(?P<ppid>\d+)\s+"
_PID_FIRST = r"^\s*(?P<pid>\d+)\s+(?P<user>\S.{0,255}?)\s+"

# Newest first; each header has no number where the PID goes, so none matches it.
LSTART_FILES = (
    ("ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt",
     re.compile(_USER_FIRST + r"\S+\s+\S+\s+\S+\s+\S+\s+" + _LSTART)),
    ("ps_-axo_pid_user_lstart_args.txt", re.compile(_PID_FIRST + _LSTART)),
)
CGROUP_FILES = (
    ("ps_-eo_user_pid_ppid_cgroup.txt", re.compile(_USER_FIRST + r"(?P<cgroup>\S.*)$")),
    ("ps_-axo_pid_user_cgroup.txt", re.compile(_PID_FIRST + r"(?P<cgroup>\S.*)$")),
)


def _matches(lr: Path, files) -> list[dict]:
    """The lines of the first listing that has any."""
    for name, form in files:
        found = [m.groupdict() for m in map(form.match, read_lines(lr / "process" / name)) if m]
        if found:
            return found
    return []


def processes(lr: Path) -> list[Proc]:
    """The processes `ps` listed with their start time and command line."""
    return [Proc(m["pid"], m.get("ppid", ""), m["user"], " ".join(m["started"].split()),
                 " ".join(m["command"].split())) for m in _matches(lr, LSTART_FILES)]


def cgroups(lr: Path) -> list[tuple[str, str, str]]:
    """(pid, ppid, cgroup) of the processes `ps` listed with their cgroup."""
    return [(m["pid"], m.get("ppid", ""), m["cgroup"]) for m in _matches(lr, CGROUP_FILES)]
