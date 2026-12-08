"""Phase 3 - Plan and run the parsers for all machines.

Execution model: one global set of workers (a process pool and a thread pool)
processes every task (machine x volume x parser); a task is ready once its own
machine's dependencies have finished (v0.7.130), and ready tasks are handed to
the pools only as workers free up -- heavy parsers first, then machine by machine
(v0.7.133). No worker sits idle while any machine has work, and each machine's
outputs are complete as it finishes rather than all at the end.

Writes one run.json per machine and shows one progress bar per host (its live
volume, snapshots, LiveResponse, other acquisitions and memory share a line; see
console_groups).
"""

from __future__ import annotations

import heapq
import json
import shutil
import signal
import sys
import threading
import time
import traceback
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from dataclasses import asdict, dataclass
from itertools import zip_longest
from pathlib import Path

from artifact_engine.config import Config
from artifact_engine.core import asset_state, console_groups, procs, retired, runner, toolinputs
from artifact_engine.core.detector import Machine, Volume
from artifact_engine.core.memory import POINTER as MEMORY_POINTER
from artifact_engine.core.progress import Progress
from artifact_engine.logging_setup import get_logger, log_file_only
from artifact_engine.models import ParserManifest

log = get_logger()

# Live-diagnostics cadence: how often the heartbeat samples in-flight tasks, and
# how long a task must have been running to be flagged as slow/possibly stuck.
_HEARTBEAT_EVERY = 10.0
_SLOW_AFTER = 20.0
# When the slowest in-flight task exceeds this, dump every thread's stack to the
# on-disk log (and again at most once per interval): a STUCK handler shows up as
# a frame inside its module -- the exact file:line of the hang, not just its name.
_STACK_DUMP_AFTER = 120.0


def _log_file_only(msg: str) -> None:
    """Per-task tracing that never reaches the console -- see logging_setup for
    why. Kept as a local alias so the call sites read unchanged."""
    log_file_only(msg, log)


def _dump_stacks() -> None:
    """Write every worker thread's current stack to the on-disk log. A stuck
    Python handler is caught red-handed: one thread's top frames sit inside its
    handler module, giving the exact file:line of the hang. Limits: only THREADS
    are visible (a process-pool child can't be introspected from the parent;
    thread pools are the common case) and a stuck EXTERNAL tool shows as its
    thread waiting in procs.run/communicate -- the parser name from the heartbeat
    plus that wait frame still identifies it."""
    frames = sys._current_frames()
    me = threading.get_ident()
    for t in threading.enumerate():
        f = frames.get(t.ident)
        if f is None or t.ident == me or t.daemon and "heartbeat" in t.name:
            continue
        stack = "".join(traceback.format_stack(f))
        _log_file_only(f"thread stack [{t.name}]:\n{stack}")


def _topo_order(parsers: list[ParserManifest]) -> list[ParserManifest]:
    """Topological order by `depends_on` (dependencies outside the set are ignored)."""
    by_id = {p.id: p for p in parsers}
    seen: set[str] = set()
    ordered: list[ParserManifest] = []

    def visit(p: ParserManifest) -> None:
        if p.id in seen:
            return
        seen.add(p.id)
        for dep in p.depends_on:
            if dep in by_id:
                visit(by_id[dep])
        ordered.append(p)

    for p in parsers:
        visit(p)
    return ordered


def _levels(parsers: list[ParserManifest]) -> dict[str, int]:
    """Level of each parser = length of its dependency chain (0 = no deps)."""
    by_id = {p.id: p for p in parsers}
    memo: dict[str, int] = {}

    def lvl(p: ParserManifest) -> int:
        if p.id in memo:
            return memo[p.id]
        memo[p.id] = 0  # break cycles
        deps = [by_id[d] for d in p.depends_on if d in by_id]
        memo[p.id] = 0 if not deps else 1 + max(lvl(d) for d in deps)
        return memo[p.id]

    return {p.id: lvl(p) for p in parsers}


def _applicable(machine: Machine, parsers: list[ParserManifest]) -> list[ParserManifest]:
    # A memory unit is a folder holding a pointer, never a filesystem: the disk
    # parsers would only queue there to skip, and seventy "skipped" lines would
    # bury the memory parsers in its summary (v0.7.88). And only its own kernel's:
    # a Linux image is not asked the Windows plugins (v0.7.113).
    if machine.collector == "memory":
        return [p for p in parsers
                if MEMORY_POINTER in p.requires and p.os in (machine.os, "any")]
    # And the other way round (v0.7.115): a disk or collection machine has no
    # image, so every memory parser of its OS only queued there to skip, on each
    # machine and VSS snapshot, and a skip is dispatched again on every run.
    return [p for p in parsers
            if p.os in (machine.os, "any") and (p.on_vss or not machine.is_vss)
            and MEMORY_POINTER not in p.requires]


# Manifest category -> DFIR output folder
_CATEGORY_DIR = {
    "filesystem": "Filesystem",
    "execution": "Execution",
    "eventlogs": "EventLogs",
    "registry": "Registry",
    # shellbags (reg_shellbags, removed in v0.7.161): kept so core/retired finds
    # the folder its tables were left in
    "shellbags": "FilesystemAccess",
    "systeminfo": "SystemInfo",
    "shell": "Shell",
    "browser": "Browser",
    "persistence": "Persistence",
    "search": "Search",
    "network": "Network",
    "processes": "Processes",
    "detections": "Detections",
    "web": "Web",
    # A container is a system of its own, invisible to every host-level parser
    # here, so its tables get a folder of their own rather than being filed
    # under the host's processes (v0.7.84).
    "containers": "Containers",
    # Volatility 3 over a memory image: a unit of its own (v0.7.88).
    "memory": "Memory",
}


def _out_dir(machine: Machine, category: str):
    # LiveResponse stays JSON-native in its own `JSONs/` folder (sibling of CSVs),
    # deliberately outside CSVs/ so the CSV->db/xlsx consolidation never touches it.
    # VSS snapshots are their own machines, so there is no per-volume subfolder.
    if category == "liveresponse":
        return machine.path / "JSONs"
    return machine.path / "CSVs" / _CATEGORY_DIR.get(category, category or "Other")


def cleanup_outputs(machine: Machine) -> None:
    """Tidy a machine's output tree after parsing: drop leftover scratch dirs and
    an empty JSONs/ folder. Each parser isolates its run in a `.work_<id>/` dir
    that it rmtree's on completion, but that rmtree can be blocked mid-run by AV
    on Windows (and is skipped entirely for cached parsers), leaving empty scratch
    dirs behind; an empty JSONs/ is left on machines with no LiveResponse (the DC).
    Runs after the pool has joined, so there is no race with a live parser."""
    base = machine.path
    for root in (base / "CSVs", base / "JSONs"):
        if root.is_dir():
            for d in root.rglob(".work_*"):
                if d.is_dir():
                    shutil.rmtree(d, ignore_errors=True)
    js = base / "JSONs"
    try:
        if js.is_dir() and not any(js.iterdir()):
            js.rmdir()
    except OSError:
        pass


def _worker_init() -> None:
    """Give a pool worker the Ctrl+C cleanup the parent cannot perform for it.

    `procs._active` is module state and a spawned worker gets its own copy, so the
    parent's `cancel_all()` only ever reaches Popens the PARENT opened. Routing
    `command:` parsers to threads was done for exactly that reason -- but the
    handlers that run a tool themselves (hayabusa, sum, usn, search index, memory)
    have no `command:`, so they run here and open their tool from here, outside
    that guarantee.

    Ctrl+C in a console already reaches those tools directly: they inherit the
    console process group, so CTRL_C_EVENT is delivered to them too. What the
    parent cannot do for them is the part `cancel_all` exists for -- escalating to
    kill() when a tool ignores the request and keeps reading the evidence after the
    engine has said it stopped. This installs that escalation where the Popens
    actually are, then defers to the previous handler so nothing else changes.
    """
    previous = signal.getsignal(signal.SIGINT)

    def _cancel_then_default(signum, frame):
        procs.cancel_all()
        if callable(previous):
            previous(signum, frame)

    try:
        signal.signal(signal.SIGINT, _cancel_then_default)
    except (ValueError, OSError):
        # Not this process's main thread, or no console to deliver on. The worker
        # is still perfectly able to parse; it just cannot clean up after itself.
        pass


def _plan_pools(py: int, cmd: int, max_workers: int, parse_processes: bool) -> tuple[bool, int, int]:
    """Pool sizing -> (use_proc, proc_workers, thread_workers).

    #3: the process pool only spawns when python tasks outnumber the workers, so
    each worker (which re-imports the package on Windows spawn) amortises its
    startup over several tasks; below that python runs on threads (no spawn).
    #2: each pool is sized to its OWN load capped at max_workers -- not the total
    -- so the two pools don't both inflate to the full worker count (which
    doubled effective concurrency on mixed Windows+Linux batches)."""
    use_proc = parse_processes and py > max_workers
    proc_workers = min(max_workers, py) if use_proc else 0
    thread_load = cmd + (0 if use_proc else py)
    thread_workers = max(1, min(max_workers, thread_load)) if thread_load else 0
    return use_proc, proc_workers, thread_workers


@dataclass
class _Task:
    m_idx: int
    machine: Machine
    volume: Volume
    parser: ParserManifest
    level: int


def _key(t: _Task) -> tuple:
    return (t.m_idx, str(t.volume.path), t.parser.id)


def _machine_key(t: _Task) -> tuple:
    return (t.m_idx, t.parser.id)


def _dependencies(tasks: list[_Task]) -> dict[tuple, list[tuple]]:
    """For each task, one entry per task it waits for: a dependency of its own
    machine, on any of that machine's volumes, that is itself among `tasks` (a
    cached one has nothing to wait for). Only a dependency at a LOWER level
    counts, so a cycle -- which `_levels` breaks by putting its back edge at 0 --
    cannot leave a task waiting for good, as the level-by-level loop never did."""
    present: dict[tuple, list[_Task]] = {}
    for t in tasks:
        present.setdefault(_machine_key(t), []).append(t)
    out: dict[tuple, list[tuple]] = {}
    for t in tasks:
        # dict.fromkeys: an id named twice is still one dependency to wait for
        out[_key(t)] = [(t.m_idx, dep) for dep in dict.fromkeys(t.parser.depends_on)
                        for d in present.get((t.m_idx, dep), []) if d.level < t.level]
    return out


def _marker_mtime(machine: Machine, parser: ParserManifest) -> float | None:
    try:
        return runner.marker_path(_out_dir(machine, parser.category), parser.id).stat().st_mtime
    except OSError:
        return None


def _older_than_a_dependency(t, by_id: dict) -> bool:
    """True when a parser this one reads completed after this one did: its
    tables were built from what that parser wrote before (v0.7.96)."""
    mine = _marker_mtime(t.machine, t.parser)
    if mine is None:
        return False
    for dep in t.parser.depends_on:
        d = by_id.get(dep)
        theirs = _marker_mtime(t.machine, d) if d is not None else None
        if theirs is not None and theirs > mine:
            return True
    return False


# Module-level worker so it is picklable for the process pool. Returns the
# machine index alongside the result so the parent can update progress/state.
def _missing_requirement(t: _Task) -> bool:
    """The test `runner.run_parser` makes before it runs anything, made in the
    parent. Repeated, not imported: every handler imports `runner`, so a helper
    added there would re-parse every case. A path that cannot even be looked at
    (access denied, a reparse point) is not answered here: raised in the parent
    it ended the whole pass (found by review); the worker turns it into that one
    task's error, as it did before."""
    try:
        return any(not (t.volume.path / req).exists() for req in t.parser.requires)
    except OSError:
        return False


def _skipped_missing(t: _Task) -> runner.ParserRun:
    return runner.ParserRun(t.parser.id, t.volume.name, "skipped", 0.0, "artifact missing")


def _nothing_for_missing_tool(t: _Task, tools_dir) -> bool:
    """A parser whose tool is not installed, on a volume holding none of the files
    that tool reads (`toolinputs`): nothing went unread, so it is a skip, not the
    worker's `binary not found` error. Unlisted parsers, a tool that is there, or
    a tree that cannot be looked at go to the worker, which answers as before."""
    p = t.parser
    if not (p.command and p.tool and p.id in toolinputs.INPUTS):
        return False
    try:
        if (Path(tools_dir) / p.tool.binary).is_file():
            return False
        return not toolinputs.holds_input(t.volume.path, p.id)
    except OSError:                  # a folder it may not list: the worker's error
        return False


def _skipped_no_tool(t: _Task) -> runner.ParserRun:
    return runner.ParserRun(t.parser.id, t.volume.name, "skipped", 0.0,
                            f"{t.parser.tool.binary} not installed, and nothing here "
                            "for it to read")


# Module-level worker so it is picklable for the process pool. Returns the
# machine index alongside the result so the parent can update progress/state.
def _run_task(payload):
    m_idx, parser, evidence, out, tools, assets, mname, vname, force, internal = payload
    ctx = runner.ParserContext(
        evidence=evidence, out=out, tools=tools, assets=assets,
        machine_name=mname, volume=vname, log=get_logger(),
        internal_networks=internal,
    )
    return m_idx, runner.run_parser(parser, ctx, force=force)


def _write_manifest(machine: Machine, runs: list[runner.ParserRun]) -> None:
    data = {
        "machine": machine.name,
        "os": machine.os,
        "collector": machine.collector,
        "source": machine.source,
        "runs": [asdict(r) for r in runs],
    }
    try:
        (machine.path / "run.json").write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except OSError as e:
        log.warning(f"[!] could not write run.json for {machine.name}: {e}")


def write_manifests(results: list[tuple[Machine, list[runner.ParserRun]]]) -> None:
    """(Re)write every machine's run.json. Public so a caller can refresh them after
    a LATE rename -- a loose EVTX drop only learns its real host name once its events
    are parsed (detector.name_evtx_drops), i.e. after run_all wrote the manifests."""
    for machine, runs in results:
        _write_manifest(machine, runs)


class _Heartbeat:
    """The tasks in flight, and a daemon thread that names the slow ones both live
    (a footer under the bars) and on disk, so a hung or slow parser names itself
    although run.json is only written once the pools have joined. Past
    _STACK_DUMP_AFTER it also dumps the thread stacks: the log then holds the exact
    file:line where a stuck handler sits."""

    def __init__(self, progress: Progress):
        self._progress = progress
        self._pending: dict = {}           # future -> (task, submit time)
        self._lock = threading.Lock()      # sampled from the thread, filled from the loop
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="aeng-heartbeat")

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def add(self, fut, t: _Task) -> None:
        with self._lock:
            self._pending[fut] = (t, time.monotonic())

    def remove(self, fut) -> None:
        with self._lock:
            self._pending.pop(fut, None)

    def in_flight(self, at_least: float = 0.0) -> list[tuple[float, _Task]]:
        """(seconds running, task), longest first."""
        now = time.monotonic()
        with self._lock:
            items = [(now - ts, t) for t, ts in self._pending.values() if now - ts >= at_least]
        items.sort(key=lambda x: x[0], reverse=True)
        return items

    def _loop(self) -> None:
        last_dump = 0.0
        while not self._stop.wait(_HEARTBEAT_EVERY):
            slow = self.in_flight(_SLOW_AFTER)
            if not slow:
                self._progress.set_note("")
                continue
            self._progress.set_note("slow: " + ", ".join(
                f"{t.parser.id}@{t.machine.name} {int(e)}s" for e, t in slow[:3]))
            _log_file_only("still running: " + "; ".join(
                f"{t.parser.id} @{t.machine.name} {int(e)}s" for e, t in slow))
            now = time.monotonic()
            if slow[0][0] >= _STACK_DUMP_AFTER and now - last_dump >= _STACK_DUMP_AFTER:
                _dump_stacks()
                last_dump = now


class _Pass:
    """One parse pass over every machine: which tasks there are, which are already
    done, and every machine's results. `run_all` is the order of its steps."""

    def __init__(self, machines: list[Machine], parsers: list[ParserManifest],
                 cfg: Config, force: bool):
        self.machines = machines
        self.parsers = parsers
        self.cfg = cfg
        self.force = force
        self.by_id = {p.id: p for p in parsers}
        # One digest per set of lists for the whole pass, not one per task (AE-111).
        self.asset_memo: dict = {}
        self.networks = tuple(cfg.internal_networks)
        self.machine_runs: dict[int, list[runner.ParserRun]] = {i: [] for i in range(len(machines))}
        self.totals: list[int] = []
        self.done = [0] * len(machines)
        # forced past their own marker: a dependency or a list they read changed
        self.stale_keys: set[tuple] = set()
        # cached on their own fingerprint, decided once their dependencies finish
        self.pending_keys: set[tuple] = set()

    def record_retired(self, left: list[tuple[int, str, str]]) -> None:
        """A removed parser's table that could not be deleted is consolidated this
        run: an error of that id on that machine, so the verdict says so."""
        for i, pid, name in left:
            vol = self.machines[i].volumes[0].name if self.machines[i].volumes else ""
            self.machine_runs[i].append(runner.ParserRun(
                pid, vol, "error", 0.0,
                f"removed parser: could not delete {name} (open in another program?); "
                "it is consolidated this run and retried next run"))

    def plan(self) -> list[_Task]:
        """Every (machine, volume, parser) task, each machine's in topological
        order. Interleaved across machines, which is only the final tie-break of
        the dispatch order (`_Dispatch._pump`)."""
        per_machine: list[list[_Task]] = []
        for i, m in enumerate(self.machines):
            applicable = _topo_order(_applicable(m, self.parsers))
            levels = _levels(applicable)
            self.totals.append(len(applicable) * max(1, len(m.volumes)))
            per_machine.append(
                [_Task(i, m, vol, p, levels[p.id]) for vol in m.volumes for p in applicable])
        return [t for group in zip_longest(*per_machine) for t in group if t is not None]

    def start_bars(self) -> None:
        """One bar per HOST, not per machine: its live volume, snapshots, a second
        acquisition and its memory share a line. Counters stay per machine; `show`
        sums a host's members onto its bar."""
        self.groups = console_groups.group(self.machines)
        self.line_of = {i: g for g, (_label, members) in enumerate(self.groups) for i in members}
        self.progress = Progress([text for text, _ in self.groups],
                                 [sum(self.totals[i] for i in members)
                                  for _, members in self.groups],
                                 noun="hosts")

    def show(self, m_idx: int) -> None:
        g = self.line_of[m_idx]
        members = self.groups[g][1]
        finished = all(self.done[i] >= self.totals[i] for i in members)
        self.progress.update(g, done=sum(self.done[i] for i in members),
                             status="done" if finished else None)

    def account(self, t: _Task, run: runner.ParserRun) -> None:
        self.machine_runs[t.m_idx].append(run)
        self.done[t.m_idx] += 1

    def triage(self, tasks: list[_Task]) -> tuple[list[_Task], int]:
        """Account what needs no worker; (tasks to run, how many skipped missing).

        A parser with a `.done` marker is cached without being dispatched, so a
        re-run does not pay a worker to answer "already parsed". It is still not
        cached when a parser it depends on runs again: its tables were built from
        that one's old ones. "Runs again" means it wrote a new marker, known only
        once it finishes -- a dependency that ends skipped or failed changed
        nothing -- so such a task is `pending` and decided when it is released. A
        dependency that re-ran in an EARLIER run counts by the same test. `tasks`
        keeps each machine's topological order, so this carries down a chain."""
        to_run: list[_Task] = []
        rerun: set[tuple] = set()
        missing = 0
        for t in tasks:
            here = (t.m_idx, str(t.volume.path))
            key = (*here, t.parser.id)
            out = _out_dir(t.machine, t.parser.category)
            if _older_than_a_dependency(t, self.by_id):
                self.stale_keys.add(key)
            elif runner.is_cached(t.parser, out, self.force):
                if not asset_state.unchanged(t.parser, out, self.cfg.assets_dir,
                                             self.asset_memo, self.networks):
                    # a list it reads was edited: run it, forced past its own marker
                    self.stale_keys.add(key)
                elif not any((*here, dep) in rerun for dep in t.parser.depends_on):
                    self.account(t, runner.cached_run(t.parser, t.volume.name))
                    continue
                else:
                    self.pending_keys.add(key)
            if key not in self.pending_keys and _missing_requirement(t):
                # Answered here, not by a worker (AE-111). Not in `rerun`: a skip
                # writes no marker, so it changes nothing its dependents read. A
                # pending task keeps the worker's order -- its own marker first.
                self.account(t, _skipped_missing(t))
                missing += 1
                continue
            if key not in self.pending_keys and _nothing_for_missing_tool(
                    t, self.cfg.tools_dir):
                self.account(t, _skipped_no_tool(t))      # AE-136; no marker either
                missing += 1
                continue
            to_run.append(t)
            rerun.add(key)
        return to_run, missing

    def log_plan(self, tasks: list[_Task], to_run: list[_Task],
                 missing: int) -> tuple[bool, int, int]:
        """Size the pools and say what will run: (use_proc, proc_workers,
        thread_workers). Python handlers are CPU-bound and go to a process pool
        when there are enough of them to pay for spawning it; command parsers run
        external tools on threads, where Ctrl+C reaches their processes."""
        py = sum(1 for t in to_run if not t.parser.command)
        cmd = len(to_run) - py
        # A task skipped as missing is not cached: a first run of a case with none
        # of a parser's input on it read "all N task(s) already parsed".
        cached = len(tasks) - len(to_run) - missing
        absent = f" | {missing} artifact missing" if missing else ""
        pools = _plan_pools(py, cmd, self.cfg.max_workers, self.cfg.parse_processes)
        _use_proc, proc_workers, thread_workers = pools
        if to_run:
            sizes = ([f"{proc_workers} proc"] if proc_workers else []) + \
                    ([f"{thread_workers} thread"] if thread_workers else [])
            log.info(f"    {len(to_run)} task(s) to run | {' + '.join(sizes)}"
                     + (f" | {cached} cached" if cached else "") + absent)
        elif not missing:
            log.info(f"    all {len(tasks)} task(s) already parsed (use --force to re-run)")
        else:
            log.info(f"    nothing to run | {cached} cached{absent}")
        return pools

    def payload(self, t: _Task):
        return (t.m_idx, t.parser, t.volume.path,
                _out_dir(t.machine, t.parser.category),
                self.cfg.tools_dir, self.cfg.assets_dir, t.machine.name, t.volume.name,
                # A stale parser is forced: `run_parser` checks its own marker
                # again and would answer "cached" without running it.
                self.force or _key(t) in self.stale_keys,
                # A tuple, not the list: this crosses into a process-pool worker.
                self.networks)

    def results(self, write: bool = True) -> list[tuple[Machine, list[runner.ParserRun]]]:
        out = []
        for i, m in enumerate(self.machines):
            if write:
                _write_manifest(m, self.machine_runs[i])
            out.append((m, self.machine_runs[i]))
        return out


class _Dispatch:
    """The pools, and the tasks waiting to enter them.

    A task is ready as soon as ITS dependencies have finished, on its own machine;
    a whole level waiting for the slowest task of that level on any machine held
    every machine's dependents behind one long parser. Ready tasks wait HERE, not
    in the pools' queues, and a pool is handed one only when it has a free worker:
    heavy parsers first, then the lowest machine. Handed everything at once, the
    pools ran first come first served and every machine finished at the very end;
    this way each machine's outputs are ready as it finishes, and no long parser
    starts late and stretches the tail."""

    def __init__(self, p: _Pass, to_run: list[_Task], pools: tuple[bool, int, int]):
        use_proc, proc_workers, thread_workers = pools
        self.p = p
        self.to_run = to_run
        self.thread_ex = ThreadPoolExecutor(max_workers=thread_workers) if thread_workers else None
        self.proc_ex = (ProcessPoolExecutor(max_workers=proc_workers, initializer=_worker_init)
                        if use_proc else None)
        self.hb = _Heartbeat(p.progress)
        waiting_on = _dependencies(to_run)
        self.unblocks: dict[tuple, list[_Task]] = {}
        for t in to_run:
            for dep in set(waiting_on[_key(t)]):
                self.unblocks.setdefault(dep, []).append(t)
        self.left = {_key(t): len(waiting_on[_key(t)]) for t in to_run}
        self.futs: dict = {}
        self.asset_states: dict[tuple, tuple] = {}
        self.released: set[tuple] = set()
        self.order = {_key(t): i for i, t in enumerate(to_run)}
        self.by_key = {_key(t): t for t in to_run}
        self.lanes = {"proc": self.proc_ex, "thread": self.thread_ex}
        self.cap = {"proc": max(1, proc_workers), "thread": max(1, thread_workers)}
        self.busy = {"proc": 0, "thread": 0}
        self.ready: dict[str, list] = {"proc": [], "thread": []}

    def run(self) -> None:
        self.hb.start()
        try:
            for t in self.to_run:
                if self.left[_key(t)] == 0:
                    for cached in self._release(t):
                        self._finished(cached)
            self._pump()
            while self.futs:
                finished, _ = wait(list(self.futs), return_when=FIRST_COMPLETED)
                for fut in finished:
                    self._collect(fut)
                self._pump()
        except BrokenProcessPool:
            self._broken()
        except KeyboardInterrupt:
            self._interrupted()
            raise
        finally:
            self.hb.stop()
        self._shutdown(wait=True)
        self.p.progress.set_note("")

    def _lane(self, t: _Task) -> str:
        return "proc" if (self.proc_ex and not t.parser.command) else "thread"

    def _pump(self) -> None:
        """Hand each pool its next tasks, while it has free workers."""
        p = self.p
        for lane, heap in self.ready.items():
            while heap and self.busy[lane] < self.cap[lane]:
                t = self.by_key[heapq.heappop(heap)[-1]]
                # the state of the lists it reads as it starts, recorded when it
                # ends: one edited while it runs is a change next time
                out = _out_dir(t.machine, t.parser.category)
                self.asset_states[_key(t)] = (
                    asset_state.digest(t.parser, p.cfg.assets_dir, p.asset_memo, p.networks),
                    asset_state.begin(out, t.parser.id))
                fut = self.lanes[lane].submit(_run_task, p.payload(t))
                self.busy[lane] += 1
                self.hb.add(fut, t)
                self.futs[fut] = t

    def _release(self, t: _Task) -> list[_Task]:
        """Queue `t`, or account it cached; the tasks it finished, if any. Once
        only: a cascade of cached releases can reach a task the loop in `run` is
        still about to start."""
        key = _key(t)
        if key in self.released:
            return []
        self.released.add(key)
        p = self.p
        if key in p.pending_keys:
            if not _older_than_a_dependency(t, p.by_id):
                p.account(t, runner.cached_run(t.parser, t.volume.name))
                p.show(t.m_idx)
                return [t]
            p.stale_keys.add(key)
        heavy = 0 if t.parser.weight == "heavy" else 1
        heapq.heappush(self.ready[self._lane(t)], (heavy, t.m_idx, self.order[key], key))
        return []

    def _finished(self, t: _Task) -> None:
        """`t` is done (ran, failed or cached): release what waited on it."""
        stack = [t]
        while stack:
            for child in self.unblocks.get(_machine_key(stack.pop()), []):
                self.left[_key(child)] -= 1
                if self.left[_key(child)] == 0:
                    stack += self._release(child)

    def _collect(self, fut) -> None:
        """One task came back: record it, say what it said, release its dependents."""
        p = self.p
        t = self.futs.pop(fut)
        self.busy[self._lane(t)] -= 1
        self.hb.remove(fut)
        try:
            m_idx, result = fut.result()
        except BrokenProcessPool:
            raise
        except Exception as e:  # noqa: BLE001 - this task's error, not the run's
            # Raised past run_parser (its payload, the pool's own pickling): that
            # one task errored, the run goes on (AE-107).
            m_idx = t.m_idx
            result = runner.ParserRun(t.parser.id, t.volume.name, "error", 0.0,
                                      f"{type(e).__name__}: {e}"[:300])
        # A pool worker's logger has no handlers, so what the parser logged there
        # reached nothing; this is the first point where it can be written.
        runner.replay_logs(result)
        if _key(t) in self.asset_states:
            started_with, before = self.asset_states.pop(_key(t))
            # only `ok` applied the lists: a skip leaves the old tables, whatever
            # skipped it (a missing module, the lists deleted)
            asset_state.record(_out_dir(t.machine, t.parser.category), t.parser.id,
                               started_with if result.status == "ok" else before)
        p.machine_runs[m_idx].append(result)
        p.done[m_idx] += 1
        p.show(m_idx)
        name = p.machines[m_idx].name
        _log_file_only(f"done {result.parser_id} @{name} {result.status} {result.duration_s}s")
        if result.trace:
            # written here, in the parent: the worker has no log handlers
            _log_file_only(f"traceback {result.parser_id} @{name}: {result.trace}")
        self._finished(t)

    def _halt(self) -> list[tuple[float, _Task]]:
        """Stop the heartbeat and the bars; the tasks still in flight."""
        stuck = self.hb.in_flight()
        self.hb.stop()
        self.p.progress.set_note("")
        self.p.progress.stop()
        return stuck

    def _shutdown(self, wait: bool) -> None:
        for ex in (self.thread_ex, self.proc_ex):
            if ex:
                ex.shutdown(wait=wait, cancel_futures=not wait)

    def _broken(self) -> None:
        """A worker process died abruptly (killed, out of memory, or the evidence
        tree renamed or deleted mid-run). The raw exception says nothing useful:
        name the tasks in flight and the likely causes."""
        stuck = self._halt()
        log.error("[!] a parser worker process died abruptly. In flight:")
        for e, t in stuck[:10]:
            log.error(f"    {t.parser.id} @{t.machine.name}  {int(e)}s")
        _log_file_only("BrokenProcessPool with in-flight: " + "; ".join(
            f"{t.parser.id} @{t.machine.name} {int(e)}s" for e, t in stuck))
        log.error("    likely causes: out of memory; evidence files renamed/"
                  "deleted while the run was going; antivirus killing workers.")
        log.error("    fix the cause and re-run: completed parsers are cached "
                  "(.done) and will be skipped.")
        procs.cancel_all()
        self._shutdown(wait=False)
        raise SystemExit(1) from None

    def _interrupted(self) -> None:
        """Ctrl+C: name whatever was still running, the prime suspect for "it just
        hangs and never finishes, with no error"."""
        stuck = self._halt()
        if stuck:
            log.warning(f"[!] {len(stuck)} task(s) still running at cancel "
                        f"(prime suspects for the hang):")
            for e, t in stuck[:10]:
                log.warning(f"    {t.parser.id} @{t.machine.name}  {int(e)}s")
            _log_file_only("cancelled with in-flight: " + "; ".join(
                f"{t.parser.id} @{t.machine.name} {int(e)}s" for e, t in stuck))
            _dump_stacks()   # exact file:line of whatever was stuck -> log
            log.warning("    thread stacks written to aeng-run.log")
        procs.cancel_all()
        self._shutdown(wait=False)


def run_all(machines: list[Machine], parsers: list[ParserManifest],
            cfg: Config, force: bool = False) -> list[tuple[Machine, list[runner.ParserRun]]]:
    """Run the parsers of all machines in a global pool. Returns (machine, runs)."""
    # What a parser removed from the engine left in these machines goes first, so
    # nothing below consolidates a table no parser produces any more.
    left = retired.sweep(machines, _out_dir, parsers=parsers)
    p = _Pass(machines, parsers, cfg, force)
    p.record_retired(left)
    tasks = p.plan()
    if not tasks:
        return p.results(write=False)
    p.start_bars()
    to_run, missing = p.triage(tasks)
    pools = p.log_plan(tasks, to_run, missing)
    p.progress.start()
    for i in range(len(machines)):   # reflect the pre-skips on the bars at once
        p.show(i)
    if to_run:
        _Dispatch(p, to_run, pools).run()
    p.progress.stop()
    return p.results()
