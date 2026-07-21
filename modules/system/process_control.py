"""Process control helpers (kill/terminate) shared by the command palette,
context menus, and future process-tree view.

Qt-free by design: this module is meant to be dispatched from
``ui/workers.py``'s ``FuncWorker`` so callers never block the GUI thread.
Every public function returns a small result object instead of raising,
since the caller runs on a background thread and needs something it can
render directly in a confirmation dialog/toast.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

import psutil

from core.destructive_guard import DestructiveBlockedError, check_destructive_allowed
from core.logging_config import get_logger
from core.safe_subprocess import validate_pid

logger = get_logger(__name__)

_ESCALATE_AFTER_S = 2.0


@dataclass
class ProcessActionResult:
    success: bool
    pid: int
    name: Optional[str] = None
    error: Optional[str] = None


@dataclass
class ProcessTreeNode:
    """One node of the process tree built by :func:`build_process_tree`."""
    pid: int
    name: str
    ppid: int
    username: Optional[str]
    cpu_percent: float
    memory_mb: float
    children: list['ProcessTreeNode'] = field(default_factory=list)


@dataclass
class TreeActionResult:
    """Aggregate result of :func:`kill_process_tree`, covering the root pid
    plus every descendant it tried to kill. Kept separate from
    :class:`ProcessActionResult` (a single-pid result) rather than bolting
    multi-process fields onto it, so `kill_pid`'s existing callers (command
    palette, context menus) are completely unaffected."""
    success: bool
    root_pid: Optional[int] = None
    killed_count: int = 0
    failed: list[dict] = field(default_factory=list)


def kill_pid(pid: int, escalate_after: float = _ESCALATE_AFTER_S) -> ProcessActionResult:
    """Terminate the process identified by ``pid``.

    Sends ``SIGTERM`` (``Process.terminate()``) first and waits up to
    ``escalate_after`` seconds for a graceful exit; if the process is still
    alive after that, escalates to ``Process.kill()``.

    Never raises: invalid pids, already-gone processes, and permission
    errors are all reported back via :class:`ProcessActionResult` so the
    caller (typically a background worker) can surface a clean message to
    the user instead of crashing.
    """
    try:
        check_destructive_allowed('kill_pid')
    except DestructiveBlockedError as e:
        return ProcessActionResult(success=False, pid=-1, error=str(e))

    try:
        pid_int = validate_pid(pid)
    except ValueError as e:
        logger.warning('kill_pid called with invalid pid %r: %s', pid, e)
        return ProcessActionResult(success=False, pid=-1, error=str(e))

    try:
        proc = psutil.Process(pid_int)
        name = proc.name()
    except psutil.NoSuchProcess:
        logger.info('kill_pid: no such process %s', pid_int)
        return ProcessActionResult(success=False, pid=pid_int, error=f'No process with pid {pid_int}')
    except psutil.AccessDenied:
        logger.warning('kill_pid: access denied reading process %s', pid_int)
        return ProcessActionResult(success=False, pid=pid_int, error=f'Access denied for pid {pid_int}')

    try:
        proc.terminate()
        try:
            proc.wait(timeout=escalate_after)
        except psutil.TimeoutExpired:
            logger.info('kill_pid: %s (%s) survived terminate(), escalating to kill()', pid_int, name)
            proc.kill()
            try:
                proc.wait(timeout=escalate_after)
            except psutil.TimeoutExpired:
                pass
    except psutil.NoSuchProcess:
        # Process exited on its own between our checks; treat as success.
        pass
    except psutil.AccessDenied:
        logger.warning('kill_pid: access denied killing process %s (%s)', pid_int, name)
        return ProcessActionResult(success=False, pid=pid_int, name=name, error=f'Access denied killing pid {pid_int}')

    still_alive = psutil.pid_exists(pid_int)
    if still_alive:
        logger.warning('kill_pid: %s (%s) still alive after terminate+kill', pid_int, name)
        return ProcessActionResult(success=False, pid=pid_int, name=name, error=f'Process {pid_int} ({name}) could not be killed')

    logger.info('kill_pid: %s (%s) killed successfully', pid_int, name)
    return ProcessActionResult(success=True, pid=pid_int, name=name)


def build_process_tree() -> list[ProcessTreeNode]:
    """Snapshot every running process and arrange it into a forest of
    :class:`ProcessTreeNode`, grouped by ``ppid``.

    Takes a single ``psutil.process_iter()`` pass and groups by parent pid
    in memory, which is far cheaper than the naive approach of calling
    ``.children()`` once per process (that would be roughly O(n) syscalls
    per level, vs. one pass here). Processes that disappear mid-scan or
    can't be read (``NoSuchProcess``/``AccessDenied``) are skipped rather
    than aborting the whole scan.

    Roots are processes whose ``ppid`` isn't present in the snapshot
    (orphans, session roots, or processes whose parent already exited —
    e.g. PID 0/4 on Windows, init/systemd on Linux).
    """
    nodes: dict[int, ProcessTreeNode] = {}
    children_by_ppid: dict[int, list[int]] = {}

    for proc in psutil.process_iter(['pid', 'name', 'ppid', 'username', 'cpu_percent', 'memory_info']):
        try:
            info = proc.info
            pid = info['pid']
            ppid = info.get('ppid')
            if ppid is None:
                ppid = 0
            mem_info = info.get('memory_info')
            memory_mb = (mem_info.rss / (1024.0 * 1024.0)) if mem_info else 0.0
            node = ProcessTreeNode(
                pid=pid,
                name=info.get('name') or f'pid-{pid}',
                ppid=ppid,
                username=info.get('username'),
                cpu_percent=float(info.get('cpu_percent') or 0.0),
                memory_mb=memory_mb,
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
        except Exception:
            logger.debug('build_process_tree: skipping unreadable process', exc_info=True)
            continue

        nodes[pid] = node
        children_by_ppid.setdefault(ppid, []).append(pid)

    for pid, node in nodes.items():
        for child_pid in children_by_ppid.get(pid, []):
            child = nodes.get(child_pid)
            if child is not None:
                node.children.append(child)
        node.children.sort(key=lambda n: n.name.lower())

    roots = [node for pid, node in nodes.items() if node.ppid not in nodes]
    roots.sort(key=lambda n: n.name.lower())
    return roots


def _terminate_one(proc: 'psutil.Process', escalate_after: float, killed_pids: list, failed: list) -> None:
    """Terminate a single process (escalating to kill() on timeout) and
    record the outcome in ``killed_pids``/``failed``. Shared by
    :func:`kill_process_tree` for every node (descendants + root)."""
    try:
        proc_pid = proc.pid
    except Exception:
        return

    try:
        name = proc.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        name = None

    try:
        proc.terminate()
        try:
            proc.wait(timeout=escalate_after)
        except psutil.TimeoutExpired:
            logger.info('kill_process_tree: %s (%s) survived terminate(), escalating to kill()', proc_pid, name)
            proc.kill()
            try:
                proc.wait(timeout=escalate_after)
            except psutil.TimeoutExpired:
                pass
    except psutil.NoSuchProcess:
        # Already gone (possibly killed as part of the same tree sweep). Treat as success.
        pass
    except psutil.AccessDenied:
        logger.warning('kill_process_tree: access denied killing process %s (%s)', proc_pid, name)
        failed.append({'pid': proc_pid, 'name': name, 'error': f'Access denied killing pid {proc_pid}'})
        return

    if psutil.pid_exists(proc_pid):
        logger.warning('kill_process_tree: %s (%s) still alive after terminate+kill', proc_pid, name)
        failed.append({'pid': proc_pid, 'name': name, 'error': f'Process {proc_pid} ({name}) could not be killed'})
    else:
        killed_pids.append(proc_pid)


def kill_process_tree(pid: int, escalate_after: float = _ESCALATE_AFTER_S) -> TreeActionResult:
    """Kill ``pid`` and every one of its descendants, bottom-up (children
    before their parents, to avoid orphaning stragglers).

    Descendants are discovered via a single
    ``psutil.Process(pid).children(recursive=True)`` call, then ordered
    leaf-first using each descendant's own ``ppid()`` so kill order is
    correct even though ``children(recursive=True)``'s return order isn't
    guaranteed to be depth-sorted. Never raises: like :func:`kill_pid`,
    every failure mode (invalid pid, already-gone process, permission
    errors) is reported back via the returned :class:`TreeActionResult`.
    """
    try:
        check_destructive_allowed('kill_process_tree')
    except DestructiveBlockedError as e:
        return TreeActionResult(success=False, failed=[{'pid': None, 'error': str(e)}])

    try:
        pid_int = validate_pid(pid)
    except ValueError as e:
        logger.warning('kill_process_tree called with invalid pid %r: %s', pid, e)
        return TreeActionResult(success=False, failed=[{'pid': None, 'error': str(e)}])

    try:
        root = psutil.Process(pid_int)
    except psutil.NoSuchProcess:
        logger.info('kill_process_tree: no such process %s', pid_int)
        return TreeActionResult(
            success=False, root_pid=pid_int,
            failed=[{'pid': pid_int, 'error': f'No process with pid {pid_int}'}],
        )
    except psutil.AccessDenied:
        logger.warning('kill_process_tree: access denied reading process %s', pid_int)
        return TreeActionResult(
            success=False, root_pid=pid_int,
            failed=[{'pid': pid_int, 'error': f'Access denied for pid {pid_int}'}],
        )

    try:
        descendants = root.children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        descendants = []

    # Order descendants leaf-first so we never orphan a still-alive child
    # onto a parent that's already gone: repeatedly peel off pids that are
    # nobody's remaining parent.
    by_pid = {p.pid: p for p in descendants}
    ppid_of: dict[int, int] = {}
    for p in descendants:
        try:
            ppid_of[p.pid] = p.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            ppid_of[p.pid] = pid_int

    remaining = set(by_pid.keys())
    ordered: list = []
    while remaining:
        parents_still_remaining = {ppid_of[c] for c in remaining}
        leaves = [p for p in remaining if p not in parents_still_remaining]
        if not leaves:
            # Shouldn't happen (would imply a cycle); drain to avoid hanging.
            leaves = list(remaining)
        for leaf_pid in leaves:
            ordered.append(by_pid[leaf_pid])
            remaining.discard(leaf_pid)
    ordered.append(root)

    killed_pids: list = []
    failed: list = []
    for proc in ordered:
        _terminate_one(proc, escalate_after, killed_pids, failed)

    success = not failed
    logger.info(
        'kill_process_tree: root=%s killed=%s failed=%s',
        pid_int, len(killed_pids), len(failed),
    )
    return TreeActionResult(success=success, root_pid=pid_int, killed_count=len(killed_pids), failed=failed)
