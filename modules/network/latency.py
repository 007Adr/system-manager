"""Ping-based latency monitor (cross-platform).

Provides PingMonitor that manages multiple target workers. Each target
is pinged in its own thread to avoid timeouts blocking other probes.
History per-target is kept in a deque and simple stats (avg, jitter, loss)
are available. Callbacks receive (target, timestamp, latency_ms_or_None).
"""
from collections import deque
import threading
import subprocess
import platform
import re
import time
from typing import Callable, Deque, Optional, List, Tuple, Dict
import os
import json

from core.paths import get_config_path

_latency_time_re = re.compile(
    r"(?:time|temps|zeit|tiempo)[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms",
    re.IGNORECASE,
)

# Config persistence (uses the shared ~/.system_manager directory)
_CONFIG_FILE = get_config_path("latency_targets.json")


def _save_targets_to_file(targets: List[str]):
    try:
        with open(_CONFIG_FILE, 'w', encoding='utf-8') as f:
            json.dump(list(targets), f)
    except Exception:
        pass


def _load_targets_from_file() -> Optional[List[str]]:
    try:
        if os.path.exists(_CONFIG_FILE):
            with open(_CONFIG_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if isinstance(data, list):
                    return [str(x) for x in data if str(x).strip()]
    except Exception:
        pass
    return None



class _TargetWorker:
    def __init__(self, target: str, interval: float = 1.0, maxlen: int = 300):
        self.target = target
        self.interval = float(interval)
        self.maxlen = int(maxlen)
        self.history: Deque[Optional[float]] = deque(maxlen=self.maxlen)
        self._callbacks: List[Callable[[str, float, Optional[float]], None]] = []
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def start(self):
        with self._lock:
            if self._running:
                return
            self._running = True
            self._thread = threading.Thread(target=self._run_loop, daemon=True)
            self._thread.start()

    def stop(self):
        with self._lock:
            self._running = False
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None

    def register_callback(self, fn: Callable[[str, float, Optional[float]], None]):
        self._callbacks.append(fn)

    def unregister_callback(self, fn: Callable[[str, float, Optional[float]], None]):
        try:
            self._callbacks.remove(fn)
        except ValueError:
            pass

    def _run_loop(self):
        system = platform.system().lower()
        while True:
            with self._lock:
                if not self._running:
                    break
                target = self.target
                interval = self.interval
            start_t = time.time()
            latency = None
            try:
                if system.startswith('windows'):
                    proc = subprocess.run(['ping', '-n', '1', '-w', str(int(interval*1000)), target], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=interval+0.5)
                    out = proc.stdout or proc.stderr or ''
                else:
                    proc = subprocess.run(['ping', '-c', '1', target], capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=interval+0.5)
                    out = proc.stdout or proc.stderr or ''
                m = _latency_time_re.search(out)
                if m:
                    try:
                        latency = float(m.group(1))
                    except Exception:
                        latency = None
                else:
                    latency = None
            except subprocess.TimeoutExpired:
                latency = None
            except Exception:
                latency = None

            ts = time.time()
            self.history.append(latency)
            for cb in list(self._callbacks):
                try:
                    cb(self.target, ts, latency)
                except Exception:
                    pass

            elapsed = time.time() - start_t
            to_sleep = interval - elapsed
            if to_sleep > 0:
                time.sleep(to_sleep)

    def get_stats(self) -> Tuple[Optional[float], Optional[float], float]:
        samples = list(self.history)
        if not samples:
            return None, None, 0.0
        success = [s for s in samples if s is not None]
        loss = 100.0 * (1.0 - (len(success) / len(samples)))
        if not success:
            return None, None, loss
        avg = sum(success) / len(success)
        if len(success) >= 2:
            diffs = [abs(success[i] - success[i-1]) for i in range(1, len(success))]
            jitter = sum(diffs) / len(diffs)
        else:
            jitter = 0.0
        return avg, jitter, loss


class PingMonitor:
    def __init__(self, targets=None, interval: float = 1.0, maxlen: int = 300):
        # targets may be None, a single str, or iterable of strs
        if targets is None:
            # try load from file
            loaded = _load_targets_from_file()
            if loaded:
                targets = loaded
            else:
                targets = ['8.8.8.8', '1.1.1.1']
        elif isinstance(targets, str):
            targets = [t.strip() for t in targets.split(',') if t.strip()]
        else:
            targets = list(targets)

        self.interval = float(interval)
        self.maxlen = int(maxlen)
        self._workers: Dict[str, _TargetWorker] = {}
        self._global_callbacks: List[Callable[[str, float, Optional[float]], None]] = []
        for t in targets:
            self.add_target(t)
        # persist initial targets
        try:
            _save_targets_to_file(self.list_targets())
        except Exception:
            pass

    def add_target(self, target: str):
        if target in self._workers:
            return
        w = _TargetWorker(target, interval=self.interval, maxlen=self.maxlen)
        # forward callbacks
        for cb in list(self._global_callbacks):
            w.register_callback(cb)
        self._workers[target] = w
        w.start()
        # persist
        _save_targets_to_file(self.list_targets())

    def remove_target(self, target: str):
        w = self._workers.pop(target, None)
        if w:
            w.stop()
        # persist
        _save_targets_to_file(self.list_targets())

    def set_targets(self, targets):
        # normalize
        if isinstance(targets, str):
            targets = [t.strip() for t in targets.split(',') if t.strip()]
        else:
            targets = list(targets)
        # add new
        for t in targets:
            if t not in self._workers:
                self.add_target(t)
        # remove missing
        for existing in list(self._workers.keys()):
            if existing not in targets:
                self.remove_target(existing)
        # persist
        _save_targets_to_file(self.list_targets())

    def register_callback(self, fn: Callable[[str, float, Optional[float]], None]):
        # register globally and on existing workers
        self._global_callbacks.append(fn)
        for w in self._workers.values():
            w.register_callback(fn)

    def unregister_callback(self, fn: Callable[[str, float, Optional[float]], None]):
        try:
            self._global_callbacks.remove(fn)
        except ValueError:
            pass
        for w in self._workers.values():
            w.unregister_callback(fn)

    def get_stats(self, target: str) -> Tuple[Optional[float], Optional[float], float]:
        w = self._workers.get(target)
        if not w:
            return None, None, 0.0
        return w.get_stats()

    def get_all_stats(self) -> Dict[str, Tuple[Optional[float], Optional[float], float]]:
        out = {}
        for t, w in self._workers.items():
            out[t] = w.get_stats()
        return out

    def list_targets(self) -> List[str]:
        return list(self._workers.keys())

    def stop_all(self):
        for w in list(self._workers.values()):
            w.stop()
        self._workers.clear()

    def pause_target(self, target: str):
        w = self._workers.get(target)
        if w:
            w.stop()

    def resume_target(self, target: str):
        w = self._workers.get(target)
        if w:
            w.start()
        else:
            # add and start
            self.add_target(target)

    def is_running(self, target: str) -> bool:
        w = self._workers.get(target)
        if not w:
            return False
        return bool(getattr(w, '_running', False))


# convenience global monitor instance
_default_monitor: Optional[PingMonitor] = None


def get_default_monitor() -> PingMonitor:
    global _default_monitor
    if _default_monitor is None:
        _default_monitor = PingMonitor(targets=['8.8.8.8', '1.1.1.1'])
    return _default_monitor
