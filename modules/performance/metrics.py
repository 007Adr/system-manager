from dataclasses import dataclass
from typing import List, Optional, Dict, Any
import psutil
import time


@dataclass
class Metrics:
    timestamp: float
    cpu_percent: float                  # global average
    per_core_percent: List[float]       # list per logical core
    memory_total: int
    memory_used: int
    memory_available: int
    memory_percent: float               # percent used
    disk_read_bytes: int
    disk_write_bytes: int
    disk_read_rate_bps: Optional[float] = None   # bytes/sec
    disk_write_rate_bps: Optional[float] = None  # bytes/sec


@dataclass
class ProcessEntry:
    pid: int
    name: str
    cpu_percent: float
    memory_rss: int   # bytes


class MetricsCollector:
    def __init__(self):
        self._last_disk = None
        self._last_time = None
        # Prime psutil counters so subsequent interval=None calls are meaningful
        try:
            psutil.cpu_percent(interval=None)
            psutil.cpu_percent(interval=None, percpu=True)
        except Exception:
            pass

        # Prime per-process cpu_percent by iterating briefly (best-effort)
        try:
            for p in psutil.process_iter():
                try:
                    p.cpu_percent(interval=None)
                except Exception:
                    pass
        except Exception:
            pass

    def get_metrics(self) -> Metrics:
        now = time.time()

        # CPU (global & per-core)
        try:
            per_core = psutil.cpu_percent(interval=None, percpu=True)
            global_cpu = sum(per_core) / len(per_core) if per_core else psutil.cpu_percent(interval=None)
        except Exception:
            per_core = []
            global_cpu = 0.0

        # Memory
        try:
            vm = psutil.virtual_memory()
            mem_total = getattr(vm, "total", 0)
            mem_used = getattr(vm, "used", 0)
            mem_avail = getattr(vm, "available", 0)
            mem_percent = getattr(vm, "percent", 0.0)
        except Exception:
            mem_total = mem_used = mem_avail = 0
            mem_percent = 0.0

        # Disk I/O counters and rate computation
        try:
            disk = psutil.disk_io_counters()
        except Exception:
            disk = None

        read_bytes = disk.read_bytes if disk else 0
        write_bytes = disk.write_bytes if disk else 0

        read_rate = None
        write_rate = None
        if self._last_disk is not None and self._last_time is not None and disk is not None:
            dt = now - self._last_time
            if dt > 0:
                read_rate = (read_bytes - self._last_disk.read_bytes) / dt
                write_rate = (write_bytes - self._last_disk.write_bytes) / dt

        self._last_disk = disk
        self._last_time = now

        return Metrics(
            timestamp=now,
            cpu_percent=global_cpu,
            per_core_percent=per_core,
            memory_total=mem_total,
            memory_used=mem_used,
            memory_available=mem_avail,
            memory_percent=mem_percent,
            disk_read_bytes=read_bytes,
            disk_write_bytes=write_bytes,
            disk_read_rate_bps=read_rate,
            disk_write_rate_bps=write_rate
        )

    def get_top_processes(self, limit: int = 15) -> List[ProcessEntry]:
        procs: List[ProcessEntry] = []
        # Iterate processes and collect CPU% and memory RSS; skip ones raising exceptions
        try:
            # Best-effort: get processes snapshot
            for p in psutil.process_iter(['pid', 'name']):
                try:
                    pid = p.pid
                    # cpu_percent with interval=None gives delta since last call (we primed earlier)
                    cpu = 0.0
                    try:
                        cpu = p.cpu_percent(interval=None)
                    except Exception:
                        cpu = 0.0
                    try:
                        mem = p.memory_info().rss
                    except Exception:
                        mem = 0
                    name = p.name() if p.name() else ("Inconnu" if pid else "Accès restreint")
                    procs.append(ProcessEntry(pid=pid, name=name, cpu_percent=cpu, memory_rss=mem))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            # fallback: empty list
            procs = []

        # sort by cpu desc, then memory desc
        procs.sort(key=lambda x: (x.cpu_percent, x.memory_rss), reverse=True)
        return procs[:limit]


# Module-level singleton convenience
_collector = MetricsCollector()


def sample_metrics() -> Metrics:
    return _collector.get_metrics()


def sample_top_processes(limit: int = 15) -> List[Dict[str, Any]]:
    entries = _collector.get_top_processes(limit=limit)
    out = []
    for e in entries:
        out.append({
            'pid': e.pid,
            'name': e.name,
            'cpu_percent': float(e.cpu_percent),
            'memory_rss': int(e.memory_rss)
        })
    return out
