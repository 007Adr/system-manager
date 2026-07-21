"""Disk space analyzer: recursive scanner to find largest files in a directory."""
import os
import threading
from dataclasses import dataclass
from typing import List, Optional, Tuple
from pathlib import Path


@dataclass
class FileEntry:
    name: str
    path: str
    size: int  # bytes
    mtime: float  # modification time (timestamp)


class DiskScanner:
    """Recursive directory scanner to find largest files."""

    def __init__(self, max_results: int = 100):
        self.max_results = max_results
        self._stop_requested = False
        self._lock = threading.Lock()

    def request_stop(self):
        with self._lock:
            self._stop_requested = True

    def should_stop(self) -> bool:
        with self._lock:
            return self._stop_requested

    def scan_directory(self, path: str) -> Tuple[List[FileEntry], int]:
        """
        Recursively scan directory and return (top_files, total_size).

        Args:
            path: Directory path to scan

        Returns:
            (list of top FileEntry by size, total_size_bytes)

        Raises:
            Exception on permission errors or invalid path
        """
        if not os.path.isdir(path):
            raise ValueError(f"Not a directory: {path}")

        files: List[FileEntry] = []
        total_size = 0

        try:
            for root, dirs, filenames in os.walk(path):
                if self.should_stop():
                    break

                # Remove inaccessible dirs to prevent recursion errors
                dirs[:] = [d for d in dirs if os.access(os.path.join(root, d), os.R_OK)]

                for fname in filenames:
                    if self.should_stop():
                        break

                    fpath = os.path.join(root, fname)
                    try:
                        if os.path.isfile(fpath):
                            size = os.path.getsize(fpath)
                            mtime = os.path.getmtime(fpath)
                            total_size += size
                            files.append(FileEntry(
                                name=fname,
                                path=fpath,
                                size=size,
                                mtime=mtime
                            ))
                    except (OSError, PermissionError):
                        # silently skip inaccessible files
                        pass

        except PermissionError as e:
            raise PermissionError(f"Permission denied scanning {path}: {e}")
        except Exception as e:
            raise Exception(f"Error scanning {path}: {e}")

        # Sort by size descending and keep top N
        files.sort(key=lambda x: x.size, reverse=True)
        top_files = files[:self.max_results]

        return top_files, total_size


def format_size(size_bytes: int) -> str:
    """Format bytes to human readable."""
    try:
        size_bytes = int(size_bytes or 0)
    except Exception:
        return "0 B"
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.2f} PB"
