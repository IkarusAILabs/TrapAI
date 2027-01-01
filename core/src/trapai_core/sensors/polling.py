"""Portable fallback sensor for Windows, macOS and unsupported file systems.

It compares file metadata. Reads are seen only where the file system updates
access times, which is tested at start instead of assumed. It cannot tell which
process was responsible.
"""

from __future__ import annotations

import os
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from ..models import Attribution, DecoyType, Interaction, Observation
from .base import SensorCapabilities, WatchError

_REASON = "This sensor sees that a file was used, but not by which program."
_DAY_NS = 86_400 * 10**9


@dataclass
class _Watched:
    decoy_type: DecoyType
    path: Path
    identity: tuple[int, int]
    mtime: int
    size: int
    atime: int
    present: bool = True


def _prime(path: Path) -> os.stat_result:
    """Move the access time back so that ``relatime`` mounts record the next read."""
    info = os.stat(path)
    os.utime(path, ns=(info.st_mtime_ns - 2 * _DAY_NS, info.st_mtime_ns))
    return os.stat(path)


def access_times_work(directory: Path) -> bool:
    try:
        fd, name = tempfile.mkstemp(dir=directory, prefix=".trapai-probe-")
    except OSError:
        return False
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(b"probe")
        before = _prime(Path(name)).st_atime_ns
        with open(name, "rb") as handle:
            handle.read()
        return os.stat(name).st_atime_ns != before
    except OSError:
        return False
    finally:
        os.unlink(name)


class PollingSensor:
    def __init__(self, probe_dir: Path, interval: float = 0.5) -> None:
        reads = access_times_work(probe_dir)
        limits = [_REASON, f"Files are checked every {interval:g} s; repeated use in between "
                  "counts once."]
        if not reads:
            limits.append("This file system does not record access times, so reading a decoy "
                          "is NOT detected. Only changes and deletion are.")
        self.capabilities = SensorCapabilities("polling", reads, True, False, tuple(limits))
        self._interval = interval
        self._watched: dict[str, _Watched] = {}
        self._lock = threading.Lock()

    def watch(self, decoy_id: str, decoy_type: DecoyType, path: Path) -> None:
        try:
            info = _prime(path) if self.capabilities.detects_open else os.stat(path)
        except OSError as exc:
            raise WatchError(f"cannot watch {path}: {exc.strerror}") from exc
        with self._lock:
            self._watched[decoy_id] = _Watched(
                decoy_type, path, (info.st_dev, info.st_ino), info.st_mtime_ns, info.st_size,
                info.st_atime_ns)

    def unwatch(self, decoy_id: str) -> None:
        with self._lock:
            self._watched.pop(decoy_id, None)

    def poll(self, timeout: float) -> list[Observation]:
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                found = [o for i, w in self._watched.items() for o in self._check(i, w)]
            remaining = deadline - time.monotonic()
            if found or remaining <= 0:
                return found
            time.sleep(min(self._interval, remaining))

    def _check(self, decoy_id: str, item: _Watched) -> list[Observation]:
        if not item.present:
            return []
        try:
            info = os.stat(item.path)
        except FileNotFoundError:
            item.present = False
            return [self._observe(decoy_id, item, Interaction.DELETED, "removed or renamed")]
        except OSError:
            return []
        if (info.st_dev, info.st_ino) != item.identity:
            item.present = False
            return [self._observe(decoy_id, item, Interaction.MODIFIED, "file replaced")]
        found = []
        if (info.st_mtime_ns, info.st_size) != (item.mtime, item.size):
            found.append(self._observe(decoy_id, item, Interaction.MODIFIED, "content changed"))
        elif self.capabilities.detects_open and info.st_atime_ns != item.atime:
            found.append(self._observe(decoy_id, item, Interaction.CONTENT_READ, "read"))
        if found:
            if self.capabilities.detects_open:
                info = _prime(item.path)
            item.mtime, item.size, item.atime = (
                info.st_mtime_ns, info.st_size, info.st_atime_ns)
        return found

    def _observe(
        self, decoy_id: str, item: _Watched, kind: Interaction, operation: str
    ) -> Observation:
        return Observation(decoy_id, item.decoy_type, str(item.path), kind,
                           "sensor:polling", operation, Attribution.unknown(_REASON, "polling"))

    def close(self) -> None:
        with self._lock:
            self._watched.clear()
