from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ..models import DecoyType, Observation


class WatchError(RuntimeError):
    """Raised when a decoy cannot be monitored. Never fail silently."""


@dataclass(frozen=True)
class SensorCapabilities:
    """What a sensor really delivers on this machine. Shown to the user."""

    name: str
    detects_open: bool
    detects_change: bool
    attributes_process: bool
    limitations: tuple[str, ...] = ()


class FileSensor(Protocol):
    capabilities: SensorCapabilities

    def watch(self, decoy_id: str, decoy_type: DecoyType, path: Path) -> None: ...

    def unwatch(self, decoy_id: str) -> None: ...

    def poll(self, timeout: float) -> list[Observation]: ...

    def close(self) -> None: ...


# Starts a command that receives the given Windows handles. Returns a subprocess.Popen.
StartHelper = Callable[[list[str], list[int]], Any]


def best_sensor(probe_dir: Path, start_helper: StartHelper | None = None) -> FileSensor:
    """The strongest sensor that works here, tested by trying it.

    The Windows sensor uses ``start_helper`` to run its watchdog. Without it, a frozen
    TrapAI can hold up programs that open a decoy.
    """
    from .polling import PollingSensor

    if sys.platform.startswith("linux"):
        from .linux_lease import LeaseSensor

        if LeaseSensor.supported(probe_dir):
            return LeaseSensor()
    elif sys.platform == "win32":
        from .windows_oplock import OplockSensor

        if OplockSensor.supported(probe_dir):
            return OplockSensor(start_helper)
    return PollingSensor(probe_dir)
