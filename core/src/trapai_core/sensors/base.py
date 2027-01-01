from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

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


def best_sensor(probe_dir: Path) -> FileSensor:
    """The strongest sensor that works here, tested by trying it."""
    from .polling import PollingSensor

    if sys.platform.startswith("linux"):
        from .linux_lease import LeaseSensor

        if LeaseSensor.supported(probe_dir):
            return LeaseSensor()
    elif sys.platform == "win32":
        from .windows_oplock import OplockSensor

        if OplockSensor.supported(probe_dir):
            return OplockSensor()
    return PollingSensor(probe_dir)
