"""File-access sensors. :func:`best_sensor` picks the strongest one available."""

from .base import FileSensor, SensorCapabilities, StartHelper, WatchError, best_sensor

__all__ = ["FileSensor", "SensorCapabilities", "StartHelper", "WatchError", "best_sensor"]
