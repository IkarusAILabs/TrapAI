"""The local monitor. It runs without any user interface."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path

from trapai_core.correlation import Assessment
from trapai_core.decoys import Decoy, DecoyManager
from trapai_core.decoys.api import ApiDecoy
from trapai_core.decoys.content import file_name
from trapai_core.evidence import EvidenceStore
from trapai_core.models import (
    Attribution,
    DecoyType,
    Edition,
    Event,
    Interaction,
    Observation,
)
from trapai_core.pipeline import Analyst, EventFactory
from trapai_core.sensors import FileSensor, WatchError, best_sensor

from .background import AlreadyRunningError, take_lock
from .config import Home, Suppression
from .helper import start_helper
from .notify import Notifier

__all__ = ["AlreadyRunningError", "Monitor", "Workspace"]
_DAY = 86_400


class Workspace:
    """Opens the local store, registry and analysis pipeline together."""

    def __init__(self, home: Home) -> None:
        self.home = home
        self.config = home.load()
        self.store = EvidenceStore(home.directory / "evidence")
        self.decoys = DecoyManager(home.directory, self.store)
        self.factory = EventFactory(Edition.PERSONAL, self.config.device_id)
        self.analyst = Analyst(self.store)
        self.notifier = Notifier(self._suppressed, self.config.notifications)

    def _suppressed(self, event: Event) -> bool:
        return any(rule.matches(event) for rule in self.home.load().suppressions)

    def record(self, observation: Observation) -> tuple[Event, Assessment, bool]:
        """Store first, then notify, so a failed notification loses nothing."""
        event = self.factory.build(observation)
        assessment = self.analyst.process(event)
        if assessment is None:  # cannot happen: the factory always makes a new id
            raise RuntimeError("duplicate event id")
        return event, assessment, self.notifier(event, assessment)

    def add_file_decoy(self, kind: DecoyType, place: str, label: str = "") -> Decoy:
        """``place`` is a folder, where the decoy gets an ordinary name, or a new file."""
        path = Path(place).expanduser()
        if path.is_dir():
            path = path / file_name(kind)
        api = next((d.location for d in self.decoys.active()
                    if d.decoy_type is DecoyType.API_ENDPOINT), "")
        return self.decoys.deploy_file(kind, path, label, api_url=api)

    @staticmethod
    def is_folder(place: str) -> bool:
        try:
            path = Path(place).expanduser()
            return path.is_absolute() and path.is_dir()
        except (OSError, RuntimeError):  # too long, or the home of an unknown user
            return False

    def allow(self, event: Event) -> Suppression:
        """No more alerts for this program and decoy. It is still recorded."""
        rule = self.home.suppress(event)
        self.store.audit("local-user", "alert.allowed", event_id=event.event_id,
                         program=rule.program, script=rule.script, decoy_id=rule.decoy_id)
        return rule

    def close(self) -> None:
        self.store.close()


OnEvent = Callable[[Event, Assessment, bool], None]


class Monitor:
    def __init__(
        self, workspace: Workspace, on_event: OnEvent = lambda *_: None,
        sensor: FileSensor | None = None, at_login: bool = False,
    ) -> None:
        self._at_login = at_login
        self.workspace = workspace
        self.sensor = sensor or best_sensor(workspace.home.directory, start_helper)
        self.warnings: list[str] = []
        self._on_event = on_event
        self._lock_fd = take_lock(workspace.home, "monitor.lock")
        self._watched: set[str] = set()
        self._failed: set[str] = set()
        self._apis: dict[str, ApiDecoy] = {}
        self._record_lock = threading.Lock()
        self._next_retention = 0.0

    def start(self) -> None:
        store = self.workspace.store
        last = next((r.payload["action"] for r in store.records("audit") if r.payload
                     and r.payload["action"] in ("monitor.started", "monitor.stopped")), None)
        if last == "monitor.started":
            self.warnings.append(
                "TrapAI was still running when it last ended. That is normal if the computer "
                "was shut down. Activity since then was not recorded." if self._at_login else
                "TrapAI did not shut down normally last time. Something may "
                "have stopped it, and activity since then was not recorded.")
            store.audit("monitor", "monitor.gap")
        check = store.verify()
        if not check.ok:
            self.warnings.append("The evidence history was damaged or changed: "
                                 + "; ".join(check.problems[:3]))
            store.audit("monitor", "evidence.problem", problems=check.problems[:10])
        store.audit("monitor", "monitor.started", sensor=self.sensor.capabilities.name)
        self._sync(first=True)

    def _sync(self, first: bool = False) -> None:
        """Follow the registry, so decoys can be added while the monitor runs."""
        active = {d.decoy_id: d for d in self.workspace.decoys.active()}
        for decoy_id in self._watched - active.keys():
            self.sensor.unwatch(decoy_id)
            self._watched.discard(decoy_id)
        for decoy_id in self._apis.keys() - active.keys():
            self._apis.pop(decoy_id).close()
        for decoy in active.values():
            if decoy.decoy_id in self._watched | self._failed | self._apis.keys():
                continue
            if decoy.is_file:
                self._watch_file(decoy, first)
            elif decoy.decoy_type is DecoyType.API_ENDPOINT:
                self._start_api(decoy)

    def _watch_file(self, decoy: Decoy, first: bool) -> None:
        path = Path(decoy.location)
        change = self._offline_change(decoy, path) if first else None
        if change:
            self._handle(Observation(
                decoy.decoy_id, decoy.decoy_type, decoy.location, change, "startup-check",
                "found at start", Attribution.unknown(
                    "This happened while TrapAI was not running.", "startup-check")))
        try:
            self.sensor.watch(decoy.decoy_id, decoy.decoy_type, path)
            self._watched.add(decoy.decoy_id)
        except WatchError as exc:
            self._failed.add(decoy.decoy_id)
            self.warnings.append(f"Not monitoring '{decoy.label}': {exc}")

    def _offline_change(self, decoy: Decoy, path: Path) -> Interaction | None:
        known = any(
            r.payload and r.payload["decoy_id"] == decoy.decoy_id
            and r.payload["interaction"] in ("modified", "deleted", "moved")
            for r in self.workspace.store.records("event"))
        if known:
            return None
        try:
            same = hashlib.sha256(path.read_bytes()).hexdigest() == decoy.content_sha256
        except OSError:
            return Interaction.DELETED
        return None if same else Interaction.MODIFIED

    def _start_api(self, decoy: Decoy) -> None:
        host, _, port = decoy.location.removeprefix("http://").rpartition(":")
        try:
            api = ApiDecoy(decoy.decoy_id, self._handle, self.workspace.decoys.find_token,
                           host, int(port))
            self._apis[decoy.decoy_id] = api.start()
        except (OSError, ValueError) as exc:
            self._failed.add(decoy.decoy_id)
            self.warnings.append(f"Could not start '{decoy.label}': {exc}")

    def _handle(self, observation: Observation) -> None:
        with self._record_lock:
            result = self.workspace.record(observation)
        self._on_event(*result)

    def step(self, timeout: float = 1.0) -> None:
        if time.monotonic() >= self._next_retention:
            self.workspace.store.apply_retention(self.workspace.home.load().retention_days)
            self._next_retention = time.monotonic() + _DAY
        for observation in self.sensor.poll(timeout):
            self._handle(observation)
        self._sync()

    def stop(self) -> None:
        for observation in self.sensor.poll(0):
            self._handle(observation)
        self.sensor.close()
        for api in self._apis.values():
            api.close()
        self._apis.clear()
        self.workspace.store.audit("monitor", "monitor.stopped")
        os.close(self._lock_fd)
