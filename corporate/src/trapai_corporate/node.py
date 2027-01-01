"""The sensor node: deploys assigned decoys, watches them, forwards events.

Events are written to local evidence and to a spool before they are sent, so an
unreachable control plane loses nothing. The control plane chooses *which*
decoys exist, but only inside a folder the node's own operator picked.
"""

from __future__ import annotations

import http.client
import json
import logging
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from trapai_core import security
from trapai_core.decoys import FILE_TYPES, DecoyError, DecoyManager
from trapai_core.decoys.api import ApiDecoy
from trapai_core.evidence import EvidenceStore
from trapai_core.models import DecoyType, Edition, Observation
from trapai_core.pipeline import EventFactory
from trapai_core.sensors import FileSensor, WatchError, best_sensor

from .auth import signed_headers
from .helper import start_helper

_LOG = logging.getLogger("trapai.node")


@dataclass(frozen=True)
class NodeConfig:
    control_url: str
    node_id: str
    secret: str
    decoy_root: str
    api_host: str = "127.0.0.1"
    api_allow_remote: bool = False

    def __post_init__(self) -> None:
        parts = urlsplit(self.control_url)
        if parts.scheme != "https" and not (parts.scheme == "http" and _loopback(parts.hostname)):
            raise ValueError("the control plane address must use https")
        if parts.path.strip("/") or parts.query:
            raise ValueError("the control plane address must not have a path")

    def save(self, directory: Path) -> None:
        security.private_dir(directory)
        security.write_private(directory / "node.json", json.dumps(self.__dict__).encode())

    @classmethod
    def load(cls, directory: Path) -> NodeConfig:
        return cls(**json.loads(security.read_private(directory / "node.json")))


def _loopback(host: str | None) -> bool:
    try:
        return host == "localhost" or ip_address(host or "").is_loopback
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class ControlClient:
    def __init__(self, config: NodeConfig) -> None:
        self._config = config
        self._base = config.control_url.rstrip("/")
        # No redirects and no environment proxies: signed evidence goes to one place.
        self._opener = urllib.request.build_opener(
            _NoRedirect, urllib.request.ProxyHandler({}))

    def call(self, method: str, path: str, data: Any = None) -> Any:
        body = json.dumps(data).encode() if data is not None else b""
        headers = signed_headers(self._config.node_id, self._config.secret, method, path, body)
        headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self._base + path, data=body or None, method=method, headers=headers)
        with self._opener.open(request, timeout=10) as response:
            return json.loads(response.read(1 << 20))


class SensorNode:
    def __init__(self, directory: Path, config: NodeConfig,
                 sensor: FileSensor | None = None) -> None:
        self.directory = security.private_dir(Path(directory))
        self.config = config
        self.root = Path(config.decoy_root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.store = EvidenceStore(self.directory / "evidence")
        self.decoys = DecoyManager(self.directory, self.store, actor="control-plane")
        self.factory = EventFactory(Edition.CORPORATE, config.node_id)
        self.client = ControlClient(config)
        self.sensor = sensor or best_sensor(self.directory, start_helper)
        self._spool = security.private_dir(self.directory / "spool")
        self._rejected = security.private_dir(self.directory / "rejected")
        self._watched: set[str] = set()
        self._failed: set[str] = set()
        self._apis: dict[str, ApiDecoy] = {}
        self.store.audit("node", "node.started", sensor=self.sensor.capabilities.name)

    def sync(self) -> bool:
        """Apply the assigned decoys. Returns False if the control plane is unreachable."""
        try:
            reply = self.client.call("GET", "/v1/node/decoys")
            wanted = {d["decoy_id"]: d for d in reply["decoys"]}
        except (OSError, http.client.HTTPException, ValueError, KeyError) as exc:
            _LOG.warning("control plane unreachable: %s", exc)
            self._watch_all()
            return False
        active = {d.decoy_id for d in self.decoys.active()}
        for decoy_id in active - wanted.keys():
            self._stop(decoy_id)
            self.decoys.retire(decoy_id)
        # API decoys first, so credential decoys can point at them.
        order = sorted(wanted.items(), key=lambda i: i[1]["decoy_type"] != "api_endpoint")
        for decoy_id, item in order:
            if decoy_id not in active and decoy_id not in self._failed:
                self._deploy(decoy_id, item)
        self._watch_all()
        return True

    def _deploy(self, decoy_id: str, item: dict[str, Any]) -> None:
        try:
            kind, location = DecoyType(item["decoy_type"]), str(item["location"])
            if kind in FILE_TYPES:
                api = next((d.location for d in self.decoys.active()
                            if d.decoy_type is DecoyType.API_ENDPOINT), "")
                self.decoys.deploy_file(kind, security.confined(self.root, location),
                                        str(item["label"]), decoy_id, api)
            elif kind is DecoyType.API_ENDPOINT:
                self.decoys.register_service(
                    kind, f"http://{self.config.api_host}:{int(location)}",
                    str(item["label"]), decoy_id)
            else:
                raise DecoyError(f"{kind} is not supported on nodes")
        except (DecoyError, ValueError, KeyError) as exc:
            self._fail(decoy_id, exc)

    def _fail(self, decoy_id: str, error: Exception) -> None:
        self._failed.add(decoy_id)
        _LOG.error("decoy %s is not active: %s", decoy_id, error)
        self.store.audit("node", "decoy.failed", decoy_id=decoy_id, error=str(error)[:500])

    def _watch_all(self) -> None:
        for decoy in self.decoys.active():
            if decoy.decoy_id in self._watched | self._failed | self._apis.keys():
                continue
            try:
                if decoy.is_file:
                    self.sensor.watch(decoy.decoy_id, decoy.decoy_type, Path(decoy.location))
                    self._watched.add(decoy.decoy_id)
                else:
                    port = int(decoy.location.rsplit(":", 1)[1])
                    self._apis[decoy.decoy_id] = ApiDecoy(
                        decoy.decoy_id, self.record, self.decoys.find_token,
                        self.config.api_host, port, self.config.api_allow_remote).start()
            except (WatchError, OSError, ValueError) as exc:
                self._fail(decoy.decoy_id, exc)

    def _stop(self, decoy_id: str) -> None:
        if decoy_id in self._watched:
            self.sensor.unwatch(decoy_id)
            self._watched.discard(decoy_id)
        if decoy_id in self._apis:
            self._apis.pop(decoy_id).close()

    def record(self, observation: Observation) -> None:
        event = self.factory.build(observation)
        data = event.to_dict()
        self.store.append("event", data, event.event_id)
        name = f"{time.time_ns():020d}-{event.event_id}.json"
        security.write_private(self._spool / name, json.dumps(data).encode())

    def flush(self) -> int:
        """Send spooled events in order. Stops at the first connection problem."""
        sent = 0
        for path in sorted(self._spool.glob("*.json")):
            try:
                self.client.call("POST", "/v1/node/events", json.loads(path.read_bytes()))
            except urllib.error.HTTPError as exc:
                if exc.code == 400:  # will never be accepted: keep it for inspection
                    _LOG.error("the control plane rejected %s", path.name)
                    path.rename(self._rejected / path.name)
                    continue
                _LOG.warning("sending failed: http %s", exc.code)
                break
            except (OSError, http.client.HTTPException, ValueError) as exc:
                _LOG.warning("sending failed: %s", exc)
                break
            path.unlink()
            sent += 1
        return sent

    @property
    def backlog(self) -> int:
        return len(list(self._spool.glob("*.json")))

    def step(self, timeout: float = 1.0) -> None:
        for observation in self.sensor.poll(timeout):
            self.record(observation)
        self.flush()

    def close(self) -> None:
        for observation in self.sensor.poll(0):
            self.record(observation)
        self.sensor.close()
        for api in self._apis.values():
            api.close()
        self.store.audit("node", "node.stopped")
        self.store.close()
