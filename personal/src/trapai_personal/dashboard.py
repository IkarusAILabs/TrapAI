"""The dashboard: a page in the user's own browser, served by this computer only.

It runs only while ``trapai dashboard`` runs, and ends by itself once no page has asked
for anything for a while. It shows private activity and can turn monitoring off, so:

* It listens on 127.0.0.1 only, and refuses requests that use any other name for it. So a
  web page cannot reach it by pointing its own domain name here.
* The link holds a code that works once. The page trades it for a key that it keeps for
  this tab and sends with every request. It is not a cookie, because browsers send cookies
  to every web server on 127.0.0.1, whatever its port.
* Other users of the computer may be able to read the link, because it is part of the
  browser's command line. On Linux their connections are refused. On Windows they cannot
  read it without being an administrator. On a shared Mac this gap is open.
* The page may load nothing from elsewhere and run no script but its own. All names are
  put in as text, because program and file names can be chosen by an attacker.

What it cannot stop: a program that runs as the same user. That could use TrapAI's files or
commands directly, without the dashboard.
"""

from __future__ import annotations

import hmac
import json
import secrets
import socket
import sqlite3
import sys
import threading
import time
import webbrowser
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any

from trapai_core import processes
from trapai_core.decoys import DecoyError
from trapai_core.decoys.content import FILE_TYPES
from trapai_core.models import DecoyType, Event
from trapai_core.security import InsecureStorageError
from trapai_core.sensors import best_sensor

from . import background, discovery, history, render
from .config import ConfigError, Home
from .service import Workspace

_PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}
KEY_HEADER = "X-TrapAI-Key"
_MAX_BODY = 8192
_SHOWN = 200
_IDLE_LIMIT = 600.0  # an open page asks every few seconds, or every minute if hidden


class _Problem(Exception):
    """Told to the user as it is."""

    def __init__(self, text: str, status: int = 400) -> None:
        super().__init__(text)
        self.status = status


def _clean(data: Any) -> Any:
    """Hidden characters in a name can make it look like another one."""
    if isinstance(data, str):
        return render.clean(data)
    if isinstance(data, dict):
        return {key: _clean(value) for key, value in data.items()}
    if isinstance(data, list | tuple):
        return [_clean(value) for value in data]
    return data


class Dashboard:
    def __init__(self, home: Home, idle_limit: float = _IDLE_LIMIT) -> None:
        self._home = home
        self._idle_limit = idle_limit
        self._code: str | None = secrets.token_urlsafe(32)
        self._key = secrets.token_urlsafe(32)
        self._lock = threading.Lock()  # one request at a time: some read, change and write
        self._done = threading.Event()
        self._last_used = time.monotonic()
        sensor = best_sensor(home.directory)
        self._sensor = asdict(sensor.capabilities)
        sensor.close()
        self._server = _Server(self)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()

    # -- used by the command line ------------------------------------------------

    @property
    def link(self) -> str:
        # Browsers do not send what follows the '#', so it does not end up in any record.
        return f"http://127.0.0.1:{self.port}/#{self._code}"

    def open_browser(self) -> bool:
        try:
            return webbrowser.open(self.link)
        except webbrowser.Error:
            return False

    def wait(self) -> None:
        while not self._done.wait(0.5):
            if time.monotonic() - self._last_used > self._idle_limit:
                return

    def stop(self) -> None:
        self._done.set()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> Dashboard:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # -- requests ------------------------------------------------------------------

    def allows(self, key: str) -> bool:
        return hmac.compare_digest(key.encode(), self._key.encode())

    def trade(self, code: object) -> dict[str, Any]:
        """Give the key for the code, once."""
        with self._lock:
            if not (self._code and isinstance(code, str)
                    and hmac.compare_digest(code.encode(), self._code.encode())):
                raise _Problem("This link was already used or is not valid. Run "
                               "'trapai dashboard' again to get a new one.", 403)
            self._code = None
        return {"key": self._key}

    def handle(self, method: str, path: str, body: dict[str, Any]) -> dict[str, Any]:
        self._last_used = time.monotonic()
        name, _, argument = path.removeprefix("/api/").partition("/")
        action = {
            ("GET", "overview"): self._overview, ("GET", "alert"): self._alert,
            ("GET", "computer"): self._computer, ("POST", "start"): self._start,
            ("POST", "stop"): self._stop, ("POST", "allow"): self._allow,
            ("POST", "alert-again"): self._alert_again, ("POST", "add-decoy"): self._add_decoy,
            ("POST", "remove-decoy"): self._remove_decoy, ("POST", "verify"): self._verify,
        }.get((method, name))
        if action is None:
            raise _Problem("There is no such page.", 404)
        with self._lock:
            # Opened for each request, so that an open dashboard never holds on to the files.
            workspace = Workspace(self._home)
            try:
                return _clean(action(workspace, argument if method == "GET" else body))
            except (ConfigError, DecoyError, InsecureStorageError, background.BackgroundError,
                    background.AlreadyRunningError) as exc:
                raise _Problem(str(exc)) from exc
            finally:
                workspace.close()

    def _overview(self, workspace: Workspace, _: Any) -> dict[str, Any]:
        rules = workspace.config.suppressions
        labels = {d.decoy_id: d.label for d in workspace.decoys.all()}
        return {
            "running": background.running(self._home),
            "sensor": self._sensor,
            "alerts": [self._row(event, level, labels, rules)
                       for event, level in history.recent(workspace.store, _SHOWN)],
            "most_shown": _SHOWN,
            "decoys": [{"id": d.decoy_id, "kind": d.decoy_type.value, "label": d.label,
                        "location": d.location, "created": d.created_at}
                       for d in workspace.decoys.active()],
            "allowed": [{"id": r.suppression_id, "program": r.script or r.program,
                         "decoy": labels.get(r.decoy_id, "a removed decoy")} for r in rules],
        }

    @staticmethod
    def _row(event: Event, level: str, labels: dict[str, str], rules: Any) -> dict[str, Any]:
        return {"id": event.event_id, "when": event.timestamp, "level": level,
                "headline": render.headline(event),
                "decoy": labels.get(event.decoy_id, event.resource_id),
                "allowed": any(r.matches(event) for r in rules)}

    def _alert(self, workspace: Workspace, event_id: str) -> dict[str, Any]:
        event, assessment = self._find(workspace, event_id)
        decoy = next((d for d in workspace.decoys.all() if d.decoy_id == event.decoy_id), None)
        allowed = any(r.matches(event) for r in workspace.config.suppressions)
        return {"id": event.event_id, "level": assessment.level.value, "allowed": allowed,
                "by_script": bool(event.attribution.process and event.attribution.process.script),
                **asdict(render.explain(event, assessment, decoy))}

    @staticmethod
    def _find(workspace: Workspace, event_id: object) -> Any:
        pair = history.find(workspace.store, event_id) if isinstance(event_id, str) else None
        if pair is None:
            raise _Problem("No such alert, or its content was deleted.", 404)
        return pair

    def _computer(self, workspace: Workspace, _: Any) -> dict[str, Any]:
        servers, unreadable = discovery.mcp_servers()
        return {
            "agents": [{"name": a.name, "program": a.program} for a in discovery.running_agents()],
            "can_find_agents": discovery.processes.SUPPORTED,
            "servers": [{"client": s.client, "name": s.name, "kind": s.kind} for s in servers],
            "unreadable": unreadable,
            "starts_at_login": background.starts_at_login(self._home),
            "notifications": workspace.config.notifications,
            "retention_days": workspace.config.retention_days,
            "folder": str(self._home.directory),
        }

    def _start(self, workspace: Workspace, _: Any) -> dict[str, Any]:
        background.start(self._home)
        return {"message": "TrapAI is watching your decoys in the background."}

    def _stop(self, workspace: Workspace, _: Any) -> dict[str, Any]:
        if not background.running(self._home):
            return {"message": "TrapAI was not running."}
        if not background.stop(self._home):
            raise _Problem("TrapAI did not stop. It may have frozen. Sign out to end it.")
        return {"message": "TrapAI no longer watches your decoys."}

    def _allow(self, workspace: Workspace, body: dict[str, Any]) -> dict[str, Any]:
        event, _ = self._find(workspace, body.get("id"))
        rule = workspace.allow(event)
        return {"message": f"No more alerts when {rule.script or rule.program} uses this decoy. "
                           "It is still recorded."}

    def _alert_again(self, workspace: Workspace, body: dict[str, Any]) -> dict[str, Any]:
        rule = self._home.alert_again(str(body.get("id")))
        workspace.store.audit("local-user", "alert.allowed-withdrawn", program=rule.program,
                              script=rule.script, decoy_id=rule.decoy_id)
        return {"message": f"You will be alerted again when {rule.script or rule.program} uses "
                           "this decoy."}

    def _add_decoy(self, workspace: Workspace, body: dict[str, Any]) -> dict[str, Any]:
        kind, place = body.get("kind"), body.get("place")
        if kind not in FILE_TYPES or not isinstance(place, str) or not place.strip():
            raise _Problem("Choose what to add, and the folder to put it in.")
        if "\0" in place:
            raise _Problem("This is not a valid folder.")
        if not workspace.is_folder(place.strip()):
            raise _Problem(f"There is no folder called {place.strip()}. Give the full path of a "
                           "folder that exists.")
        decoy = workspace.add_file_decoy(DecoyType(kind), place.strip())
        return {"message": f"Added {decoy.location}"}

    def _remove_decoy(self, workspace: Workspace, body: dict[str, Any]) -> dict[str, Any]:
        _, note = workspace.decoys.retire(str(body.get("id")))
        return {"message": f"Decoy removed. {note}"}

    def _verify(self, workspace: Workspace, _: Any) -> dict[str, Any]:
        result = workspace.store.verify()
        return {"ok": result.ok, "records": result.records, "purged": result.purged,
                "problems": result.problems[:20], "warnings": result.warnings[:20]}


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # Python allows it by default. On Windows it would let another program take this port.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, dashboard: Dashboard) -> None:
        self.dashboard = dashboard
        super().__init__(("127.0.0.1", 0), _Handler)

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # a broken connection must not print to the user's terminal


class _Handler(BaseHTTPRequestHandler):
    server: _Server
    server_version, sys_version = "TrapAI", ""
    timeout = 10

    def do_GET(self) -> None:
        self._answer("GET")

    def do_POST(self) -> None:
        self._answer("POST")

    def _answer(self, method: str) -> None:
        try:
            self._check_origin()
            if method == "GET" and self.path in _PAGES:
                name, kind = _PAGES[self.path]
                page = resources.files(__package__).joinpath("web", name).read_bytes()
                return self._send(200, page, kind)
            dashboard = self.server.dashboard
            if method == "POST" and self.path == "/api/key":
                return self._send_json(200, dashboard.trade(self._body().get("code")))
            if not dashboard.allows(self.headers.get(KEY_HEADER, "")):
                raise _Problem("This page is not connected. Run 'trapai dashboard' again.", 403)
            body = self._body() if method == "POST" else {}
            self._send_json(200, dashboard.handle(method, self.path, body))
        except _Problem as exc:
            self._send_json(exc.status, {"error": render.clean(str(exc))})
        except (OSError, sqlite3.Error, ValueError) as exc:
            self._send_json(500, {"error": f"That did not work: {type(exc).__name__}"})

    def _check_origin(self) -> None:
        here = f"127.0.0.1:{self.server.dashboard.port}"
        if self.headers.get("Host") != here:
            raise _Problem("This address is not allowed.", 403)
        if self.headers.get("Origin", f"http://{here}") != f"http://{here}":
            raise _Problem("Other pages may not use the dashboard.", 403)
        if processes.socket_is_mine(self.client_address[1], self.server.dashboard.port) is False:
            raise _Problem("Other users may not use the dashboard.", 403)

    def _body(self) -> dict[str, Any]:
        length = self.headers.get("Content-Length", "0")
        if not (length.isascii() and length.isdigit() and int(length) <= _MAX_BODY):
            self.close_connection = True
            raise _Problem("The request is too large.", 413)
        if self.headers.get_content_type() != "application/json":
            raise _Problem("Expected JSON.", 415)
        try:
            body = json.loads(self.rfile.read(int(length)))
        except (ValueError, RecursionError) as exc:
            raise _Problem("The request is not valid JSON.") from exc
        if not isinstance(body, dict):
            raise _Problem("The request is not valid.")
        return body

    def _send_json(self, status: int, data: dict[str, Any]) -> None:
        self._send(status, json.dumps(data).encode(), "application/json")

    def _send(self, status: int, data: bytes, kind: str) -> None:
        self.send_response(status)
        for name, value in _HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:
        pass
