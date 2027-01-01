"""The control plane's HTTP interface, as a WSGI application.

The tenant always comes from the caller's credential. No request can name one.
Run it behind a TLS-terminating proxy or WSGI server; see docs/SECURITY_MODEL.md.
"""

from __future__ import annotations

import hmac
import json
import logging
import re
import threading
from collections.abc import Callable, Iterable
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any

from trapai_core.correlation import Correlator
from trapai_core.models import DecoyType, Edition, Event, SchemaError, parse_time
from trapai_core.pipeline import Analyst
from trapai_core.policy import PolicyEngine

from .auth import ReplayGuard, sign
from .directory import Directory, DirectoryError, Node, Role, User, policy_from_dict
from .report import session_report

MAX_BODY = 256 * 1024
MAX_EVENT_AGE = timedelta(days=7)
_LOG = logging.getLogger("trapai.control")


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


_REASONS = {200: "OK", 201: "Created", 400: "Bad Request", 401: "Unauthorized",
            403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
            413: "Content Too Large", 500: "Internal Server Error"}


class ControlPlane:
    def __init__(self, directory: Directory, correlator: Correlator | None = None) -> None:
        self.directory = directory
        self._replay = ReplayGuard()
        self._correlator = correlator or Correlator()
        self._ingest_lock = threading.Lock()
        # (method, pattern, handler, role). Role None means "a sensor node".
        self._routes: list[tuple[str, re.Pattern[str], Callable[..., Any], Role | None]] = [
            ("GET", re.compile(r"/v1/node/decoys"), self._node_decoys, None),
            ("POST", re.compile(r"/v1/node/events"), self._ingest, None),
            ("GET", re.compile(r"/v1/alerts"), self._alerts, Role.VIEWER),
            ("GET", re.compile(r"/v1/events/([\w.:-]+)"), self._event, Role.VIEWER),
            ("GET", re.compile(r"/v1/sessions/([\w.:-]+)/report"), self._report, Role.VIEWER),
            ("GET", re.compile(r"/v1/decoys"), self._decoys, Role.VIEWER),
            ("POST", re.compile(r"/v1/events/([\w.:-]+)/conclusions"), self._conclude,
             Role.ANALYST),
            ("GET", re.compile(r"/v1/evidence/verification"), self._verify, Role.ANALYST),
            ("POST", re.compile(r"/v1/decoys"), self._assign, Role.ADMIN),
            ("DELETE", re.compile(r"/v1/decoys/([\w.:-]+)"), self._unassign, Role.ADMIN),
            ("POST", re.compile(r"/v1/policies"), self._set_policy, Role.ADMIN),
            ("GET", re.compile(r"/v1/audit"), self._audit, Role.ADMIN),
        ]

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]
                 ) -> Iterable[bytes]:
        try:
            status, result = self._dispatch(environ)
        except HttpError as exc:
            status, result = exc.status, {"error": str(exc)}
        except (SchemaError, DirectoryError) as exc:
            status, result = 400, {"error": str(exc)}
        except Exception:
            _LOG.exception("request failed")
            status, result = 500, {"error": "internal error"}
        text = isinstance(result, str)
        body = result.encode() if isinstance(result, str) else json.dumps(result).encode()
        start_response(f"{status} {_REASONS[status]}", [
            ("Content-Type", "text/plain; charset=utf-8" if text else "application/json"),
            ("Content-Length", str(len(body))),
            ("X-Content-Type-Options", "nosniff"),
            ("Cache-Control", "no-store"),
        ])
        return [body]

    def _dispatch(self, environ: dict[str, Any]) -> tuple[int, Any]:
        method, path = environ["REQUEST_METHOD"], environ.get("PATH_INFO", "")
        known = False
        for verb, pattern, handler, role in self._routes:
            match = pattern.fullmatch(path)
            if not match:
                continue
            known = True
            if verb != method:
                continue
            if role is None:
                body = self._body(environ)
                caller: Any = self._node(environ, method, path, body)
            else:
                caller = self._user(environ, role)
                body = self._body(environ)
            return handler(caller, self._json(body) if body else None, *match.groups())
        raise HttpError(405 if known else 404, "not found" if not known else "not allowed")

    @staticmethod
    def _body(environ: dict[str, Any]) -> bytes:
        raw = environ.get("CONTENT_LENGTH") or "0"
        if not (raw.isascii() and raw.isdigit()):
            raise HttpError(400, "bad content length")
        if int(raw) > MAX_BODY:
            raise HttpError(413, "too large")
        return environ["wsgi.input"].read(int(raw)) if int(raw) else b""

    @staticmethod
    def _json(body: bytes) -> Any:
        try:
            return json.loads(body)
        except (ValueError, RecursionError) as exc:
            raise HttpError(400, "body is not valid JSON") from exc

    # authentication -----------------------------------------------------------

    def _node(self, environ: dict[str, Any], method: str, path: str, body: bytes) -> Node:
        def header(name: str) -> str:
            return str(environ.get(f"HTTP_X_TRAPAI_{name}", ""))

        timestamp, nonce = header("TIMESTAMP"), header("NONCE")
        node = self.directory.node(header("NODE"))
        secret = node.secret if node else "unknown-node"
        expected = sign(secret, method, path, timestamp, nonce, body)
        valid = hmac.compare_digest(expected.encode(), header("SIGNATURE").encode())
        if (not valid or node is None or not self._replay.fresh(timestamp)
                or not 16 <= len(nonce) <= 64
                or not self._replay.first_use(node.node_id, nonce)):
            raise HttpError(401, "node authentication failed")
        return node

    def _user(self, environ: dict[str, Any], role: Role) -> User:
        header = str(environ.get("HTTP_AUTHORIZATION", ""))
        user = self.directory.user(header[7:]) if header.startswith("Bearer ") else None
        if user is None:
            raise HttpError(401, "authentication required")
        if user.role.rank < role.rank:
            raise HttpError(403, "your role does not allow this")
        return user

    # node routes --------------------------------------------------------------

    def _node_decoys(self, node: Node, _: Any) -> tuple[int, Any]:
        items = self.directory.assignments(node.tenant_id, node.node_id)
        return 200, {"decoys": [asdict(a) for a in items if a.active]}

    def _ingest(self, node: Node, data: Any) -> tuple[int, Any]:
        event = Event.from_dict(data)
        if event.edition is not Edition.CORPORATE or event.environment_id != node.node_id:
            raise HttpError(400, "the event does not belong to this node")
        now = datetime.now(UTC)
        when = parse_time(event.timestamp)
        if not now - MAX_EVENT_AGE <= when <= now + timedelta(minutes=5):
            raise HttpError(400, "the event time is outside the accepted range")
        assigned = {a.decoy_id: a for a in
                    self.directory.assignments(node.tenant_id, node.node_id)}
        decoy = assigned.get(event.decoy_id)
        if decoy is None or decoy.decoy_type is not event.decoy_type:
            raise HttpError(400, "the event names a decoy this node does not have")
        analyst = Analyst(self.directory.evidence(node.tenant_id),
                          PolicyEngine(self.directory.policies(node.tenant_id)),
                          self._correlator)
        with self._ingest_lock:  # history must include events that arrive together
            assessment = analyst.process(event)
        return (201, {"stored": True}) if assessment else (200, {"stored": False})

    # user routes --------------------------------------------------------------

    def _alerts(self, user: User, _: Any) -> tuple[int, Any]:
        store = self.directory.evidence(user.tenant_id)
        events = {r.record_id: r.payload for r in store.records("event", limit=1000)}
        alerts = []
        for record in store.records("assessment", limit=1000):
            event = events.get(record.payload["event_id"]) if record.payload else None
            if event and record.payload["level"] != "informational":
                alerts.append({
                    "event_id": event["event_id"], "session_id": event["session_id"],
                    "timestamp": event["timestamp"], "node_id": event["environment_id"],
                    "level": record.payload["level"], "score": record.payload["score"],
                    "interaction": event["interaction"], "decoy_id": event["decoy_id"],
                    "agent": (event["agent"] or {}).get("name"),
                    "process": (event["attribution"]["process"] or {}).get("name"),
                    "indicators": [i["code"] for i in record.payload["indicators"]],
                })
        return 200, {"alerts": alerts}

    def _event_payload(self, user: User, event_id: str) -> dict[str, Any]:
        record = self.directory.evidence(user.tenant_id).get(event_id)
        if record is None or record.kind != "event" or record.payload is None:
            raise HttpError(404, "not found")
        return record.payload

    def _event(self, user: User, _: Any, event_id: str) -> tuple[int, Any]:
        payload = self._event_payload(user, event_id)
        store = self.directory.evidence(user.tenant_id)

        def linked(kind: str) -> list[dict[str, Any]]:
            return [r.payload for r in store.records(kind)
                    if r.payload and r.payload["event_id"] == event_id]

        return 200, {"observed": payload, "assessments": linked("assessment"),
                     "analyst_conclusions": linked("annotation")}

    def _report(self, user: User, _: Any, session_id: str) -> tuple[int, Any]:
        store = self.directory.evidence(user.tenant_id)
        text = session_report(store, session_id)
        if text is None:
            raise HttpError(404, "not found")
        store.audit(user.name, "report.viewed", session_id=session_id)
        return 200, text

    def _decoys(self, user: User, _: Any) -> tuple[int, Any]:
        return 200, {"decoys": [asdict(a) for a in self.directory.assignments(user.tenant_id)]}

    def _conclude(self, user: User, data: Any, event_id: str) -> tuple[int, Any]:
        self._event_payload(user, event_id)
        text = data.get("conclusion") if isinstance(data, dict) else None
        if not isinstance(text, str) or not 0 < len(text) <= 4096:
            raise HttpError(400, "conclusion must be text of up to 4096 characters")
        self.directory.evidence(user.tenant_id).append(
            "annotation", {"event_id": event_id, "author": user.name, "conclusion": text})
        return 201, {"stored": True}

    def _verify(self, user: User, _: Any) -> tuple[int, Any]:
        return 200, asdict(self.directory.evidence(user.tenant_id).verify())

    def _assign(self, user: User, data: Any) -> tuple[int, Any]:
        if not isinstance(data, dict) or not all(
                isinstance(data.get(k, ""), str)
                for k in ("node_id", "decoy_type", "location", "label")):
            raise HttpError(400, "expected node_id, decoy_type, location and label as text")
        try:
            kind = DecoyType(data.get("decoy_type", ""))
            item = self.directory.assign(user.tenant_id, data.get("node_id", ""), kind,
                                         data.get("location", ""), data.get("label", ""))
        except ValueError as exc:
            raise HttpError(400, str(exc)) from exc
        self.directory.evidence(user.tenant_id).audit(
            user.name, "decoy.assigned", decoy_id=item.decoy_id, node_id=item.node_id,
            decoy_type=kind.value, location=item.location)
        return 201, asdict(item)

    def _unassign(self, user: User, _: Any, decoy_id: str) -> tuple[int, Any]:
        if not self.directory.unassign(user.tenant_id, decoy_id):
            raise HttpError(404, "not found")
        self.directory.evidence(user.tenant_id).audit(
            user.name, "decoy.unassigned", decoy_id=decoy_id)
        return 200, {"removed": True}

    def _set_policy(self, user: User, data: Any) -> tuple[int, Any]:
        policy = policy_from_dict(data)
        self.directory.set_policy(user.tenant_id, policy)
        self.directory.evidence(user.tenant_id).audit(
            user.name, "policy.set", agent_id=policy.agent_id, source=policy.source)
        return 201, {"stored": True}

    def _audit(self, user: User, _: Any) -> tuple[int, Any]:
        records = self.directory.evidence(user.tenant_id).records("audit", limit=1000)
        return 200, {"audit": [{"at": r.created_at, **(r.payload or {})} for r in records]}
