"""The versioned event model shared by every TrapAI edition.

Three kinds of statement are kept apart on purpose:

* **Observed facts**: the fields of :class:`Event` that a sensor saw.
* **Inferences**: :class:`Inference` entries, each with its basis and confidence.
* **Analyst conclusions**: separate ``annotation`` records in the evidence
  store. They never modify an event.
"""

from __future__ import annotations

import dataclasses
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

SCHEMA_VERSION = "1.0"
_SUPPORTED_MAJOR = 1

MAX_TEXT = 4096
MAX_ITEMS = 64


class SchemaError(ValueError):
    """Raised when external data does not satisfy the event contract."""


class Edition(StrEnum):
    PERSONAL = "personal"
    CORPORATE = "corporate"


class DecoyType(StrEnum):
    DOCUMENT = "document"
    CANARY_FILE = "canary_file"
    CREDENTIAL = "credential"
    DATABASE_RECORDS = "database_records"
    API_ENDPOINT = "api_endpoint"
    MCP_TOOL = "mcp_tool"


class Interaction(StrEnum):
    OPENED = "opened"
    OPEN_ATTEMPTED = "open_attempted"
    CONTENT_READ = "content_read"
    MODIFIED = "modified"
    DELETED = "deleted"
    MOVED = "moved"
    API_CALLED = "api_called"
    CREDENTIAL_USED = "credential_used"
    TOOLS_LISTED = "tools_listed"
    TOOL_CALLED = "tool_called"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class AttributionStatus(StrEnum):
    ATTRIBUTED = "attributed"
    AMBIGUOUS = "ambiguous"
    UNATTRIBUTED = "unattributed"


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise SchemaError("timestamp is not ISO-8601") from exc
    if parsed.tzinfo is None:
        raise SchemaError("timestamp has no timezone")
    return parsed


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


@dataclass(frozen=True)
class ProcessRef:
    """A process, identified by pid *and* start time (pids are reused)."""

    pid: int
    started: str = ""
    name: str = ""
    exe: str = ""
    script: str = ""
    uid: int | None = None

    @property
    def key(self) -> str:
        return f"{self.pid}:{self.started}"

    @property
    def label(self) -> str:
        if self.script:
            return f"{self.name} ({self.script.replace(chr(92), '/').rsplit('/', 1)[-1]})"
        return self.name or f"process {self.pid}"


@dataclass(frozen=True)
class Attribution:
    """Who did it, how that was established, and why it may be missing."""

    status: AttributionStatus
    method: str
    reason: str
    confidence: Confidence = Confidence.NONE
    process: ProcessRef | None = None
    ancestors: tuple[ProcessRef, ...] = ()
    candidates: tuple[ProcessRef, ...] = ()
    remote_address: str = ""

    @classmethod
    def unknown(cls, reason: str, method: str = "none", **kw: Any) -> Attribution:
        return cls(AttributionStatus.UNATTRIBUTED, method, reason, **kw)


@dataclass(frozen=True)
class AgentIdentity:
    """An agent identity *claim*. ``source`` says where the claim comes from."""

    name: str
    source: str  # process-name | self-reported | declared-script
    confidence: Confidence
    process_key: str = ""


@dataclass(frozen=True)
class Inference:
    statement: str
    basis: str
    confidence: Confidence


@dataclass(frozen=True)
class Observation:
    """What a sensor or decoy saw, before edition and agent context is added."""

    decoy_id: str
    decoy_type: DecoyType
    resource_id: str
    interaction: Interaction
    evidence_source: str
    operation: str
    attribution: Attribution
    outcome: str = "completed"
    timestamp: str = field(default_factory=utc_now)
    self_reported_client: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: str
    edition: Edition
    environment_id: str
    decoy_id: str
    decoy_type: DecoyType
    resource_id: str
    interaction: Interaction
    evidence_source: str
    operation: str
    outcome: str
    attribution: Attribution
    session_id: str
    agent: AgentIdentity | None = None
    self_reported_client: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    inferences: tuple[Inference, ...] = ()
    schema_version: str = SCHEMA_VERSION

    @property
    def confidence(self) -> Confidence:
        """Confidence in *who* acted. That the interaction happened is a fact."""
        return self.attribution.confidence

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        data["confidence"] = self.confidence.value
        return _plain(data)

    @classmethod
    def from_dict(cls, data: Any) -> Event:
        """Parse untrusted data. Unknown fields are ignored; a new major is refused."""
        if not isinstance(data, dict):
            raise SchemaError("event must be an object")
        version = _text(data, "schema_version", 16, required=True)
        if not re.fullmatch(r"\d{1,4}\.\d{1,4}", version):
            raise SchemaError("schema_version is malformed")
        if int(version.split(".")[0]) != _SUPPORTED_MAJOR:
            raise SchemaError(f"unsupported event schema major version: {version}")
        timestamp = _text(data, "timestamp", 64, required=True)
        parse_time(timestamp)
        details = data.get("details", {})
        if not isinstance(details, dict):
            raise SchemaError("details must be an object")
        _check_json(details)
        inferences = data.get("inferences", [])
        if not isinstance(inferences, list) or len(inferences) > MAX_ITEMS:
            raise SchemaError("inferences must be a short list")
        agent = data.get("agent")
        return cls(
            schema_version=version,
            event_id=_identifier(data, "event_id"),
            timestamp=timestamp,
            edition=_enum(Edition, data, "edition"),
            environment_id=_identifier(data, "environment_id"),
            decoy_id=_identifier(data, "decoy_id"),
            decoy_type=_enum(DecoyType, data, "decoy_type"),
            resource_id=_text(data, "resource_id", required=True),
            interaction=_enum(Interaction, data, "interaction"),
            evidence_source=_text(data, "evidence_source", 128, required=True),
            operation=_text(data, "operation"),
            outcome=_text(data, "outcome", 128),
            attribution=_attribution(data.get("attribution")),
            session_id=_identifier(data, "session_id"),
            agent=None if agent is None else AgentIdentity(
                name=_text(agent, "name", 256, required=True),
                source=_text(agent, "source", 64, required=True),
                confidence=_enum(Confidence, agent, "confidence"),
                process_key=_text(agent, "process_key", 128),
            ),
            self_reported_client=_text(data, "self_reported_client", 256),
            details=details,
            inferences=tuple(
                Inference(
                    _text(i, "statement", required=True),
                    _text(i, "basis", required=True),
                    _enum(Confidence, i, "confidence"),
                )
                for i in inferences
            ),
        )


def _plain(value: Any) -> Any:
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def to_plain(value: Any) -> Any:
    """Convert a model dataclass to JSON-ready data."""
    return _plain(dataclasses.asdict(value))


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


def valid_identifier(value: Any) -> bool:
    return isinstance(value, str) and bool(_IDENTIFIER.fullmatch(value))


def _text(data: Any, key: str, limit: int = MAX_TEXT, required: bool = False) -> str:
    if not isinstance(data, dict):
        raise SchemaError("expected an object")
    value = data.get(key, "")
    if not isinstance(value, str):
        raise SchemaError(f"{key} must be text")
    if len(value) > limit:
        raise SchemaError(f"{key} is too long")
    if required and not value:
        raise SchemaError(f"{key} is required")
    return value


def _identifier(data: dict[str, Any], key: str) -> str:
    value = _text(data, key, 128, required=True)
    if not valid_identifier(value):
        raise SchemaError(f"{key} is not a valid identifier")
    return value


def _enum(kind: Any, data: Any, key: str) -> Any:
    value = _text(data, key, 64, required=True)
    try:
        return kind(value)
    except ValueError as exc:
        raise SchemaError(f"{key} has an unknown value") from exc


def _process(data: Any) -> ProcessRef:
    if not isinstance(data, dict):
        raise SchemaError("process must be an object")
    pid, uid = data.get("pid"), data.get("uid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid < 0:
        raise SchemaError("pid must be a non-negative integer")
    if uid is not None and (not isinstance(uid, int) or isinstance(uid, bool)):
        raise SchemaError("uid must be an integer")
    return ProcessRef(
        pid=pid,
        started=_text(data, "started", 64),
        name=_text(data, "name", 256),
        exe=_text(data, "exe"),
        script=_text(data, "script"),
        uid=uid,
    )


def _processes(data: dict[str, Any], key: str) -> tuple[ProcessRef, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise SchemaError(f"{key} must be a short list")
    return tuple(_process(item) for item in value)


def _attribution(data: Any) -> Attribution:
    if not isinstance(data, dict):
        raise SchemaError("attribution must be an object")
    status = _enum(AttributionStatus, data, "status")
    process = data.get("process")
    if (process is not None) != (status is AttributionStatus.ATTRIBUTED):
        raise SchemaError("attribution names a process if and only if it is attributed")
    return Attribution(
        status=status,
        method=_text(data, "method", 128, required=True),
        reason=_text(data, "reason", required=True),
        confidence=_enum(Confidence, data, "confidence"),
        process=None if process is None else _process(process),
        ancestors=_processes(data, "ancestors"),
        candidates=_processes(data, "candidates"),
        remote_address=_text(data, "remote_address", 128),
    )


def _check_json(value: Any, depth: int = 0) -> None:
    if depth > 4:
        raise SchemaError("details are nested too deeply")
    if isinstance(value, dict):
        if len(value) > MAX_ITEMS or any(len(str(k)) > 128 for k in value):
            raise SchemaError("details are too large")
        for item in value.values():
            _check_json(item, depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_ITEMS:
            raise SchemaError("details are too large")
        for item in value:
            _check_json(item, depth + 1)
    elif isinstance(value, str):
        if len(value) > MAX_TEXT:
            raise SchemaError("details contain text that is too long")
    elif not (value is None or isinstance(value, (bool, int, float))):
        raise SchemaError("details contain an unsupported type")
