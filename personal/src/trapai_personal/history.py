"""Reading recorded alerts back, for the terminal and the dashboard."""

from __future__ import annotations

from typing import Any

from trapai_core.correlation import Assessment, Indicator, Level
from trapai_core.evidence import EvidenceStore
from trapai_core.models import Confidence, Event, Inference
from trapai_core.policy import PolicyContext, PolicyResult


def recent(store: EvidenceStore, limit: int) -> list[tuple[Event, str]]:
    """The newest events with their level. Skips those whose content was deleted."""
    # An event and its assessment are stored together, so the newest of both belong together.
    levels = {r.payload["event_id"]: str(r.payload["level"])
              for r in store.records("assessment", limit=limit) if r.payload}
    return [(Event.from_dict(r.payload), levels.get(r.record_id, "?"))
            for r in store.records("event", limit=limit) if r.payload]


def find(store: EvidenceStore, event_id: str) -> tuple[Event, Assessment] | None:
    record = store.get(event_id)
    if record is None or record.kind != "event" or record.payload is None:
        return None
    for item in store.records("assessment"):
        if item.payload and item.payload["event_id"] == event_id:
            return Event.from_dict(record.payload), _assessment(item.payload)
    return None


def _assessment(data: dict[str, Any]) -> Assessment:
    return Assessment(**{
        **data,
        "level": Level(data["level"]),
        "indicators": tuple(Indicator(**i) for i in data["indicators"]),
        "policy": PolicyContext(**{**data["policy"],
                                   "result": PolicyResult(data["policy"]["result"])}),
        "inferences": tuple(
            Inference(i["statement"], i["basis"], Confidence(i["confidence"]))
            for i in data["inferences"]),
        "limitations": tuple(data["limitations"]),
    })
