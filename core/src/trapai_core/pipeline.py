"""Turn observations into events, and events into stored, assessed evidence.

Both editions use these two classes unchanged. Personal runs them in one
process; Corporate builds events on a sensor node and assesses them centrally.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import UTC, timedelta

from .correlation import WINDOW, Assessment, Correlator
from .evidence import EvidenceStore
from .identity import DEFAULT_CATALOG, AgentSignature, find_agent
from .models import (
    Confidence,
    Edition,
    Event,
    Inference,
    Observation,
    new_id,
    parse_time,
    to_plain,
)
from .policy import PolicyEngine


class EventFactory:
    def __init__(
        self, edition: Edition, environment_id: str,
        catalog: tuple[AgentSignature, ...] = DEFAULT_CATALOG,
    ) -> None:
        self.edition = edition
        self.environment_id = environment_id
        self.catalog = catalog

    def build(self, observation: Observation) -> Event:
        attribution = observation.attribution
        agent = find_agent(attribution, self.catalog)
        inferences = ()
        if agent and attribution.process:
            direct = agent.process_key == attribution.process.key
            inferences = (Inference(
                f"{agent.name} did this." if direct
                else f"{attribution.process.label} was started by {agent.name}.",
                "Process name." if direct else "Process ancestry and the parent's name.",
                Confidence.MEDIUM,
            ),)
        # A session is the agent if one is known, else the process, else the remote peer.
        if agent:
            root = f"process:{agent.process_key}"
        elif attribution.process:
            root = f"process:{attribution.process.key}"
        elif attribution.remote_address:
            root = f"remote:{attribution.remote_address}"
        else:
            root = f"unknown:{new_id('x')}"  # never merge unknown actors
        session = hashlib.sha256(f"{self.environment_id}|{root}".encode()).hexdigest()[:24]
        return Event(
            event_id=new_id("event"),
            timestamp=observation.timestamp,
            edition=self.edition,
            environment_id=self.environment_id,
            decoy_id=observation.decoy_id,
            decoy_type=observation.decoy_type,
            resource_id=observation.resource_id,
            interaction=observation.interaction,
            evidence_source=observation.evidence_source,
            operation=observation.operation,
            outcome=observation.outcome,
            attribution=attribution,
            session_id=f"session-{session}",
            agent=agent,
            self_reported_client=observation.self_reported_client[:256],
            details=observation.details,
            inferences=inferences,
        )


Sink = Callable[[Event, Assessment], None]


class Analyst:
    """Assess an event against policy and history, store both, then notify."""

    def __init__(
        self, store: EvidenceStore, policy: PolicyEngine | None = None,
        correlator: Correlator | None = None, sinks: tuple[Sink, ...] = (),
    ) -> None:
        self.store = store
        self.policy = policy or PolicyEngine()
        self.correlator = correlator or Correlator()
        self.sinks = sinks

    def process(self, event: Event) -> Assessment | None:
        """Return the assessment, or None if this event was already stored."""
        assessment = self.correlator.assess(event, self.history(event), self.policy.evaluate(event))
        stored = self.store.append_all([
            ("event", event.to_dict(), event.event_id),
            ("assessment", to_plain(assessment), assessment.assessment_id),
        ])
        if not stored:
            return None
        for sink in self.sinks:
            sink(event, assessment)
        return assessment

    def history(self, event: Event) -> list[Event]:
        # Stored times can lag event times, so read a wider range and let the
        # correlator apply the exact window to event times.
        since = (parse_time(event.timestamp).astimezone(UTC) - WINDOW - timedelta(minutes=1))
        stamp = since.isoformat(timespec="milliseconds")[:23] + "Z"
        return [
            Event.from_dict(r.payload)
            for r in self.store.records("event", since=stamp, limit=2000) if r.payload
        ]


__all__ = ["Analyst", "EventFactory", "Sink"]
