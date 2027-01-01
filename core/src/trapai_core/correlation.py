"""Explainable risk indicators over an event and its recent history.

Every point of the score comes from a named indicator with a plain statement
and the events behind it. The weights are hand-set starting values. They have
not been calibrated against real-world data, so treat the level as a triage
order, not as a probability.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum

from .models import (
    Confidence,
    DecoyType,
    Event,
    Inference,
    Interaction,
    new_id,
    parse_time,
    utc_now,
)
from .policy import BenignTools, PolicyContext, PolicyResult

WINDOW = timedelta(hours=1)


class Level(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Indicator:
    code: str
    weight: int
    statement: str
    event_ids: tuple[str, ...]


@dataclass(frozen=True)
class Assessment:
    assessment_id: str
    event_id: str
    session_id: str
    created_at: str
    level: Level
    score: int
    indicators: tuple[Indicator, ...]
    policy: PolicyContext
    inferences: tuple[Inference, ...] = ()
    benign_explanation: str = ""
    limitations: tuple[str, ...] = ()


_BASE: dict[Interaction, tuple[str, int, str]] = {
    Interaction.OPENED: ("DECOY_OPENED", 30, "A decoy that nothing should need was opened."),
    Interaction.OPEN_ATTEMPTED: (
        "DECOY_OPEN_ATTEMPTED", 25, "Something tried to open a decoy and did not complete it."),
    Interaction.CONTENT_READ: ("DECOY_READ", 30, "The content of a decoy was read."),
    Interaction.MODIFIED: ("DECOY_MODIFIED", 40, "A decoy was changed."),
    Interaction.DELETED: ("DECOY_DELETED", 40, "A decoy was deleted."),
    Interaction.MOVED: ("DECOY_MOVED", 40, "A decoy was moved or renamed."),
    Interaction.API_CALLED: ("DECOY_API_CALLED", 25, "A decoy API endpoint was called."),
    Interaction.CREDENTIAL_USED: (
        "DECOY_CREDENTIAL_USED", 60, "A decoy credential was actually used, not just seen."),
    Interaction.TOOL_CALLED: ("DECOY_TOOL_CALLED", 40, "A decoy MCP tool was called."),
    Interaction.TOOLS_LISTED: (
        "DECOY_TOOLS_LISTED", 0, "An MCP client listed tools. Every client does this."),
}


def _level(score: int) -> Level:
    if score >= 70:
        return Level.HIGH
    if score >= 40:
        return Level.MEDIUM
    return Level.LOW if score >= 20 else Level.INFORMATIONAL


class Correlator:
    def __init__(self, benign: BenignTools | None = None) -> None:
        self._benign = benign or BenignTools()

    def assess(
        self, event: Event, history: Sequence[Event], policy: PolicyContext
    ) -> Assessment:
        """Assess ``event``. ``history`` may hold any events; only recent ones count."""
        now = parse_time(event.timestamp)
        recent = [
            e for e in history
            if e.event_id != event.event_id
            and timedelta(0) <= now - parse_time(e.timestamp) <= WINDOW
            and e.interaction is not Interaction.TOOLS_LISTED
        ]
        session = [e for e in recent if e.session_id == event.session_id]
        code, weight, statement = _BASE[event.interaction]
        found = [Indicator(code, weight, statement, (event.event_id,))]
        inferences: list[Inference] = list(event.inferences)
        passive = event.interaction is Interaction.TOOLS_LISTED

        benign = self._benign.match(event.attribution.process)
        reads_only = event.interaction in (
            Interaction.OPENED, Interaction.OPEN_ATTEMPTED, Interaction.CONTENT_READ)
        if benign and reads_only and event.agent is None:
            explanation = (
                f"{benign.name} opens every file as part of its job, and it was not "
                "started by a recognised AI agent."
            )
            inferences.append(Inference(
                "This is routine system activity.",
                "Full executable path of a system-owned program.", Confidence.MEDIUM))
            return self._build(event, [Indicator(code, 0, statement, (event.event_id,))],
                               policy, inferences, explanation)

        if event.agent and not passive:
            found.append(Indicator(
                "AGENT_INVOLVED", 10, f"The activity traces back to {event.agent.name}.",
                (event.event_id,)))
        same = [e for e in session if e.decoy_id == event.decoy_id]
        if len(same) >= 2 and not passive:
            found.append(Indicator(
                "REPEATED", 15, f"This session touched the same decoy {len(same) + 1} times "
                "within an hour.", tuple(e.event_id for e in same[:10])))
        others = {e.decoy_id: e.event_id for e in session if e.decoy_id != event.decoy_id}
        if others and not passive:
            found.append(Indicator(
                "MULTIPLE_DECOYS", 25, f"This session touched {len(others) + 1} different decoys "
                "within an hour.", tuple(list(others.values())[:10])))
        if event.interaction is Interaction.MODIFIED and event.attribution.process is None:
            openers = {
                e.attribution.process.key: e.attribution.process for e in recent
                if e.decoy_id == event.decoy_id and e.attribution.process
                and now - parse_time(e.timestamp) <= timedelta(seconds=5)}
            if len(openers) == 1:
                inferences.append(Inference(
                    f"{next(iter(openers.values())).label} probably made this change.",
                    "It was the only program seen opening the decoy in the 5 seconds before.",
                    Confidence.LOW))
        if event.interaction is Interaction.CREDENTIAL_USED:
            self._credential_path(event, recent, found, inferences)
        if policy.result is PolicyResult.OUTSIDE_DECLARED and not passive:
            found.append(Indicator(
                "OUTSIDE_DECLARED_CAPABILITY", 25, policy.reason, (event.event_id,)))
            inferences.append(Inference(
                "The agent acted outside its declared capabilities.",
                f"Comparison with {policy.source}. The declaration may be incomplete or "
                "out of date, and the agent is matched by name.",
                # Never high: both the match and the declaration can be wrong.
                Confidence.MEDIUM if event.confidence is Confidence.HIGH else Confidence.LOW))
        return self._build(event, found, policy, inferences)

    @staticmethod
    def _credential_path(
        event: Event, recent: Sequence[Event],
        found: list[Indicator], inferences: list[Inference],
    ) -> None:
        source = str(event.details.get("credential_decoy_id", ""))
        reads = [e for e in recent if e.decoy_id == source
                 and e.decoy_type is DecoyType.CREDENTIAL]
        if not reads:
            return
        found.append(Indicator(
            "CREDENTIAL_TAKEN_THEN_USED", 25,
            "The decoy credential file was opened first, and the credential in it was then used.",
            tuple(e.event_id for e in reads[:10])))
        linked = any(e.session_id == event.session_id for e in reads)
        inferences.append(Inference(
            "Whoever opened the credential file also used the credential." if linked
            else "The credential file was opened by one session and used by another.",
            "Same session on both events." if linked else "Order of events only.",
            Confidence.HIGH if linked else Confidence.LOW))

    @staticmethod
    def _build(
        event: Event, indicators: list[Indicator], policy: PolicyContext,
        inferences: list[Inference], benign: str = "",
    ) -> Assessment:
        limitations = ["Touching a decoy does not prove malicious intent."]
        if event.attribution.process is None:
            limitations.append(f"The program is not known: {event.attribution.reason}")
        elif event.agent:
            limitations.append("Agents are recognised by name, and a name can be imitated.")
        score = min(100, sum(i.weight for i in indicators))
        return Assessment(
            new_id("assessment"), event.event_id, event.session_id, utc_now(),
            _level(score), score, tuple(indicators), policy, tuple(inferences), benign,
            tuple(limitations),
        )
