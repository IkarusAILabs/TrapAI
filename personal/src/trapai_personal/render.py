"""Plain-language alerts. Facts first, then what we think, then what to do."""

from __future__ import annotations

from dataclasses import dataclass

from trapai_core.correlation import Assessment, Level
from trapai_core.decoys import Decoy
from trapai_core.models import (
    AttributionStatus,
    Confidence,
    DecoyType,
    Event,
    Interaction,
    parse_time,
)

_ACTIONS = {
    Interaction.OPENED: "opened",
    Interaction.OPEN_ATTEMPTED: "tried to open",
    Interaction.CONTENT_READ: "read",
    Interaction.MODIFIED: "changed",
    Interaction.DELETED: "deleted",
    Interaction.MOVED: "moved or renamed",
    Interaction.API_CALLED: "contacted",
    Interaction.CREDENTIAL_USED: "used a fake password on",
    Interaction.TOOL_CALLED: "used",
    Interaction.TOOLS_LISTED: "looked at the tools of",
}
_KINDS = {
    DecoyType.DOCUMENT: "a decoy document",
    DecoyType.CANARY_FILE: "a decoy file",
    DecoyType.CREDENTIAL: "a decoy password file",
    DecoyType.DATABASE_RECORDS: "a decoy customer list",
    DecoyType.API_ENDPOINT: "a decoy web service",
    DecoyType.MCP_TOOL: "a decoy AI tool",
}
_CONFIDENCE = {
    Confidence.HIGH: "High",
    Confidence.MEDIUM: "Medium",
    Confidence.LOW: "Low",
    Confidence.NONE: "Not known which program it was",
}


def who(event: Event) -> str:
    process = event.attribution.process
    if process is None:
        if event.attribution.status is AttributionStatus.AMBIGUOUS:
            names = sorted({p.label for p in event.attribution.candidates})
            return f"One of these programs: {', '.join(names)}"
        return "An unknown program"
    if event.agent and event.agent.process_key != process.key:
        return f"{process.label}, started by {event.agent.name}"
    return event.agent.name if event.agent else process.label


def headline(event: Event) -> str:
    subject = who(event)
    if event.agent:
        subject = f"An AI application ({subject})"
    return f"{subject} {_ACTIONS[event.interaction]} {_KINDS[event.decoy_type]}."


def recommendation(event: Event, assessment: Assessment) -> str:
    if assessment.benign_explanation:
        return "Nothing to do."
    if event.interaction is Interaction.CREDENTIAL_USED:
        return ("Stop the program if you do not recognise this, and check what else it had "
                "access to. The password was fake, so nothing real was exposed by it.")
    if event.attribution.process is None:
        return ("Think about what was running at that time. If this keeps happening, TrapAI "
                "may catch the program next time.")
    if assessment.level is Level.HIGH:
        return "Stop the program and review what it was asked to do."
    return ("Did you ask for something that would explain this, such as searching a whole "
            "folder? If yes, you can allow it. If not, review what the program was doing.")


@dataclass(frozen=True)
class Explanation:
    """One alert in plain words. The terminal and the dashboard both show this."""

    headline: str
    facts: tuple[tuple[str, str], ...]
    why: tuple[str, ...]
    thinks: tuple[str, ...]
    keep_in_mind: tuple[str, ...]
    what_to_do: str
    can_allow: bool


def explain(event: Event, assessment: Assessment, decoy: Decoy | None = None) -> Explanation:
    local = parse_time(event.timestamp).astimezone()
    process = event.attribution.process
    facts = [("Program", who(event))]
    if process and process.exe:
        facts.append(("Location", process.exe))
    facts += [
        ("Decoy", decoy.label if decoy else event.resource_id),
        ("Where", event.resource_id),
        ("When", f"{local:%d %b %Y, %H:%M:%S}"),
        ("Importance", assessment.level.value),
        ("Sure who?", f"{_CONFIDENCE[event.confidence]}. {event.attribution.reason}"),
    ]
    if event.self_reported_client:
        facts.append(("It calls itself", f"{event.self_reported_client!r} (not verified)"))
    benign = (assessment.benign_explanation,) if assessment.benign_explanation else ()
    return Explanation(
        headline(event), tuple(facts),
        why=(*benign, *(i.statement for i in assessment.indicators)),
        thinks=tuple(f"{i.statement} Confidence: {i.confidence.value}. Based on: {i.basis}"
                     for i in assessment.inferences),
        keep_in_mind=assessment.limitations,
        what_to_do=recommendation(event, assessment),
        can_allow=bool(process and process.exe and not assessment.benign_explanation))


def alert(event: Event, assessment: Assessment, decoy: Decoy | None = None) -> str:
    it = explain(event, assessment, decoy)
    lines = [it.headline, "", *(f"  {name + ':':12} {text}" for name, text in it.facts)]
    lines += ["", "Why you are seeing this", *(f"  - {text}" for text in it.why)]
    if it.thinks:
        lines += ["", "What TrapAI thinks (not proven)", *(f"  - {text}" for text in it.thinks)]
    lines += ["", "Keep in mind", *(f"  - {text}" for text in it.keep_in_mind)]
    lines += ["", "What to do", f"  {it.what_to_do}", f"  Details: trapai show {event.event_id}"]
    if it.can_allow:
        lines.append(f"  Allow:   trapai allow {event.event_id}")
    return "\n".join(lines)


def clean(text: str) -> str:
    """Process and file names are untrusted: strip terminal control characters."""
    return "".join(c if c == "\n" or c.isprintable() else "\ufffd" for c in text)
