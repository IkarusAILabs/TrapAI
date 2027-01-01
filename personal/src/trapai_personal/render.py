"""Plain-language alerts. Facts first, then what we think, then what to do."""

from __future__ import annotations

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


def alert(event: Event, assessment: Assessment, decoy: Decoy | None = None) -> str:
    local = parse_time(event.timestamp).astimezone()
    process = event.attribution.process
    lines = [
        headline(event),
        "",
        f"  Program:     {who(event)}",
    ]
    if process and process.exe:
        lines.append(f"  Location:    {process.exe}")
    lines += [
        f"  Decoy:       {decoy.label if decoy else event.resource_id}",
        f"  Where:       {event.resource_id}",
        f"  When:        {local:%d %b %Y, %H:%M:%S}",
        f"  Importance:  {assessment.level.value}",
        f"  Sure who?    {_CONFIDENCE[event.confidence]}. {event.attribution.reason}",
    ]
    if event.self_reported_client:
        lines.append(f"  It calls itself: {event.self_reported_client!r} (not verified)")
    lines += ["", "Why you are seeing this"]
    if assessment.benign_explanation:
        lines.append(f"  - {assessment.benign_explanation}")
    lines += [f"  - {i.statement}" for i in assessment.indicators]
    if assessment.inferences:
        lines += ["", "What TrapAI thinks (not proven)"]
        lines += [f"  - {i.statement} Confidence: {i.confidence.value}. Based on: {i.basis}"
                  for i in assessment.inferences]
    lines += ["", "Keep in mind"]
    lines += [f"  - {text}" for text in assessment.limitations]
    lines += ["", "What to do", f"  {recommendation(event, assessment)}",
              f"  Details: trapai show {event.event_id}",]
    if process and process.exe and not assessment.benign_explanation:
        lines.append(f"  Allow:   trapai allow {event.event_id}")
    return "\n".join(lines)


def clean(text: str) -> str:
    """Process and file names are untrusted: strip terminal control characters."""
    return "".join(c if c == "\n" or c.isprintable() else "\ufffd" for c in text)
