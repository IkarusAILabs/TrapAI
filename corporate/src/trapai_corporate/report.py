"""Investigation report: observed, inferred and concluded, kept apart."""

from __future__ import annotations

import re
from typing import Any

from trapai_core.evidence import EvidenceStore


def _safe(value: Any) -> str:
    """Names and paths are attacker-controlled: neutralise Markdown and HTML."""
    text = "".join(c if c.isprintable() else "\ufffd" for c in str(value))
    return re.sub(r"([\\`*_{}\[\]<>()#|!~])", r"\\\1", text)


def _process(process: dict[str, Any]) -> str:
    extra = f", script {_safe(process['script'])}" if process["script"] else ""
    return f"{_safe(process['name'])} (pid {process['pid']}, {_safe(process['exe'])}{extra})"


def session_report(store: EvidenceStore, session_id: str) -> str | None:
    events = [r.payload for r in reversed(store.records("event"))
              if r.payload and r.payload["session_id"] == session_id]
    if not events:
        return None
    events.sort(key=lambda e: e["timestamp"])
    ids = {e["event_id"] for e in events}

    def linked(kind: str) -> list[dict[str, Any]]:
        return [r.payload for r in reversed(store.records(kind))
                if r.payload and r.payload["event_id"] in ids]

    assessments, conclusions = linked("assessment"), linked("annotation")
    top = max(assessments, key=lambda a: a["score"], default=None)
    check = store.verify()
    lines = [
        f"# Investigation report: {session_id}", "",
        f"- Events: {len(events)}, from {events[0]['timestamp']} to {events[-1]['timestamp']}",
        f"- Environment: {_safe(events[0]['environment_id'])}",
        f"- Highest level: {top['level']} (score {top['score']})" if top else "- Not assessed",
        f"- Evidence chain: {'intact' if check.ok else 'DAMAGED: ' + '; '.join(check.problems)}",
        "", "## 1. Observed facts", "",
        "What the sensor or decoy recorded.", "",
    ]
    for event in events:
        who = event["attribution"]
        actor = (_process(who["process"]) if who["process"]
                 else _safe(who["remote_address"] or "not identified"))
        lines += [
            f"- **{event['timestamp']}** {event['interaction']} "
            f"{_safe(event['resource_id'])} ({event['decoy_type']}), {_safe(event['outcome'])}",
            f"  - Who: {actor}",
            f"  - How we know: {_safe(who['reason'])} Method {_safe(who['method'])}, "
            f"confidence {who['confidence']}.",
            f"  - Source: {_safe(event['evidence_source'])}, record {event['event_id']}",
        ]
        if who["ancestors"]:
            chain = " < ".join(_safe(p["name"]) for p in who["ancestors"])
            lines.append(f"  - Started by: {chain}")
        if event["self_reported_client"]:
            lines.append(f"  - The client called itself {_safe(event['self_reported_client'])} "
                         "(not verified)")
    lines += ["", "## 2. Inferences", "", "What TrapAI concludes from the facts. Not proof.", ""]
    seen: set[str] = set()
    for assessment in assessments:
        for item in assessment["inferences"]:
            line = (f"- {_safe(item['statement'])} Confidence: {item['confidence']}. "
                    f"Basis: {_safe(item['basis'])}")
            if line not in seen:
                seen.add(line)
                lines.append(line)
    if not seen:
        lines.append("- None.")
    lines += ["", "## 3. Declared authority", ""]
    policies = {(a["policy"]["result"], a["policy"]["reason"], a["policy"]["source"])
                for a in assessments}
    lines += [f"- {result}: {_safe(reason)}" + (f" Source: {_safe(source)}." if source else "")
              for result, reason, source in sorted(policies)]
    lines += ["", "## 4. Why it was scored this way", "",
              "Weights are fixed starting values, not calibrated probabilities.", ""]
    if top:
        lines += [f"- {i['code']} (+{i['weight']}): {_safe(i['statement'])}"
                  for i in top["indicators"]]
    lines += ["", "## 5. Analyst conclusions", ""]
    lines += [f"- {_safe(c['author'])}: {_safe(c['conclusion'])}" for c in conclusions] or [
        "- None recorded."]
    lines += ["", "## 6. Limitations", ""]
    lines += [f"- {_safe(t)}" for t in dict.fromkeys(
        t for a in assessments for t in a["limitations"])]
    lines += ["", "## 7. Recommended response", "",
              "TrapAI recommends and does not act. Containment needs a person's decision.", ""]
    if top and top["level"] == "high":
        lines += ["- Pause the agent and revoke the credentials it holds.",
                  "- If HaltAI is prepared for this environment, consider its containment "
                  "procedure.",
                  "- Review what the agent was asked to do and what else it accessed."]
    elif top and top["benign_explanation"]:
        lines.append(f"- None: {_safe(top['benign_explanation'])}")
    else:
        lines += ["- Ask the agent's owner whether this access was expected.",
                  "- Check the agent's declared capabilities for completeness."]
    return "\n".join(lines) + "\n"
