"""Declared authority, compared with what was observed.

Core knows nothing about SafeAI. An adapter turns a SafeAI manifest into
:class:`AgentPolicy` objects; users and administrators can write them by hand.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from enum import StrEnum

from .models import Event, Interaction, ProcessRef
from .processes.common import base_name


class PolicyResult(StrEnum):
    WITHIN_DECLARED = "within_declared"
    OUTSIDE_DECLARED = "outside_declared"
    NO_DECLARATION = "no_declaration"


# Core capability vocabulary. ``mcp.tool`` may be narrowed to ``mcp.tool:<name>``.
CAPABILITIES = frozenset(
    {"filesystem.read", "filesystem.write", "network.http", "credentials.use", "mcp.tool"}
)

_REQUIRED = {
    Interaction.OPENED: "filesystem.read",
    Interaction.OPEN_ATTEMPTED: "filesystem.read",
    Interaction.CONTENT_READ: "filesystem.read",
    Interaction.MODIFIED: "filesystem.write",
    Interaction.DELETED: "filesystem.write",
    Interaction.MOVED: "filesystem.write",
    Interaction.API_CALLED: "network.http",
    Interaction.CREDENTIAL_USED: "credentials.use",
    Interaction.TOOLS_LISTED: "mcp.tool",
    Interaction.TOOL_CALLED: "mcp.tool",
}


@dataclass(frozen=True)
class AgentPolicy:
    """What one agent is declared to do, and how to recognise that agent."""

    agent_id: str
    name: str
    capabilities: frozenset[str]
    source: str
    match_names: frozenset[str] = frozenset()  # agent or process names
    match_scripts: frozenset[str] = frozenset()  # script file names

    def __post_init__(self) -> None:
        for capability in self.capabilities:
            if capability.split(":", 1)[0] not in CAPABILITIES:
                raise ValueError(f"unknown capability: {capability}")

    def matches(self, event: Event) -> bool:
        if event.agent and event.agent.name in self.match_names:
            return True
        attribution = event.attribution
        if attribution.process is None:
            return False
        return any(
            process.name in self.match_names
            or (process.script and base_name(process.script) in self.match_scripts)
            for process in (attribution.process, *attribution.ancestors)
        )


@dataclass(frozen=True)
class PolicyContext:
    result: PolicyResult
    required_capability: str
    reason: str
    agent_id: str = ""
    source: str = ""


class PolicyEngine:
    def __init__(self, policies: tuple[AgentPolicy, ...] = ()) -> None:
        self.policies = policies

    def evaluate(self, event: Event) -> PolicyContext:
        required = _REQUIRED[event.interaction]
        matched = [p for p in self.policies if p.matches(event)]
        if not matched:
            return PolicyContext(
                PolicyResult.NO_DECLARATION, required,
                "No declared capabilities are available for whoever did this.",
            )
        # Several declarations can match: only call it outside if none covers it.
        tool = str(event.details.get("tool", ""))
        for policy in matched:
            if required in policy.capabilities or (
                required == "mcp.tool" and f"mcp.tool:{tool}" in policy.capabilities
            ):
                return PolicyContext(
                    PolicyResult.WITHIN_DECLARED, required,
                    f"{policy.name} declares {required}. That permits this kind of "
                    "operation in general; it does not say this resource was expected.",
                    policy.agent_id, policy.source,
                )
        policy = matched[0]
        return PolicyContext(
            PolicyResult.OUTSIDE_DECLARED, required,
            f"{policy.name} does not declare {required}.", policy.agent_id, policy.source,
        )


@dataclass(frozen=True)
class BenignTool:
    """Software that legitimately opens every file, such as a virus scanner."""

    name: str
    executables: frozenset[str]


DEFAULT_BENIGN: tuple[BenignTool, ...] = (
    BenignTool("ClamAV antivirus",
               frozenset({"/usr/bin/clamscan", "/usr/bin/clamdscan", "/usr/sbin/clamd"})),
    BenignTool("GNOME file indexer", frozenset({
        "/usr/libexec/localsearch-extractor-3", "/usr/libexec/localsearch-3",
        "/usr/libexec/tracker-extract-3", "/usr/libexec/tracker-miner-fs-3"})),
    BenignTool("KDE file indexer", frozenset({
        "/usr/bin/baloo_file", "/usr/bin/baloo_file_extractor",
        "/usr/libexec/kf6/baloo_file", "/usr/libexec/kf6/baloo_file_extractor"})),
    BenignTool("Deja Dup / duplicity backup", frozenset({"/usr/bin/deja-dup"})),
    BenignTool("Borg backup", frozenset({"/usr/bin/borg"})),
    BenignTool("restic backup", frozenset({"/usr/bin/restic"})),
)


def system_owned(path: str) -> bool:
    """True if only root could have put this executable there. POSIX only."""
    if os.name != "posix":
        return False  # ownership says nothing here, so trust nothing
    try:
        for item in (path, os.path.dirname(path)):
            info = os.stat(item)
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
                return False
    except OSError:
        return False
    return True


class BenignTools:
    """Match by full executable path and ownership, never by name alone."""

    def __init__(self, tools: tuple[BenignTool, ...] = DEFAULT_BENIGN, trusted=system_owned):
        self._tools = tools
        self._trusted = trusted

    def match(self, process: ProcessRef | None) -> BenignTool | None:
        if process is None or not process.exe:
            return None
        for tool in self._tools:
            if process.exe in tool.executables and self._trusted(process.exe):
                return tool
        return None
