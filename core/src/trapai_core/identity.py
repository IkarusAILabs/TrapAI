"""Recognise AI agents from process ancestry.

Names are claims, not proof: any program can call itself ``claude``. A match is
therefore an inference with at most medium confidence.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import AgentIdentity, Attribution, Confidence, ProcessRef


@dataclass(frozen=True)
class AgentSignature:
    name: str
    process_names: frozenset[str] = frozenset()
    script_fragments: tuple[str, ...] = ()

    def matches(self, process: ProcessRef) -> bool:
        names = {process.name.lower(), _base(process.exe).removesuffix(".exe")}
        if names & self.process_names:
            return True
        script = process.script.replace("\\", "/").lower()
        return any(fragment in script for fragment in self.script_fragments)


def _base(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _sig(name: str, names: str, *fragments: str) -> AgentSignature:
    return AgentSignature(name, frozenset(names.split()), fragments)


# Conservative: only distinctive names. Generic ones ("agent", "code") are left out.
DEFAULT_CATALOG: tuple[AgentSignature, ...] = (
    _sig("Claude Code", "claude", "@anthropic-ai/claude-code"),
    _sig("Claude Desktop", "claude-desktop"),
    _sig("OpenAI Codex CLI", "codex", "@openai/codex"),
    _sig("Gemini CLI", "gemini", "@google/gemini-cli"),
    _sig("Cursor", "cursor cursor-agent"),
    _sig("Windsurf", "windsurf"),
    _sig("Aider", "aider", "/bin/aider", "-m aider"),
    _sig("OpenCode", "opencode", "/opencode-ai/"),
    _sig("Goose", "goosed"),
)


def find_agent(
    attribution: Attribution, catalog: tuple[AgentSignature, ...] = DEFAULT_CATALOG
) -> AgentIdentity | None:
    """Return the nearest recognised agent: the process itself, then its parents."""
    if attribution.process is None:
        return None
    for process in (attribution.process, *attribution.ancestors):
        for signature in catalog:
            if signature.matches(process):
                return AgentIdentity(
                    signature.name, "process-name", Confidence.MEDIUM, process.key
                )
    return None
