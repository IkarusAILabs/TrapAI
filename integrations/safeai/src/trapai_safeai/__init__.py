"""Read a SafeAI capability manifest (contract v1) as TrapAI agent policies.

SafeAI's manifest is *static* evidence of what an agent's code can do. It is
the closest thing to a declaration, but it can be incomplete or out of date, so
TrapAI treats a mismatch as an inference and never as proof.

SafeAI does not need to be installed: this reads the published JSON contract.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from trapai_core.policy import AgentPolicy

__version__ = "0.1.0"


class ManifestError(ValueError):
    """The document is not a manifest this adapter can use."""


@dataclass(frozen=True)
class ImportResult:
    policies: tuple[AgentPolicy, ...]
    notes: tuple[str, ...]


# Shell or code execution can do all of these, so declaring it declares them all.
_ANYTHING = ("filesystem.read", "filesystem.write", "network.http")
_CATEGORIES: dict[str, tuple[str, ...]] = {
    "externalapis": ("network.http",),
    "network": ("network.http",),
    "browser": ("network.http",),
    "shell": _ANYTHING,
    "codeexecution": _ANYTHING,
    "credentials": ("credentials.use",),
    "secrets": ("credentials.use",),
    "mcp": ("mcp.tool",),
}


def _digest(document: dict[str, Any]) -> str:
    """SafeAI's ``safeai-manifest-v1`` canonical digest."""
    payload = copy.deepcopy(document)
    payload.pop("integrity", None)
    payload.pop("generated_at", None)
    if isinstance(payload.get("scan"), dict):
        for key in ("scan_id", "started_at", "completed_at"):
            payload["scan"].pop(key, None)
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def load_manifest(document: Any) -> ImportResult:
    if not isinstance(document, dict) or document.get("manifest_type") != "safeai.kya":
        raise ManifestError("not a SafeAI manifest")
    contract = document.get("contract")
    version = str(contract.get("version", "")) if isinstance(contract, dict) else "1.0.0"
    if version.split(".")[0] != "1":
        raise ManifestError(f"unsupported SafeAI manifest contract {version!r}")
    integrity = document.get("integrity")
    if isinstance(integrity, dict):
        if integrity.get("canonicalization") != "safeai-manifest-v1":
            raise ManifestError("unsupported manifest integrity format")
        if integrity.get("payload_sha256") != _digest(document):
            raise ManifestError("the manifest was changed after SafeAI created it")
        source = f"SafeAI manifest sha256:{integrity['payload_sha256'][:16]}"
    else:
        source = "SafeAI manifest (no integrity block)"
    agents = document.get("agents")
    if not isinstance(agents, list):
        raise ManifestError("the manifest has no agents list")
    modes = _tool_modes(document.get("tool_surface"))
    notes: list[str] = []
    policies = tuple(_policy(a, modes, source, notes) for a in agents if isinstance(a, dict))
    return ImportResult(policies, tuple(dict.fromkeys(notes)))


def _key(value: Any) -> str:
    return re.sub(r"[^a-z]", "", str(value).lower())


def _items(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _tool_modes(surface: Any) -> dict[tuple[str, str], set[str]]:
    modes: dict[tuple[str, str], set[str]] = {}
    for entry in _items(surface):
        tool = entry.get("tool")
        name = str(tool.get("name", "")) if isinstance(tool, dict) else ""
        for capability in _items(entry.get("capabilities")):
            modes.setdefault((name, _key(capability.get("category"))), set()).add(
                str(capability.get("access_mode", "")))
    return modes


def _policy(
    agent: dict[str, Any], modes: dict[tuple[str, str], set[str]], source: str, notes: list[str]
) -> AgentPolicy:
    name = str(agent.get("name") or agent.get("agent_id") or "unnamed agent")[:256]
    tools = agent.get("tools") if isinstance(agent.get("tools"), list) else []
    granted: set[str] = set()
    for capability in _items(agent.get("capabilities")):
        category = _key(capability.get("category"))
        if category == "filesystem":
            found = set().union(*(modes.get((str(t), category), set()) for t in tools))
            granted.add("filesystem.read")
            if not found or found - {"read", "none"}:
                granted.add("filesystem.write")
            if not found:
                notes.append(f"{name}: file access is declared without read or write detail; "
                             "both are allowed.")
        elif category in _CATEGORIES:
            granted.update(_CATEGORIES[category])
        else:
            notes.append(f"{name}: capability '{capability.get('category')}' has no TrapAI "
                         "equivalent and is not compared.")
    paths = [str(p.get("path", "")) for p in _items(agent.get("source_locations"))]
    scripts = frozenset(
        p.replace("\\", "/").rsplit("/", 1)[-1] for p in paths if p.endswith((".py", ".js", ".ts")))
    if not scripts:
        notes.append(f"{name}: no source file is named, so it cannot be matched to a running "
                     "program automatically.")
    return AgentPolicy(str(agent.get("agent_id") or name)[:128], name, frozenset(granted),
                       source, match_scripts=scripts)
