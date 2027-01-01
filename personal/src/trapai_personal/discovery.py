"""Find AI agents and MCP configurations on this computer.

Only names are reported. Arguments, environment values, URLs and headers in MCP
configurations often hold real secrets, so they are never returned or stored.
"""

from __future__ import annotations

import json
import os
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from trapai_core import processes
from trapai_core.identity import DEFAULT_CATALOG

_MAX_CONFIG = 32 << 20


@dataclass(frozen=True)
class RunningAgent:
    name: str
    pid: int
    program: str


@dataclass(frozen=True)
class McpServer:
    client: str
    config: str
    name: str
    kind: str  # local | remote | unknown


def running_agents() -> list[RunningAgent]:
    """Top-most recognised processes of this user. Not available on macOS yet."""
    if not processes.SUPPORTED:
        return []
    found: dict[int, str] = {}
    refs = {}
    for pid in processes.pids():
        ref = processes.inspect(pid)
        if ref is None or not processes.is_mine(ref):
            continue
        refs[pid] = ref
        for signature in DEFAULT_CATALOG:
            if signature.matches(ref):
                found[pid] = signature.name
                break
    return [
        RunningAgent(name, pid, refs[pid].exe) for pid, name in sorted(found.items())
        if not any(found.get(p.pid) == name for p in processes.ancestors(pid))
    ]


def _locations(home: Path) -> list[tuple[str, Path]]:
    if sys.platform == "win32":
        support = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        support = home / "Library" / "Application Support"
    else:
        support = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
    return [
        ("Claude Code", home / ".claude.json"),
        ("Claude Desktop", support / "Claude" / "claude_desktop_config.json"),
        ("Cursor", home / ".cursor" / "mcp.json"),
        ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ("VS Code", support / "Code" / "User" / "mcp.json"),
        ("Gemini CLI", home / ".gemini" / "settings.json"),
        ("OpenAI Codex CLI", home / ".codex" / "config.toml"),
    ]


def mcp_servers(home: Path | None = None) -> tuple[list[McpServer], list[str]]:
    """Return configured servers, and the files that could not be read."""
    found: set[McpServer] = set()
    unreadable: list[str] = []
    for client, path in _locations(home or Path.home()):
        try:
            if path.stat().st_size > _MAX_CONFIG:
                raise ValueError("too large")
            text = path.read_text(encoding="utf-8")
            data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError):
            unreadable.append(str(path))
            continue
        for table in _tables(data):
            for name, entry in table.items():
                found.add(McpServer(client, str(path), str(name)[:128], _kind(entry)))
    return sorted(found, key=lambda s: (s.client, s.name)), unreadable


def _tables(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    tables = [data.get(k) for k in ("mcpServers", "servers", "mcp_servers")]
    projects = data.get("projects")
    if isinstance(projects, dict):
        tables += [p.get("mcpServers") for p in projects.values() if isinstance(p, dict)]
    return [t for t in tables if isinstance(t, dict)]


def _kind(entry: Any) -> str:
    if isinstance(entry, dict):
        if "command" in entry:
            return "local"
        if "url" in entry or "serverUrl" in entry or "httpUrl" in entry:
            return "remote"
    return "unknown"
