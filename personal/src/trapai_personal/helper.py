"""Starts the watchdog that a sensor asks for. Core itself cannot start programs."""

from __future__ import annotations

import subprocess
from typing import Any


def start_helper(command: list[str], handles: list[int]) -> Any:
    """Windows only. The helper gets these handles and nothing else from this process."""
    info = subprocess.STARTUPINFO(  # type: ignore[attr-defined]
        lpAttributeList={"handle_list": handles})
    return subprocess.Popen(
        command, startupinfo=info, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        # Its own hidden console, so Ctrl+C in TrapAI's window does not stop it first.
        creationflags=subprocess.CREATE_NO_WINDOW)  # type: ignore[attr-defined]
