"""Rules shared by every system: what may be kept from a command line."""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

MAX_ANCESTORS = 16
_INTERPRETER = re.compile(
    r"(python|pythonw|pypy|py|node|nodejs|bun|deno|ruby|perl|bash|dash|sh|zsh|pwsh|powershell)"
    r"[\d.]*")
_SCRIPT_FILE = re.compile(
    r"[^\"<>|*?\n]{1,1024}\.(py|pyw|js|mjs|cjs|ts|rb|pl|sh|ps1)", re.IGNORECASE)
_INLINE = frozenset({"-c", "-e", "--eval", "-"})  # exact: "python -E" is not inline code
_INLINE_ANY_CASE = frozenset({"-command", "-encodedcommand", "-enc"})  # PowerShell


def base_name(path: str) -> str:
    """The last part of a path from any system, whatever system this runs on."""
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def is_interpreter(path: str) -> bool:
    return bool(_INTERPRETER.fullmatch(base_name(path).lower().removesuffix(".exe")))


def script_from(argv: Sequence[str], directory: str | None) -> str:
    """The script an interpreter runs, or "". Never returns any other argument.

    ``directory`` is the program's working folder, or None if it is not known.
    Then a relative path is kept as written, if it is named like a script.
    """
    for index, argument in enumerate(argv[1:], start=1):
        if argument == "-m" and index + 1 < len(argv):
            module = argv[index + 1]
            return f"-m {module}" if re.fullmatch(r"[\w.]{1,128}", module) else ""
        if argument in _INLINE or argument.lower() in _INLINE_ANY_CASE:
            return ""  # inline code can contain anything: do not record it
        if argument and not argument.startswith("-"):
            if directory is not None or os.path.isabs(argument):
                path = os.path.normpath(os.path.join(directory or "", argument))
                return path[:1024] if os.path.isfile(path) else ""
            return argument if _SCRIPT_FILE.fullmatch(argument) else ""
    return ""
