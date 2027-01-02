"""Read-only process inspection, with one implementation per system.

Collected: pid, start time, process name, executable path, and, for script
interpreters, the path of the script. Command lines and environments are never
stored, because agent command lines can contain prompts and secrets.

Every implementation offers the same functions. Where ``SUPPORTED`` is false
they find nothing, and callers report the program as not known.
"""

from __future__ import annotations

import sys

if sys.platform.startswith("linux"):
    from .linux import (
        SUPPORTED,
        ancestors,
        inspect,
        is_mine,
        pids,
        socket_is_mine,
        socket_owners,
    )
elif sys.platform == "win32":
    from .windows import (
        SUPPORTED,
        ancestors,
        inspect,
        is_mine,
        pids,
        socket_is_mine,
        socket_owners,
    )
else:
    from .unsupported import (
        SUPPORTED,
        ancestors,
        inspect,
        is_mine,
        pids,
        socket_is_mine,
        socket_owners,
    )

__all__ = ["SUPPORTED", "ancestors", "inspect", "is_mine", "pids", "socket_is_mine",
           "socket_owners"]
