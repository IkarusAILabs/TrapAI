"""Closes TrapAI if it freezes, so that it cannot hold up other programs.

Windows pauses a program that opens a decoy until TrapAI lets it go, without any
time limit. A frozen TrapAI cannot do that, so this runs as a separate process.
Closing TrapAI makes Windows release every lock at once.

It can only affect TrapAI: it gets a handle to that one process, never looks for
others, and ends when TrapAI does. It runs on its own, without the rest of TrapAI:

    python -I -S windows_watchdog.py PROCESS_HANDLE HEARTBEAT_EVENT_HANDLE CHECKS
"""

import ctypes
import sys
from ctypes import wintypes

EXIT_FROZEN = 75
_CHECK_MS = 1000


def main(process: int, heartbeat: int, checks: int) -> None:
    kernel32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    missed = 0
    # Counts its own checks and not the time, because while the computer sleeps both
    # programs stand still. Waking up must not look like a freeze.
    while missed < checks:
        if kernel32.WaitForSingleObject(process, _CHECK_MS) != 0x102:  # not a timeout
            return  # TrapAI has ended
        missed = 0 if kernel32.WaitForSingleObject(heartbeat, 0) == 0 else missed + 1
    kernel32.TerminateProcess(process, EXIT_FROZEN)


if __name__ == "__main__":
    main(*map(int, sys.argv[1:4]))
