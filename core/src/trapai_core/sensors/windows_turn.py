"""Lets all TrapAI monitors on one Windows computer take turns.

Windows does not say which file a paused program is waiting for. A monitor finds out by
letting its own program go and seeing who continues. If another monitor lets one go at the
same instant, the two can be confused. So only the monitor whose turn it is lets a program
go, while the programs of the others stay paused.

The turn is a named mutex. Windows passes it on by itself if its owner crashes. It is open
to every user, because monitors of different users can run side by side. So any program can
also hold it and keep TrapAI waiting. That is why waiting has a limit, and why a monitor
that did not get its turn must not name anyone.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from typing import Any

NAME = "Global\\TrapAI-one-monitor-at-a-time"
_USE = 0x00100001  # wait for it and give it back, but not change who may use it
_EVERYONE = f"D:(A;;{_USE:#x};;;WD)"
_OWNED, _OWNER_CRASHED = 0, 0x80

_kernel32: Any = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
_advapi32: Any = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


_kernel32.CreateMutexExW.restype = wintypes.HANDLE
_kernel32.CreateMutexExW.argtypes = [
    ctypes.POINTER(_SecurityAttributes), wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
_kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]


class Turn:
    """Take and give back from the same thread: Windows gives the turn to a thread."""

    def __init__(self) -> None:
        self._handle: int | None = None

    def take(self, timeout: float) -> bool:
        """False if it is not our turn in time, or if another program keeps us out."""
        self._handle = self._handle or self._open()
        if not self._handle:
            return False
        return _kernel32.WaitForSingleObject(
            self._handle, int(timeout * 1000)) in (_OWNED, _OWNER_CRASHED)

    def give_back(self) -> None:
        _kernel32.ReleaseMutex(self._handle)

    def close(self) -> None:
        if self._handle:
            _kernel32.CloseHandle(self._handle)
            self._handle = None

    @staticmethod
    def _open() -> int | None:
        rights = ctypes.c_void_p()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                _EVERYONE, 1, ctypes.byref(rights), None):
            return None
        try:
            attributes = _SecurityAttributes(
                ctypes.sizeof(_SecurityAttributes), rights, False)
            handle = _kernel32.CreateMutexExW(ctypes.byref(attributes), NAME, 0, _USE)
            return int(handle) if handle else None
        finally:
            _kernel32.LocalFree(rights)
