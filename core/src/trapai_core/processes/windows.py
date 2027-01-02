"""Process inspection through Windows system calls. No administrator rights needed.

``NtQuerySystemInformation`` lists every process and thread, including those of
other users, which is why even their names can be reported.
"""

from __future__ import annotations

import ctypes
import os
import struct
import sys
import threading
from collections.abc import Iterator
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, NamedTuple

from ..models import ProcessRef
from .common import MAX_ANCESTORS, is_interpreter, script_from

SUPPORTED = sys.maxsize > 2**32  # the structures below are the 64-bit ones

_dll: Any = ctypes.WinDLL  # type: ignore[attr-defined]
_kernel32 = _dll("kernel32", use_last_error=True)
_ntdll = _dll("ntdll")
_shell32 = _dll("shell32")
_iphlpapi = _dll("iphlpapi")

_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
_ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p]
_shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
_shell32.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]

_LENGTH_MISMATCH = 0xC0000004
_QUERY_LIMITED = 0x1000
_WAITING, _EXECUTIVE = 5, 0


class ThreadState(NamedTuple):  # thousands are made for each snapshot, so keep it light
    state: int  # 5 is waiting
    reason: int  # 0 is Executive: waiting inside the kernel
    switches: int

    @property
    def waits_in_kernel(self) -> bool:
        return self.state == _WAITING and self.reason == _EXECUTIVE


@dataclass(frozen=True)
class Entry:
    pid: int
    parent: int
    created: int
    name: str
    threads: dict[int, ThreadState]


_THREAD = struct.Struct("<48xQ8xIII4x")  # thread, context switches, state, reason


_memory = threading.local()


def _query() -> bytes:
    """Every program and thread, as Windows writes it down."""
    while True:
        # Kept between calls: a fresh megabyte each time would take longer than the call.
        buffer = getattr(_memory, "buffer", None) or ctypes.create_string_buffer(1 << 20)
        _memory.buffer = buffer
        needed = ctypes.c_ulong()
        status = _ntdll.NtQuerySystemInformation(
            5, buffer, len(buffer), ctypes.byref(needed)) & 0xFFFFFFFF
        if not status:
            return ctypes.string_at(buffer, needed.value or len(buffer))
        if status != _LENGTH_MISMATCH:
            raise OSError(f"cannot list processes (status {status:#x})")
        _memory.buffer = ctypes.create_string_buffer(
            max(len(buffer) * 2, needed.value + 65536))


def paused_threads() -> set[tuple[int, int]]:
    """Threads waiting inside the kernel, with their context switches. A quick look."""
    raw, offset, found = _query(), 0, set()
    while True:
        following, count = struct.unpack_from("<II", raw, offset)
        begin = offset + 256
        found |= {(tid, switches) for tid, switches, state, reason
                  in _THREAD.iter_unpack(raw[begin:begin + _THREAD.size * count])
                  if state == _WAITING and reason == _EXECUTIVE}
        if not following:
            return found
        offset += following


def paused_in(seen: dict[int, Entry]) -> set[tuple[int, int]]:
    """The same as ``paused_threads``, from a snapshot."""
    return {(tid, thread.switches) for entry in seen.values()
            for tid, thread in entry.threads.items() if thread.waits_in_kernel}


def snapshot() -> dict[int, Entry]:
    raw, offset, found = _query(), 0, {}
    while True:
        following, count = struct.unpack_from("<II", raw, offset)
        created, = struct.unpack_from("<q", raw, offset + 32)
        length, = struct.unpack_from("<H", raw, offset + 56)
        pointer, = struct.unpack_from("<Q", raw, offset + 64)
        pid, parent = struct.unpack_from("<QQ", raw, offset + 80)
        name = ctypes.wstring_at(pointer, length // 2) if pointer else ""
        begin = offset + 256
        threads = {
            tid: ThreadState(state, reason, switches) for tid, switches, state, reason
            in _THREAD.iter_unpack(raw[begin:begin + _THREAD.size * count])}
        found[pid] = Entry(pid, parent, created, name, threads)
        if not following:
            return found
        offset += following


def _details(pid: int) -> tuple[str, str]:
    """Executable path and script. Empty where Windows does not allow it."""
    handle = _kernel32.OpenProcess(_QUERY_LIMITED, False, pid)
    if not handle:
        return "", ""
    try:
        text, size = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
        exe = text.value if _kernel32.QueryFullProcessImageNameW(
            handle, 0, text, ctypes.byref(size)) else ""
        return exe, _script(handle) if is_interpreter(exe) else ""
    finally:
        _kernel32.CloseHandle(handle)


def _script(handle: int) -> str:
    buffer = ctypes.create_string_buffer(65536 + 64)
    if _ntdll.NtQueryInformationProcess(handle, 60, buffer, len(buffer), None):
        return ""
    length, = struct.unpack_from("<H", buffer.raw)
    pointer, = struct.unpack_from("<Q", buffer.raw, 8)
    if not pointer or not length:
        return ""
    count = ctypes.c_int()
    argv = _shell32.CommandLineToArgvW(
        ctypes.wstring_at(pointer, length // 2), ctypes.byref(count))
    if not argv:
        return ""
    try:
        return script_from([argv[i] for i in range(count.value)], None)
    finally:
        _kernel32.LocalFree(argv)


def describe(entry: Entry) -> ProcessRef:
    exe, script = _details(entry.pid)
    name = entry.name[:-4] if entry.name.lower().endswith(".exe") else entry.name
    return ProcessRef(entry.pid, str(entry.created), name[:256], exe[:4096], script)


def parents(entry: Entry, processes: dict[int, Entry]) -> tuple[ProcessRef, ...]:
    found: list[ProcessRef] = []
    while len(found) < MAX_ANCESTORS:
        parent = processes.get(entry.parent)
        # Windows keeps the number of a parent that has exited, and can give that
        # number to a new program. A real parent is older than its child.
        if parent is None or parent.pid <= 4 or parent.created > entry.created:
            break
        found.append(describe(parent))
        entry = parent
    return tuple(found)


def pids() -> Iterator[int]:
    return iter([pid for pid in snapshot() if pid > 4])


def inspect(pid: int) -> ProcessRef | None:
    entry = snapshot().get(pid)
    return describe(entry) if entry else None


def ancestors(pid: int) -> tuple[ProcessRef, ...]:
    processes = snapshot()
    return parents(processes[pid], processes) if pid in processes else ()


def _session(pid: int) -> int | None:
    value = wintypes.DWORD()
    return value.value if _kernel32.ProcessIdToSessionId(pid, ctypes.byref(value)) else None


def is_mine(process: ProcessRef) -> bool:
    """Same sign-in session, which leaves out services and other users."""
    return _session(process.pid) == _session(os.getpid())


def _port(value: int) -> int:
    return ((value & 0xFF) << 8) | ((value >> 8) & 0xFF)


def socket_is_mine(local_port: int, remote_port: int) -> bool | None:
    return None  # not looked up here


def socket_owners(local_port: int, remote_port: int) -> set[int]:
    found: set[int] = set()
    # (address family, row size, offsets of local port, remote port and pid)
    for family, width, local, remote, owner in ((2, 24, 8, 16, 20), (23, 56, 20, 44, 52)):
        size = wintypes.DWORD(0)
        buffer = ctypes.create_string_buffer(4)
        for _ in range(5):  # the table can grow between the two calls
            if _iphlpapi.GetExtendedTcpTable(
                    buffer, ctypes.byref(size), False, family, 5, 0) != 122:
                break
            buffer = ctypes.create_string_buffer(size.value + 4096)
            size = wintypes.DWORD(len(buffer))
        else:
            continue
        raw = buffer.raw
        rows, = struct.unpack_from("<I", raw)
        for index in range(min(rows, (len(raw) - 4) // width)):
            at = 4 + index * width
            ports = [_port(struct.unpack_from("<I", raw, at + o)[0])
                     for o in (local, remote)]
            if ports == [local_port, remote_port]:
                found.add(struct.unpack_from("<I", raw, at + owner)[0])
    found.discard(0)
    return found


# Threads that are opening a file ------------------------------------------------

_kernel32.OpenThread.restype = wintypes.HANDLE
_ntdll.NtQueryInformationThread.argtypes = [
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p]
_THREAD_QUERY = 0x0848  # query information (full and limited) and get context


def _system_call(name: str) -> int | None:
    """The call number, read from ntdll's own code. It differs between releases."""
    code = ctypes.string_at(ctypes.cast(getattr(_ntdll, name), ctypes.c_void_p).value or 0, 8)
    known = code[:4] == b"\x4c\x8b\xd1\xb8"  # x64; not recognised on ARM or if hooked
    return int(struct.unpack_from("<I", code, 4)[0]) if known else None


_OPEN_CALLS = {n for n in map(_system_call, ("NtCreateFile", "NtOpenFile")) if n is not None}
CAN_SEE_CALLS = bool(_OPEN_CALLS)


def current_wait(tid: int) -> tuple[int, int] | None:
    """What a waiting thread called, and how long it waits. None if it is not known."""
    handle = _kernel32.OpenThread(_THREAD_QUERY, False, tid)
    if not handle:
        return None
    try:
        buffer = ctypes.create_string_buffer(24)
        if _ntdll.NtQueryInformationThread(handle, 21, buffer, 24, None):
            return None
        call, duration = struct.unpack("<8xH6xQ", buffer.raw)
        return call, duration
    finally:
        _kernel32.CloseHandle(handle)


def is_opening(tid: int) -> bool:
    wait = current_wait(tid)
    return wait is not None and wait[0] in _OPEN_CALLS


@dataclass(frozen=True)
class Waiter:
    pid: int
    tid: int
    switches: int
    opening: bool | None  # inside a call that opens a file; None: not allowed to see
    wait: tuple[int, int] | None = None


def kernel_waiters(
    processes: dict[int, Entry], before: dict[int, Entry] | None = None,
) -> list[Waiter]:
    """Threads of other programs that are waiting inside the kernel.

    With ``before``, only those that were not yet waiting in that earlier snapshot.
    """
    own, found = os.getpid(), []
    for entry in processes.values():
        if entry.pid <= 4 or entry.pid == own:
            continue
        old = before.get(entry.pid) if before else None
        for tid, thread in entry.threads.items():
            if thread.waits_in_kernel and not (
                    old and old.threads.get(tid) == thread):
                wait = current_wait(tid)
                opening = None if wait is None else wait[0] in _OPEN_CALLS
                found.append(Waiter(entry.pid, tid, thread.switches, opening, wait))
    return found


def continued(waiter: Waiter) -> bool:
    """A quick way to see that a thread no longer waits for what it waited for."""
    now, before = current_wait(waiter.tid), waiter.wait
    return before is not None and (now is None or now[0] != before[0] or now[1] < before[1])


def still_waiting(waiter: Waiter, processes: dict[int, Entry]) -> bool:
    entry = processes.get(waiter.pid)
    thread = entry.threads.get(waiter.tid) if entry else None
    return thread is not None and thread.switches == waiter.switches
