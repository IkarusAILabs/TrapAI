"""Windows sensor that names the program opening a decoy, without administrator rights.

How it works
------------
TrapAI holds a *batch opportunistic lock* (oplock) on each decoy. When another
program opens the file, Windows pauses that call and tells TrapAI. The paused
program cannot exit, so there is time to find it: one of its threads is waiting
in the kernel inside ``NtCreateFile`` or ``NtOpenFile``. Others that open the decoy
meanwhile are paused too, so TrapAI looks again before it lets go. It then closes
its handle, which lets them continue, checks which threads resumed, and takes the
lock back at once: until then, it would not notice another open.

Listing a folder or reading a file's size and dates does not trigger it.

Changes and deletion are found by comparing file details, as the polling sensor
does, because Windows does not report those through the lock.

Limits: Windows sets no time limit on the pause. If TrapAI crashes, the lock is
gone at once. If TrapAI is *frozen*, a watchdog in a separate process closes it
after about ten seconds (see ``windows_watchdog``). And while one program keeps the
decoy open, the lock cannot be taken, so others are missed.
"""

from __future__ import annotations

import ctypes
import os
import queue
import random
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from ..models import (
    Attribution,
    AttributionStatus,
    Confidence,
    DecoyType,
    Interaction,
    Observation,
    utc_now,
)
from ..processes import windows as processes
from . import windows_watchdog
from .base import SensorCapabilities, StartHelper, WatchError

_kernel32: Any = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
_get_last_error: Any = ctypes.get_last_error  # type: ignore[attr-defined]


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
        ("Offset", ctypes.c_uint64), ("hEvent", wintypes.HANDLE)]


_kernel32.CreateFileW.restype = wintypes.HANDLE
_kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
    wintypes.DWORD, wintypes.HANDLE]
_kernel32.CreateEventW.restype = wintypes.HANDLE
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.SetEvent.argtypes = [wintypes.HANDLE]
_kernel32.ResetEvent.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_kernel32.DeviceIoControl.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
    wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(_Overlapped)]

_INVALID = ctypes.c_void_p(-1).value
_READ_ATTRIBUTES, _SHARE_ALL, _OPEN_EXISTING = 0x80, 7, 3
_OVERLAPPED_IO, _OPEN_LINK_ITSELF = 0x40000000, 0x00200000
_REQUEST_BATCH_OPLOCK = 0x00090008
_IO_PENDING, _STATUS_PENDING = 997, 0x103

_FIND_TIMEOUT = 0.25  # longest time an opener is held while being identified
_RESUME_TIMEOUT = 0.1
_SETTLE = 0.005
_SPREAD = 0.04
_REARM_INTERVAL = 0.02
_EAGER = 0.05  # after an open, try every millisecond for this long to take the lock back
_LATE_ROUNDS = 3
_CHECK_INTERVAL = 0.5
_FREEZE_LIMIT = 10  # missed heartbeats, about one per second
_HELPER_RETRY = 60.0
_TERMINATE_AND_WAIT = 0x00100001
_MAY_BLOCK = ("If TrapAI freezes, a program opening a decoy waits until TrapAI continues or is "
              "closed.")

_METHOD = "file-oplock"


@dataclass
class _Watched:
    decoy_id: str
    decoy_type: DecoyType
    path: Path
    identity: tuple[int, int]
    mtime: int
    size: int
    handle: int | None = None
    lock: _Overlapped = field(default_factory=_Overlapped)
    gone: bool = False
    eager: float = 0.0  # until then, try to take the lock back without pause
    reported: frozenset[tuple[int, int]] = frozenset()  # threads in the last report


def _request(path: Path, event: int, lock: _Overlapped) -> int | None:
    """Open the file and take the lock. None if someone else has the file open."""
    handle = _kernel32.CreateFileW(
        str(path), _READ_ATTRIBUTES, _SHARE_ALL, None, _OPEN_EXISTING,
        _OVERLAPPED_IO | _OPEN_LINK_ITSELF, None)
    if handle in (None, _INVALID):
        code = _get_last_error()
        raise OSError(0, f"cannot open the file (Windows error {code})", str(path), code)
    lock.Internal, lock.InternalHigh, lock.Offset, lock.hEvent = None, None, 0, event
    done = _kernel32.DeviceIoControl(
        handle, _REQUEST_BATCH_OPLOCK, None, 0, None, 0, None, ctypes.byref(lock))
    if not done and _get_last_error() == _IO_PENDING:
        return int(handle)
    _kernel32.CloseHandle(handle)
    return None


class OplockSensor:
    capabilities = SensorCapabilities(
        "windows-oplock", detects_open=True, detects_change=True, attributes_process=True,
        limitations=(
            "While one program keeps a decoy open, others that open it are NOT noticed.",
            "Programs run by other users may only be listed as possible.",
            "If several programs open files at the same instant, they may be listed as "
            "possible instead of one being named.",
            "Listing a folder or reading file details is not detected.",
            "A program opening a decoy is paused briefly (normally milliseconds).",
        ),
    )

    def __init__(self, start_helper: StartHelper | None = None) -> None:
        if not processes.CAN_SEE_CALLS:  # for example Windows on ARM
            self.capabilities = replace(self.capabilities, attributes_process=False)
        self._out: queue.Queue[Observation] = queue.Queue()
        self._commands: queue.Queue[tuple[Any, queue.Queue[Any]]] = queue.Queue()
        self._items: dict[str, _Watched] = {}
        # Shared by all locks. Requesting a lock clears it, so the loop looks at every
        # lock again after requesting one, and only then waits.
        self._event = _kernel32.CreateEventW(None, True, False, None)
        if not self._event:
            raise WatchError("the file lock sensor could not start")
        self._stopping = False
        self._failure: BaseException | None = None
        self._next_check = 0.0
        self._start_helper = start_helper
        self._helper: Any = None
        self._next_helper = 0.0
        self._heartbeat = _kernel32.CreateEventW(None, False, False, None)
        self._guard()
        self.capabilities = replace(self.capabilities, limitations=(
            *self.capabilities.limitations,
            f"If TrapAI freezes, it is closed after about {_FREEZE_LIMIT} seconds, so that it "
            "does not hold up other programs. Monitoring then stops until you start it again."
            if self._helper else _MAY_BLOCK))
        self._thread = threading.Thread(target=self._main, name="trapai-oplock", daemon=True)
        self._thread.start()

    @staticmethod
    def supported(directory: Path) -> bool:
        """Try the mechanism on a temporary file in ``directory``."""
        if not processes.SUPPORTED:
            return False
        try:
            fd, name = tempfile.mkstemp(dir=directory, prefix=".trapai-probe-")
        except OSError:
            return False
        os.close(fd)
        event, lock = _kernel32.CreateEventW(None, True, False, None), _Overlapped()
        try:
            handle = _request(Path(name), event, lock)
            if handle is None:
                return False
            _release(handle, lock)
            return True
        except OSError:
            return False
        finally:
            _kernel32.CloseHandle(event)
            os.unlink(name)

    # -- public interface, callable from any thread ---------------------------

    def watch(self, decoy_id: str, decoy_type: DecoyType, path: Path) -> None:
        self._call(lambda: self._add(decoy_id, decoy_type, Path(path)))

    def unwatch(self, decoy_id: str) -> None:
        self._call(lambda: self._remove(decoy_id))

    def poll(self, timeout: float) -> list[Observation]:
        found: list[Observation] = []
        try:
            found.append(self._out.get(timeout=timeout))
            while True:
                found.append(self._out.get_nowait())
        except queue.Empty:
            pass
        if not found and not self._thread.is_alive() and not self._stopping:
            raise WatchError("the file lock sensor stopped unexpectedly") from self._failure
        return found

    def close(self) -> None:
        if self._stopping:
            return
        self._stopping = True
        _kernel32.SetEvent(self._event)
        self._thread.join(timeout=5)
        if not self._thread.is_alive():
            _kernel32.CloseHandle(self._event)
            _kernel32.CloseHandle(self._heartbeat)

    def _call(self, action: Any) -> None:
        if not self._thread.is_alive():
            raise WatchError("the file lock sensor is not running")
        reply: queue.Queue[Any] = queue.Queue()
        self._commands.put((action, reply))
        _kernel32.SetEvent(self._event)
        error = reply.get(timeout=10)
        if error:
            raise error

    # -- sensor thread --------------------------------------------------------

    def _main(self) -> None:
        try:
            while not self._stopping:
                self._turn()
        except BaseException as exc:
            self._failure = exc
        finally:
            for item in self._items.values():
                self._let_go(item)
            # Only now: until every lock is released, a freeze could still block others.
            if self._helper:
                self._helper.terminate()
                self._helper.wait()

    def _guard(self) -> None:
        """Start the watchdog, or start it again if something stopped it."""
        now = time.monotonic()
        if (self._start_helper is None or now < self._next_helper
                or (self._helper and self._helper.poll() is None)):
            return
        self._next_helper = now + _HELPER_RETRY
        process = _kernel32.OpenProcess(_TERMINATE_AND_WAIT, False, os.getpid())
        try:
            handles = [process, self._heartbeat]
            for handle in handles:
                os.set_handle_inheritable(handle, True)  # type: ignore[attr-defined]
            # The real interpreter: in a virtual environment, sys.executable is only a
            # starter, and ending it would leave the watchdog running.
            python = getattr(sys, "_base_executable", None) or sys.executable
            self._helper = self._start_helper(
                [python, "-I", "-S", windows_watchdog.__file__, str(process),
                 str(self._heartbeat), str(_FREEZE_LIMIT)], handles)
        except OSError:
            self._helper = None
        finally:
            os.set_handle_inheritable(self._heartbeat, False)  # type: ignore[attr-defined]
            _kernel32.CloseHandle(process)

    def _beat(self) -> None:
        _kernel32.SetEvent(self._heartbeat)

    def _turn(self) -> None:
        self._beat()
        _kernel32.ResetEvent(self._event)
        self._run_commands()
        for item in list(self._items.values()):
            self._beat()
            if item.handle is not None and item.lock.Internal != _STATUS_PENDING:
                self._identify(item)
        if time.monotonic() >= self._next_check:
            for item in self._items.values():
                self._beat()
                self._check_change(item)
            self._guard()
            self._next_check = time.monotonic() + _CHECK_INTERVAL
        granted = False
        for item in self._items.values():
            if item.handle is None and not item.gone:
                granted = self._arm(item) or granted
        if granted:
            return  # the request cleared the event: look at every lock again first
        unarmed = [i for i in self._items.values() if i.handle is None and not i.gone]
        if any(time.monotonic() < i.eager for i in unarmed):
            time.sleep(0.001)  # waiting for the event would take up to 16 ms
            return
        wait = _REARM_INTERVAL if unarmed else _CHECK_INTERVAL
        _kernel32.WaitForSingleObject(self._event, int(wait * 1000))

    def _run_commands(self) -> None:
        while True:
            try:
                action, reply = self._commands.get_nowait()
            except queue.Empty:
                return
            self._beat()
            try:
                action()
                reply.put(None)
            except (WatchError, OSError) as exc:
                reply.put(exc)

    def _add(self, decoy_id: str, decoy_type: DecoyType, path: Path) -> None:
        if decoy_id in self._items:
            raise WatchError(f"{decoy_id} is already watched")
        try:
            info = os.lstat(path)
            item = _Watched(decoy_id, decoy_type, path, (info.st_dev, info.st_ino),
                            info.st_mtime_ns, info.st_size)
            # A virus scanner may still be looking at the new file.
            deadline = time.monotonic() + 2
            while (handle := _request(path, self._event, item.lock)) is None:
                if time.monotonic() > deadline:
                    raise WatchError(f"cannot watch {path}: another program is using it, or "
                                     "this drive does not support file locks")
                time.sleep(_REARM_INTERVAL)
        except OSError as exc:
            raise WatchError(f"cannot watch {path}: {exc.strerror}") from exc
        item.handle = handle
        self._items[decoy_id] = item

    def _remove(self, decoy_id: str) -> None:
        item = self._items.pop(decoy_id, None)
        if item:
            self._let_go(item)

    @staticmethod
    def _let_go(item: _Watched) -> None:
        if item.handle is not None:
            _release(item.handle, item.lock)
            item.handle = None

    def _arm(self, item: _Watched) -> bool:
        """True if the lock was granted."""
        try:
            item.handle = _request(item.path, self._event, item.lock)
        except OSError:
            self._check_change(item)  # probably deleted or moved
        return item.handle is not None

    def _identify(self, item: _Watched) -> None:
        """Someone is paused on this decoy: name them, then let them go."""
        stamp, begin = utc_now(), time.monotonic()
        while True:
            seen = processes.snapshot()
            waiting = processes.kernel_waiters(seen)
            # Ordinary opens also wait in the kernel, but only for an instant. Whoever
            # is paused by this lock is still there a moment later.
            time.sleep(0.001)
            now = processes.snapshot()
            waiting = [w for w in waiting if processes.still_waiting(w, now)]
            opening = [w for w in waiting if w.opening]
            if opening or time.monotonic() - begin > _FIND_TIMEOUT:
                break
        described = {w: self._describe(w, seen) for w in opening}
        opening = self._with_latecomers(opening, described, seen)
        if len({w.pid for w in opening}) > 1:
            # Another monitor may have paused one of these and be about to let it go. An
            # unpredictable wait keeps both from doing so at once, so that only the
            # program paused by this lock continues when this lock is released.
            time.sleep(random.uniform(0, _SPREAD))
            now = processes.snapshot()
            opening = [w for w in opening if processes.still_waiting(w, now)]
            opening = self._with_latecomers(opening, described, seen)
        candidates = opening or [w for w in waiting if w.opening is None]
        paused, resumed = processes.PausedThreads(candidates), []
        self._let_go(item)
        released = time.monotonic()
        recent = item.reported if begin < item.eager else frozenset()
        item.eager = released + _EAGER
        try:
            while candidates and not resumed and time.monotonic() - released < _RESUME_TIMEOUT:
                resumed = paused.continued()
                if not resumed:
                    time.sleep(0.0005)
            if resumed and len(resumed) < len(opening):  # another can resume a moment later
                settled = time.monotonic() + _SETTLE
                while len(resumed) < len(opening) and time.monotonic() < settled:
                    time.sleep(0.0005)
                    resumed = paused.continued()
        finally:
            paused.close()
        item.reported = frozenset((w.pid, w.tid) for w in resumed)
        if item.reported and item.reported <= recent:
            return  # the lock was back before these had finished the same open
        held = round((released - begin) * 1000, 1)
        self._emit(item, Interaction.OPENED, "open",
                   self._explain(opening, resumed, described, seen, held), stamp)

    def _with_latecomers(
        self, opening: list[processes.Waiter], described: dict[processes.Waiter, Any],
        seen: dict[int, processes.Entry],
    ) -> list[processes.Waiter]:
        """Add programs that were paused on this decoy while the first one was examined."""
        looked = dict(seen)
        for _ in range(_LATE_ROUNDS if opening else 0):
            # Whoever arrives during this look is missed, so it leaves out all threads that
            # were already waiting when the first one was found.
            late = [w for w in processes.kernel_waiters(processes.snapshot(), looked)
                    if w.opening and w not in described]
            if late:
                time.sleep(0.001)
                now = processes.snapshot()
                late = [w for w in late if processes.still_waiting(w, now)]
            if not late:
                break
            for waiter in late:
                seen[waiter.pid] = now[waiter.pid]
                described[waiter] = self._describe(waiter, seen)
            opening = [*opening, *late]
        return opening

    @staticmethod
    def _describe(waiter: processes.Waiter, seen: dict[int, processes.Entry]) -> Any:
        entry = seen[waiter.pid]
        return processes.describe(entry), processes.parents(entry, seen)

    @staticmethod
    def _explain(
        opening: list[processes.Waiter], resumed: list[processes.Waiter],
        described: dict[processes.Waiter, Any], seen: dict[int, processes.Entry], held: float,
    ) -> Attribution:
        """Name a program only if it is the only one that fits.

        Windows does not say which lock a thread is waiting for. Two programs that
        were both opening files and both continued cannot be told apart, so neither
        is named.
        """
        programs = {w.pid: w for w in resumed}
        if opening and len(programs) == 1:
            waiter = next(iter(programs.values()))
            alone = len({w.pid for w in opening}) == 1
            return Attribution(
                AttributionStatus.ATTRIBUTED, _METHOD,
                "Windows paused this program while it was opening a file, and it continued "
                f"when TrapAI released the decoy after {held} ms."
                + ("" if alone else " Other programs were also opening files, but did not "
                                    "continue at that moment."),
                Confidence.HIGH if alone else Confidence.MEDIUM, *described[waiter])
        if programs:
            return Attribution(
                AttributionStatus.AMBIGUOUS, _METHOD,
                "These programs were active at the right moment, but it is not clear which "
                "one opened the decoy.", Confidence.LOW,
                candidates=tuple(processes.describe(seen[pid]) for pid in sorted(programs))[:16])
        return Attribution.unknown(
            "The program could not be identified. It may belong to another user, or it "
            "stopped before it could be examined.", _METHOD)

    def _check_change(self, item: _Watched) -> None:
        if item.gone:
            return
        try:
            info = os.lstat(item.path)
        except FileNotFoundError:
            item.gone = True
            self._let_go(item)
            self._emit(item, Interaction.DELETED, "removed or renamed", self._untraced())
            return
        except OSError:
            return
        if (info.st_dev, info.st_ino) != item.identity:
            item.gone = True
            self._let_go(item)
            self._emit(item, Interaction.MODIFIED, "file replaced", self._untraced())
        elif (info.st_mtime_ns, info.st_size) != (item.mtime, item.size):
            item.mtime, item.size = info.st_mtime_ns, info.st_size
            self._emit(item, Interaction.MODIFIED, "content changed", self._untraced())

    @staticmethod
    def _untraced() -> Attribution:
        return Attribution.unknown(
            "Changes are reported without the program behind them. A recorded open of the "
            "same decoy just before may show it.", "file-details")

    def _emit(
        self, item: _Watched, kind: Interaction, operation: str, attribution: Attribution,
        timestamp: str | None = None,
    ) -> None:
        self._out.put(Observation(
            item.decoy_id, item.decoy_type, str(item.path), kind, "sensor:windows-oplock",
            operation, attribution, timestamp=timestamp or utc_now()))


def _release(handle: int, lock: _Overlapped) -> None:
    """Close the file, then wait until Windows has finished with the lock's memory."""
    pending = lock.Internal == _STATUS_PENDING
    _kernel32.CloseHandle(handle)
    deadline = time.monotonic() + 1
    while pending and lock.Internal == _STATUS_PENDING and time.monotonic() < deadline:
        time.sleep(0.0005)
