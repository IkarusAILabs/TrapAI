"""Linux sensor that names the process opening a decoy, without root.

How it works
------------
TrapAI holds a *write lease* (``fcntl(F_SETLEASE)``) on each decoy. When any
process opens the file, the kernel pauses that ``open()`` and signals TrapAI.
While the opener is paused it cannot exit, so there is time to find it: its
kernel wait channel is ``__break_lease``. TrapAI then releases the lease and
checks which paused threads resumed. Those are the openers. This works even for
a ``cat`` that lives for a millisecond, which ordinary monitoring (inotify plus
a scan of ``/proc``) usually misses.

inotify runs alongside. It confirms that the open completed, reports changes,
and covers the time in which the lease cannot be held because a reader still
has the file open.

Fail-safe: if TrapAI dies, the kernel drops the lease at once. If TrapAI hangs,
the kernel breaks the lease after ``/proc/sys/fs/lease-break-time`` (45 s).
"""

from __future__ import annotations

import ctypes
import fcntl as _fcntl_module
import os
import queue
import select
import signal
import struct
import sys
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import processes
from ..models import (
    Attribution,
    AttributionStatus,
    Confidence,
    DecoyType,
    Interaction,
    Observation,
    ProcessRef,
    utc_now,
)
from .base import SensorCapabilities, WatchError

fcntl: Any = _fcntl_module

_F_SETOWN_EX, _F_OWNER_TID = 15, 0
_IN_MODIFY, _IN_ATTRIB, _IN_OPEN, _IN_MOVE_SELF = 0x2, 0x4, 0x20, 0x800
_IN_DELETE_SELF, _IN_Q_OVERFLOW, _IN_IGNORED = 0x400, 0x4000, 0x8000
_MASK = _IN_MODIFY | _IN_ATTRIB | _IN_OPEN | _IN_MOVE_SELF | _IN_DELETE_SELF

_FIND_TIMEOUT = 0.25  # longest time an opener is held while being identified
_RESUME_TIMEOUT = 0.1
_CONFIRM_TIMEOUT = 1.0
_REARM_INTERVAL = 0.02

_METHOD = "file-lease"
_UNSEEN = ("The program could not be identified. It may belong to another user, "
           "or it stopped before it could be examined.")


@dataclass
class _Opener:
    attribution: Attribution
    seen: float
    timestamp: str


@dataclass
class _Watched:
    decoy_id: str
    decoy_type: DecoyType
    path: Path
    fd: int
    wd: int
    device: int
    inode: int
    armed: bool = False
    gone: bool = False
    pending: deque[_Opener] = field(default_factory=deque)


class LeaseSensor:
    capabilities = SensorCapabilities(
        "linux-lease", detects_open=True, detects_change=True, attributes_process=True,
        limitations=(
            "Programs run by other users are detected but cannot be named.",
            "While one program keeps a decoy open, others that open it are detected, "
            "but may not be named, and a burst of opens may be counted as fewer.",
            "Listing a folder or reading file metadata is not detected.",
            "A program opening a decoy is paused briefly (normally milliseconds).",
        ),
    )

    def __init__(self) -> None:
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._out: queue.Queue[Observation] = queue.Queue()
        self._commands: queue.Queue[tuple[Any, queue.Queue[Any]]] = queue.Queue()
        self._wake_r, self._wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self._items: dict[int, _Watched] = {}
        self._stopping = False
        self._failure: BaseException | None = None
        started: queue.Queue[BaseException | None] = queue.Queue()
        self._thread = threading.Thread(
            target=self._main, args=(started,), name="trapai-lease", daemon=True)
        self._thread.start()
        error = started.get()
        if error:
            raise WatchError("the lease sensor could not start") from error

    @staticmethod
    def supported(directory: Path) -> bool:
        """Try the mechanism on a temporary file in ``directory``."""
        if not (sys.platform.startswith("linux") and processes.SUPPORTED):
            return False
        try:
            fd, name = tempfile.mkstemp(dir=directory, prefix=".trapai-probe-")
        except OSError:
            return False
        os.close(fd)
        try:
            # A write lease needs the file to be open exactly once.
            fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC)
            try:
                fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
                fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
            finally:
                os.close(fd)
            return True
        except OSError:
            return False
        finally:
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
            raise WatchError("the lease sensor stopped unexpectedly") from self._failure
        return found

    def close(self) -> None:
        self._stopping = True
        self._wake()
        self._thread.join(timeout=5)

    def _wake(self) -> None:
        try:
            os.write(self._wake_w, b"x")
        except (BlockingIOError, OSError):
            pass

    def _call(self, action: Any) -> None:
        if not self._thread.is_alive():
            raise WatchError("the lease sensor is not running")
        reply: queue.Queue[Any] = queue.Queue()
        self._commands.put((action, reply))
        self._wake()
        error = reply.get(timeout=10)
        if error:
            raise error

    # -- sensor thread --------------------------------------------------------

    def _main(self, started: queue.Queue[BaseException | None]) -> None:
        signal_fd = inotify_fd = -1
        try:
            # Blocked and aimed at this thread only, so the default action of
            # SIGIO (terminate) can never hit the host process.
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGIO})
            mask = (ctypes.c_uint64 * 16)()
            mask[0] = 1 << (signal.SIGIO - 1)
            signal_fd = self._check(self._libc.signalfd(
                -1, ctypes.byref(mask), os.O_NONBLOCK | os.O_CLOEXEC))
            inotify_fd = self._check(self._libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC))
        except BaseException as exc:  # reported to the constructor
            started.put(exc)
            return
        self._inotify = inotify_fd
        started.put(None)
        try:
            self._loop(signal_fd, inotify_fd)
        except BaseException as exc:
            self._failure = exc
        finally:
            for item in self._items.values():
                os.close(item.fd)  # also releases the lease
            self._items.clear()
            for fd in (signal_fd, inotify_fd, self._wake_r):
                os.close(fd)

    def _loop(self, signal_fd: int, inotify_fd: int) -> None:
        while not self._stopping:
            busy = any(not i.gone and (not i.armed or i.pending) for i in self._items.values())
            ready, _, _ = select.select(
                [signal_fd, inotify_fd, self._wake_r], [], [], _REARM_INTERVAL if busy else 5.0)
            for fd in (signal_fd, self._wake_r):
                if fd in ready:
                    os.read(fd, 4096)
            self._run_commands()
            # Leases first: identify openers before inotify confirms the open.
            for item in list(self._items.values()):
                if item.armed and self._lease(item, fcntl.F_GETLEASE) != fcntl.F_WRLCK:
                    self._identify(item)
            self._read_inotify(inotify_fd)
            self._expire()
            for item in self._items.values():
                if not item.armed and not item.gone:
                    self._arm(item)

    def _run_commands(self) -> None:
        while True:
            try:
                action, reply = self._commands.get_nowait()
            except queue.Empty:
                return
            try:
                action()
                reply.put(None)
            except (WatchError, OSError) as exc:
                reply.put(exc)

    def _check(self, result: int) -> int:
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return result

    def _add(self, decoy_id: str, decoy_type: DecoyType, path: Path) -> None:
        if any(i.decoy_id == decoy_id for i in self._items.values()):
            raise WatchError(f"{decoy_id} is already watched")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise WatchError(f"cannot open {path}: {exc.strerror}") from exc
        try:
            info = os.fstat(fd)
            wd = self._check(self._libc.inotify_add_watch(
                self._inotify, os.fsencode(path), _MASK))
            item = _Watched(decoy_id, decoy_type, path, fd, wd, info.st_dev, info.st_ino)
            self._arm(item)
        except OSError as exc:
            os.close(fd)
            raise WatchError(f"cannot watch {path}: {exc.strerror}") from exc
        self._items[wd] = item

    def _remove(self, decoy_id: str) -> None:
        for wd, item in list(self._items.items()):
            if item.decoy_id == decoy_id:
                del self._items[wd]
                self._libc.inotify_rm_watch(self._inotify, wd)
                os.close(item.fd)

    @staticmethod
    def _lease(item: _Watched, command: int, *argument: int) -> int:
        return fcntl.fcntl(item.fd, command, *argument)

    def _arm(self, item: _Watched) -> None:
        # Releasing a lease clears its signal target. Without setting it again, the
        # next SIGIO would go to the main thread and terminate the host process.
        owner = struct.pack("ii", _F_OWNER_TID, threading.get_native_id())
        fcntl.fcntl(item.fd, _F_SETOWN_EX, owner)
        try:
            self._lease(item, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            item.armed = True
        except BlockingIOError:
            item.armed = False  # a reader still has it open: try again shortly

    def _identify(self, item: _Watched) -> None:
        """The lease is being broken: name whoever is paused, then let them go."""
        stamp, begin = utc_now(), time.monotonic()
        waiting: dict[tuple[int, int], tuple[ProcessRef, tuple[ProcessRef, ...]]] = {}
        # The signal can arrive just before the opener goes to sleep, so retry.
        while not waiting and time.monotonic() - begin < _FIND_TIMEOUT:
            for pid, tid in processes.lease_waiters():
                process = processes.inspect(pid)
                if process:
                    waiting[pid, tid] = (process, processes.ancestors(pid))
            if not waiting:
                time.sleep(0.001)
        self._lease(item, fcntl.F_SETLEASE, fcntl.F_UNLCK)
        item.armed = False
        released = time.monotonic()
        resumed: set[tuple[int, int]] = set()
        # Someone else's lease could pause other threads. Ours are those that resume.
        while waiting and not resumed and time.monotonic() - released < _RESUME_TIMEOUT:
            resumed = set(waiting) - processes.lease_waiters()
            if not resumed:
                time.sleep(0.001)
        if resumed:
            held = round((released - begin) * 1000, 1)
            for key in sorted(resumed):
                process, parents = waiting[key]
                item.pending.append(_Opener(Attribution(
                    AttributionStatus.ATTRIBUTED, _METHOD,
                    "The kernel paused this program when it opened the decoy, and it resumed "
                    f"when TrapAI let it continue ({held} ms later).",
                    Confidence.HIGH, process, parents), released, stamp))
        elif waiting:
            item.pending.append(_Opener(Attribution(
                AttributionStatus.AMBIGUOUS, _METHOD,
                "Several programs were waiting for a file and it is not clear which one "
                "opened the decoy.", Confidence.LOW,
                candidates=tuple(p for p, _ in waiting.values())[:16]), released, stamp))
        else:
            item.pending.append(
                _Opener(Attribution.unknown(_UNSEEN, _METHOD), released, stamp))

    def _read_inotify(self, fd: int) -> None:
        try:
            data = os.read(fd, 65536)
        except BlockingIOError:
            return
        changed: set[int] = set()
        offset = 0
        while offset < len(data):
            wd, mask, _, length = struct.unpack_from("iIII", data, offset)
            offset += 16 + length
            if mask & _IN_Q_OVERFLOW:
                raise WatchError("the kernel dropped file events")
            item = self._items.get(wd)
            if item is None:
                continue
            if mask & _IN_OPEN:
                self._opened(item)
            if mask & _IN_MODIFY:
                changed.add(wd)
            if mask & _IN_MOVE_SELF:
                self._emit(item, Interaction.MOVED, "moved or renamed", self._untraced())
            # An open descriptor keeps the inode alive, so deletion shows up as a
            # link count of zero rather than as IN_DELETE_SELF.
            if mask & (_IN_ATTRIB | _IN_DELETE_SELF) and not item.gone:
                if os.fstat(item.fd).st_nlink == 0:
                    item.gone = True
                    self._emit(item, Interaction.DELETED, "deleted", self._untraced())
        for wd in changed:
            self._emit(self._items[wd], Interaction.MODIFIED, "content changed",
                       self._untraced())

    @staticmethod
    def _untraced() -> Attribution:
        return Attribution.unknown(
            "Changes are reported without the program behind them. A recorded open of the "
            "same decoy just before may show it.", "inotify")

    def _opened(self, item: _Watched) -> None:
        if item.pending:
            # The kernel merges identical notifications, so one can confirm several openers.
            while item.pending:
                opener = item.pending.popleft()
                self._emit(item, Interaction.OPENED, "open", opener.attribution,
                           opener.timestamp)
            return
        # The lease was not held. See who has the file open right now.
        holders = processes.file_holders(item.device, item.inode)
        refs = [r for r in map(processes.inspect, sorted(holders)) if r]
        if len(refs) == 1:
            attribution = Attribution(
                AttributionStatus.ATTRIBUTED, "open-files",
                "This was the only visible program with the decoy open just after it was opened.",
                Confidence.MEDIUM, refs[0], processes.ancestors(refs[0].pid))
        elif refs:
            attribution = Attribution(
                AttributionStatus.AMBIGUOUS, "open-files",
                "Several programs had the decoy open.", Confidence.LOW,
                candidates=tuple(refs[:16]))
        else:
            attribution = Attribution.unknown(_UNSEEN, "open-files")
        self._emit(item, Interaction.OPENED, "open", attribution)

    def _expire(self) -> None:
        """An identified opener whose open never completed (refused or killed)."""
        now = time.monotonic()
        for item in self._items.values():
            while item.pending and now - item.pending[0].seen > _CONFIRM_TIMEOUT:
                opener = item.pending.popleft()
                self._emit(item, Interaction.OPEN_ATTEMPTED, "open", opener.attribution,
                           opener.timestamp, outcome="not completed")

    def _emit(
        self, item: _Watched, kind: Interaction, operation: str, attribution: Attribution,
        timestamp: str | None = None, outcome: str = "completed",
    ) -> None:
        self._out.put(Observation(
            item.decoy_id, item.decoy_type, str(item.path), kind, "sensor:linux-lease",
            operation, attribution, outcome, timestamp or utc_now()))
