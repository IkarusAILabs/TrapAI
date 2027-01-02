"""Process inspection through Linux procfs."""

from __future__ import annotations

import os
from collections.abc import Iterator

from ..models import ProcessRef
from .common import MAX_ANCESTORS, is_interpreter, script_from

SUPPORTED = os.path.isdir("/proc/self")


def _read(path: str, limit: int = 65536) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(limit)


def pids() -> Iterator[int]:
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            yield int(entry)


def _stat(pid: int) -> tuple[str, int, str]:
    """Return (name, parent pid, start ticks)."""
    raw = _read(f"/proc/{pid}/stat").decode("utf-8", "replace")
    name = raw[raw.index("(") + 1 : raw.rindex(")")]
    fields = raw[raw.rindex(")") + 2 :].split()
    return name, int(fields[1]), fields[19]


def _script(pid: int, exe: str, name: str) -> str:
    if not (is_interpreter(exe) or is_interpreter(name)):
        return ""
    argv = _read(f"/proc/{pid}/cmdline").decode("utf-8", "replace").split("\0")
    return script_from(argv, os.readlink(f"/proc/{pid}/cwd"))


def is_mine(process: ProcessRef) -> bool:
    return process.uid == os.getuid()


def inspect(pid: int) -> ProcessRef | None:
    """Describe a process, or return None if it is gone or unreadable."""
    try:
        name, _, started = _stat(pid)
        uid = os.stat(f"/proc/{pid}").st_uid
    except (OSError, ValueError, IndexError):
        return None
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = ""
    try:
        script = _script(pid, exe, name)
    except OSError:
        script = ""
    return ProcessRef(pid, started, name[:256], exe[:4096], script, uid)


def ancestors(pid: int) -> tuple[ProcessRef, ...]:
    found: list[ProcessRef] = []
    for _ in range(MAX_ANCESTORS):
        try:
            parent = _stat(pid)[1]
        except (OSError, ValueError, IndexError):
            break
        if parent <= 1:
            break
        ref = inspect(parent)
        if ref is None:
            break
        found.append(ref)
        pid = parent
    return tuple(found)


def lease_breakers(inode: int) -> set[int]:
    """Programs the kernel has paused because they are opening this file.

    ``/proc/locks`` lists each waiting program directly below the lease it waits for::

        7: LEASE  BREAKING  READ 84337 00:14:883613 0 EOF
        7: -> LEASE  BREAKER   READ 84338 <none>:0 0 EOF

    Only leases held by this process count, so another program's lease, or a second
    TrapAI, can never be confused with ours.
    """
    found: dict[str, set[int]] = {}  # by device and inode, as the kernel writes them
    own, lease = str(os.getpid()), ""
    for line in _read("/proc/locks", 4 << 20).decode("ascii", "replace").splitlines():
        fields = line.split()
        if "->" in fields:
            pid = fields[5] if len(fields) > 5 else ""
            if lease and fields[3] == "BREAKER" and pid.isdigit() and pid != "0":
                found.setdefault(lease, set()).add(int(pid))
        else:
            ours = (len(fields) > 5 and fields[1] == "LEASE" and fields[4] == own
                    and fields[5].rsplit(":", 1)[-1] == str(inode))
            lease = fields[5] if ours else ""
    # Some filesystems show another device number here than stat() does, so it cannot be
    # compared. If two drives have the same inode number, do not guess.
    return next(iter(found.values())) if len(found) == 1 else set()


def file_holders(device: int, inode: int) -> set[int]:
    """Processes of the same user that currently have the file open."""
    found: set[int] = set()
    own = os.getpid()
    for pid in pids():
        if pid == own:
            continue
        directory = f"/proc/{pid}/fd"
        try:
            descriptors = os.listdir(directory)
        except OSError:
            continue
        for fd in descriptors:
            try:
                info = os.stat(f"{directory}/{fd}")
            except OSError:
                continue
            if (info.st_dev, info.st_ino) == (device, inode):
                found.add(pid)
                break
    return found


def _sockets(local_port: int, remote_port: int) -> list[tuple[int, str]]:
    """User and inode of the TCP sockets local_port -> remote_port. Ended ones are left out."""
    found: list[tuple[int, str]] = []
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = _read(table, 4 << 20).decode().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if (int(fields[1].rsplit(":", 1)[1], 16) == local_port
                    and int(fields[2].rsplit(":", 1)[1], 16) == remote_port):
                found.append((int(fields[7]), fields[9]))
    return [item for item in found if item[1] != "0"]


def socket_is_mine(local_port: int, remote_port: int) -> bool | None:
    """Whether this user owns the loopback TCP socket local_port -> remote_port.

    None where the system does not tell.
    """
    users = {user for user, _ in _sockets(local_port, remote_port)}
    return users == {os.getuid()}


def socket_owners(local_port: int, remote_port: int) -> set[int]:
    """Processes owning the loopback TCP socket local_port -> remote_port."""
    inodes = {f"socket:[{inode}]" for _, inode in _sockets(local_port, remote_port)}
    if not inodes:
        return set()
    found: set[int] = set()
    for pid in pids():
        try:
            descriptors = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fd in descriptors:
            try:
                if os.readlink(f"/proc/{pid}/fd/{fd}") in inodes:
                    found.add(pid)
                    break
            except OSError:
                continue
    return found
