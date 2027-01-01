"""Read-only process inspection through Linux procfs.

Collected: pid, start time, process name, executable path, and, for script
interpreters, the path of the script. Command lines and environments are never
stored, because agent command lines can contain prompts and secrets.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Iterator

from .models import ProcessRef

SUPPORTED = sys.platform.startswith("linux") and os.path.isdir("/proc/self")
_INTERPRETER = re.compile(r"(python|pypy|node|nodejs|bun|deno|ruby|perl|bash|dash|sh|zsh)[\d.]*")
MAX_ANCESTORS = 16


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
    if not (_INTERPRETER.fullmatch(os.path.basename(exe)) or _INTERPRETER.fullmatch(name)):
        return ""
    argv = _read(f"/proc/{pid}/cmdline").decode("utf-8", "replace").split("\0")
    for index, argument in enumerate(argv[1:], start=1):
        if argument == "-m" and index + 1 < len(argv):
            module = argv[index + 1]
            return f"-m {module}" if re.fullmatch(r"[\w.]{1,128}", module) else ""
        if argument in ("-c", "-e", "--eval", "-"):
            return ""  # inline code: do not record it
        if argument and not argument.startswith("-"):
            try:
                path = os.path.normpath(os.path.join(os.readlink(f"/proc/{pid}/cwd"), argument))
            except OSError:
                return ""
            return path[:1024] if os.path.isfile(path) else ""
    return ""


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


def lease_waiters() -> set[tuple[int, int]]:
    """Threads (pid, tid) that the kernel has paused on a file lease.

    Only processes of the same user are visible without privileges.
    """
    found: set[tuple[int, int]] = set()
    own = os.getpid()
    for pid in pids():
        if pid == own:
            continue
        try:
            threads = os.listdir(f"/proc/{pid}/task")
        except OSError:
            continue
        for tid in threads:
            try:
                if b"break_lease" in _read(f"/proc/{pid}/task/{tid}/wchan", 128):
                    found.add((pid, int(tid)))
            except OSError:
                continue
    return found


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


def socket_owners(local_port: int, remote_port: int) -> set[int]:
    """Processes owning the loopback TCP socket local_port -> remote_port."""
    inodes: set[str] = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = _read(table, 4 << 20).decode().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if (int(fields[1].rsplit(":", 1)[1], 16) == local_port
                    and int(fields[2].rsplit(":", 1)[1], 16) == remote_port):
                inodes.add(f"socket:[{fields[9]}]")
    inodes.discard("socket:[0]")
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
