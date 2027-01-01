"""File-system and key handling that every edition relies on."""

from __future__ import annotations

import errno
import os
import secrets
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar


class InsecureStorageError(RuntimeError):
    """Raised when a private path is not private."""


_POSIX = os.name == "posix"
_T = TypeVar("_T")


def _retry_if_busy(action: Callable[[], _T]) -> _T:
    """Windows refuses to replace or open a file at the moment another process uses it.

    That happens when the monitor and a command run together, or when a virus
    scanner looks at a new file. It clears in milliseconds.
    """
    for attempt in range(50):
        try:
            return action()
        except PermissionError:
            if _POSIX or attempt == 49:
                raise
            time.sleep(0.02)
    raise AssertionError("unreachable")


def private_dir(path: Path) -> Path:
    """Create or check a directory that only the current user can use.

    On Windows the mode bits mean little: protection comes from the ACL that
    the directory inherits from the user's profile.
    """
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise InsecureStorageError(f"{path} must be a real directory")
    if _POSIX:
        info = path.stat()
        if info.st_uid != os.geteuid():
            raise InsecureStorageError(f"{path} belongs to another user")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise InsecureStorageError(
                f"{path} is accessible to other users; run: chmod 700 '{path}'"
            )
    return path


def write_new(path: Path, data: bytes, mode: int = 0o600) -> os.stat_result:
    """Create a file that must not exist yet. Never follows a symlink."""
    # Windows has no O_NOFOLLOW and would create the target of a dangling link.
    if not hasattr(os, "O_NOFOLLOW") and os.path.lexists(path):
        raise FileExistsError(errno.EEXIST, "already exists", str(path))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
        return os.fstat(handle.fileno())


def write_private(path: Path, data: bytes) -> None:
    """Atomically replace a private file."""
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(6)}")
    write_new(temporary, data)
    try:
        _retry_if_busy(lambda: os.replace(temporary, path))
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def read_private(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = _retry_if_busy(lambda: os.open(path, flags))
    with os.fdopen(fd, "rb") as handle:
        if _POSIX:
            info = os.fstat(handle.fileno())
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise InsecureStorageError(f"{path} is accessible to other users")
        return handle.read()


def load_or_create_key(path: Path) -> bytes:
    try:
        write_new(path, secrets.token_bytes(32))
    except FileExistsError:
        pass
    key = read_private(path)
    if len(key) != 32:
        raise InsecureStorageError(f"{path} is not a valid key")
    return key


def confined(root: Path, relative: str) -> Path:
    """Resolve ``relative`` under ``root``, refusing any escape."""
    if not relative or "\x00" in relative or os.path.isabs(relative) or ":" in relative:
        raise ValueError("path must be relative to the decoy root")
    root = Path(root).resolve()
    target = (root / relative.replace("\\", "/")).resolve()
    if target == root or root not in target.parents:
        raise ValueError("path leaves the decoy root")
    return target


def user_data_dir(app: str) -> Path:
    """The platform's per-user data directory. ``TRAPAI_HOME`` overrides it."""
    override = os.environ.get("TRAPAI_HOME")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / app
