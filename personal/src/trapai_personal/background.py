"""Running without a window: keep the monitor going, stop it, and start it at login.

``trapai start`` and the login entry both run ``trapai background``. That runs the
monitor as a child and starts it again if it ends unexpectedly, for example because
the watchdog closed it after a freeze. Starting at login is off until the user turns
it on, and ``trapai uninstall`` removes it.
"""

from __future__ import annotations

import os
import plistlib
import re
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from trapai_core import security

from .config import Home

FIRST_DELAY, LONGEST_DELAY = 5.0, 300.0
_STABLE = 600.0  # a monitor that ran this long counts as healthy again
_ENTRY = "TrapAI Personal"
_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


class BackgroundError(RuntimeError):
    """Shown to the user as it is."""


class AlreadyRunningError(RuntimeError):
    pass


# One instance at a time -----------------------------------------------------------------


def take_lock(home: Home, name: str, patience: float = 0.5) -> int:
    """Hold this while running. The system releases it even after a crash.

    Looking whether TrapAI runs takes the lock for an instant, so try more than once.
    """
    end = time.monotonic() + patience
    while True:
        try:
            return _try_lock(home, name)
        except OSError as exc:
            if time.monotonic() >= end:
                raise AlreadyRunningError("TrapAI is already monitoring.") from exc
        time.sleep(0.02)


def _try_lock(home: Home, name: str) -> int:
    fd = os.open(home.directory / name, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if os.name == "posix":
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
    except OSError:
        os.close(fd)
        raise
    return fd


def _held(home: Home, name: str) -> bool:
    if not (home.directory / name).exists():
        return False
    try:
        os.close(take_lock(home, name, patience=0))
    except AlreadyRunningError:
        return True
    return False


def monitor_running(home: Home) -> bool:
    return _held(home, "monitor.lock")


def running(home: Home) -> bool:
    return monitor_running(home) or _held(home, "background.lock")


# Stopping -------------------------------------------------------------------------------
# A file, because a program without a window cannot be asked to stop in another way on
# every system, and ending it by force would look like tampering at the next start.


def _stop_file(home: Home) -> Path:
    return home.directory / "stop"


def stop_requested(home: Home) -> bool:
    return _stop_file(home).exists()


def clear_stop(home: Home) -> None:
    _stop_file(home).unlink(missing_ok=True)


def request_stop(home: Home) -> None:
    security.write_private(_stop_file(home), b"")


def stop(home: Home, timeout: float = 30) -> bool:
    """Ask a running TrapAI to stop. Returns False if it did not."""
    request_stop(home)
    try:
        end = time.monotonic() + timeout
        while running(home):
            if time.monotonic() > end:
                return False
            if not stop_requested(home):  # cleared by a TrapAI that was just starting
                request_stop(home)
            time.sleep(0.2)
        return True
    finally:
        clear_stop(home)


# Running --------------------------------------------------------------------------------


def _arguments(home: Home, *command: str) -> list[str]:
    # -P: never load TrapAI's modules from whatever folder this happens to start in.
    return ["-P", "-m", "trapai_personal.cli", "--home", str(home.directory.absolute()), *command]


def _python() -> str:
    """The interpreter that does not open a console window, where there is one."""
    path = Path(sys.executable)
    windowless = path.with_name(re.sub(r"(?i)^python(?!w)", "pythonw", path.name))
    return str(windowless) if os.name == "nt" and windowless.exists() else sys.executable


def supervise(home: Home, first_delay: float = FIRST_DELAY) -> int:
    """Keep the monitor running until it stops normally or is asked to stop."""
    from .service import Workspace

    lock = take_lock(home, "background.lock")
    try:
        if monitor_running(home):
            raise AlreadyRunningError("TrapAI is already monitoring.")
        clear_stop(home)
        for name in ("SIGTERM", "SIGINT", "SIGBREAK"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), lambda *_: request_stop(home))
        delay, restarted = first_delay, False
        while not stop_requested(home):
            begin = time.monotonic()
            child = subprocess.Popen(
                [_python(), *_arguments(
                    home, "monitor", "--background", *(["--restarted"] if restarted else []))],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            while child.poll() is None:  # not wait(): signals must still get through
                time.sleep(0.2)
            if child.returncode == 0 or stop_requested(home) or not home.exists:
                break
            try:
                workspace = Workspace(home)
                try:
                    workspace.store.audit(
                        "monitor", "monitor.restarting", exit_code=child.returncode)
                finally:
                    workspace.close()
            except (OSError, sqlite3.Error, RuntimeError):
                pass  # starting again matters more. The monitor reports the gap itself.
            if time.monotonic() - begin > _STABLE:
                delay = first_delay
            end = time.monotonic() + delay
            while time.monotonic() < end and not stop_requested(home):
                time.sleep(0.2)
            if monitor_running(home):  # the user started one in the meantime
                break
            delay, restarted = min(delay * 2, LONGEST_DELAY), True
        return 0
    finally:
        if home.directory.exists() and not monitor_running(home):
            clear_stop(home)
        os.close(lock)


def start(home: Home, timeout: float = 30) -> None:
    """Start in the background now, and return once the monitor is running."""
    if running(home):
        raise AlreadyRunningError("TrapAI is already monitoring.")
    options = ({"creationflags": subprocess.DETACHED_PROCESS  # type: ignore[attr-defined]
                | subprocess.CREATE_NEW_PROCESS_GROUP}  # type: ignore[attr-defined]
               if os.name == "nt" else {"start_new_session": True})
    child = subprocess.Popen(
        [_python(), *_arguments(home, "background")], stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **options)
    end = time.monotonic() + timeout
    while not monitor_running(home):
        if child.poll() is not None or time.monotonic() > end:
            raise BackgroundError(
                "TrapAI did not start. To see why, run: trapai monitor")
        time.sleep(0.1)


# Starting at login ----------------------------------------------------------------------


def _entry_file() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library/LaunchAgents/com.ikarusailabs.trapai.personal.plist"
    config = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(config) / "autostart" / "trapai-personal.desktop"


def _desktop_command(command: list[str]) -> str:
    for part in command:
        if any(c in '"`$\\%' or ord(c) < 32 for c in part):
            raise BackgroundError(f"This path has a character that cannot be used here: {part!r}")
    return " ".join(f'"{part}"' for part in command)


def _render(command: list[str]) -> bytes:
    if sys.platform == "darwin":
        return plistlib.dumps({
            "Label": "com.ikarusailabs.trapai.personal", "ProgramArguments": command,
            "RunAtLoad": True, "ProcessType": "Background"})
    return (f"[Desktop Entry]\nType=Application\nName={_ENTRY}\n"
            "Comment=Watches TrapAI's decoys\nTerminal=false\n"
            f"Exec={_desktop_command(command)}\n").encode()


def _read_entry() -> bytes | None:
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as key:
                return str(winreg.QueryValueEx(key, _ENTRY)[0]).encode()
        except FileNotFoundError:
            return None
    try:
        return _entry_file().read_bytes()
    except FileNotFoundError:
        return None


def _belongs_to(home: Home, entry: bytes) -> bool:
    """One login entry exists per user. It may serve another data folder."""
    arguments = _arguments(home, "background")
    if sys.platform == "win32":
        return entry.decode().endswith(" " + subprocess.list2cmdline(arguments))
    if sys.platform == "darwin":
        try:
            return bool(plistlib.loads(entry)["ProgramArguments"][1:] == arguments)
        except (ValueError, KeyError, TypeError):
            return False
    return any(line.startswith("Exec=") and line.endswith(" " + _desktop_command(arguments))
               for line in entry.decode("utf-8", "replace").splitlines())


def starts_at_login(home: Home) -> bool:
    entry = _read_entry()
    return entry is not None and _belongs_to(home, entry)


def enable_at_login(home: Home) -> None:
    entry = _read_entry()
    if entry is not None and not _belongs_to(home, entry):
        raise BackgroundError("TrapAI already starts at login with another data folder. "
                              "Turn that off first.")
    command = [_python(), *_arguments(home, "background")]
    # At login there is no terminal and no PYTHONPATH, so try it that way first.
    clean = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    check = subprocess.run([*command[:4], "--help"], env=clean, capture_output=True, timeout=30)
    if check.returncode:
        raise BackgroundError("TrapAI must be installed before it can start at login. "
                              "Run: pip install ./core ./personal")
    if sys.platform == "win32":
        import winreg

        text = subprocess.list2cmdline(command)
        if len(text) > 260:
            raise BackgroundError("The path is too long for Windows to start at login.")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as key:
            winreg.SetValueEx(key, _ENTRY, 0, winreg.REG_SZ, text)
        return
    data, path = _render(command), _entry_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    security.write_private(path, data)


def disable_at_login(home: Home) -> bool:
    """Returns False if there was nothing to turn off for this data folder."""
    if not starts_at_login(home):
        return False
    if sys.platform == "win32":
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, _ENTRY)
    else:
        _entry_file().unlink()
    return True
