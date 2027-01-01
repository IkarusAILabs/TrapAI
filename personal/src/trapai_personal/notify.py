"""Desktop notifications, with the terminal as fallback."""

from __future__ import annotations

import html
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from trapai_core.correlation import Assessment, Level
from trapai_core.models import Event

from .render import clean, headline

_QUIET_SECONDS = 600


def can_notify() -> bool:
    if sys.platform == "win32":
        from .windows_tray import taskbar_exists

        return taskbar_exists()
    return sys.platform == "darwin" or (
        sys.platform.startswith("linux") and shutil.which("notify-send") is not None)


def send_desktop(title: str, body: str) -> bool:
    """Arguments are passed as data, never through a shell or as script text."""
    if sys.platform == "win32":
        from .windows_tray import open_tray

        tray = open_tray()
        return tray is not None and tray.send(title, body)
    if sys.platform.startswith("linux") and shutil.which("notify-send"):
        command = ["notify-send", "--app-name=TrapAI", "--", title, html.escape(body)]
    elif sys.platform == "darwin":
        script = ("on run argv\ndisplay notification (item 2 of argv) "
                  "with title (item 1 of argv)\nend run")
        command = ["osascript", "-e", script, title, body]
    else:
        return False
    try:
        return subprocess.run(command, capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@contextmanager
def watching_icon(wanted: bool) -> Iterator[None]:
    """On Windows, show TrapAI's icon while it is watching."""
    if sys.platform != "win32" or not wanted:
        yield
        return
    from .windows_tray import close_tray, open_tray

    open_tray()
    try:
        yield
    finally:
        close_tray()


class Notifier:
    """Alert on anything that matters, once per session, decoy and action.

    A louder repeat (higher level) always gets through. Everything is recorded
    whether or not it is announced.
    """

    def __init__(
        self, suppressed: Callable[[Event], bool], desktop: bool,
        send: Callable[[str, str], bool] = send_desktop,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._suppressed = suppressed
        self._desktop = desktop
        self._send = send
        self._clock = clock
        self._last: dict[tuple[str, str, str], tuple[float, int]] = {}

    def __call__(self, event: Event, assessment: Assessment) -> bool:
        if assessment.level is Level.INFORMATIONAL or self._suppressed(event):
            return False
        key = (event.session_id, event.decoy_id, event.interaction.value)
        rank, now = list(Level).index(assessment.level), self._clock()
        self._last = {k: v for k, v in self._last.items() if now - v[0] < _QUIET_SECONDS}
        if key in self._last and rank <= self._last[key][1]:
            return False
        self._last[key] = (now, rank)
        if self._desktop:
            self._send("TrapAI alert", f"{clean(headline(event))}\nDetails: trapai alerts")
        return True
