"""Windows notifications that stay in the notification list until the user removes them.

This calls the Windows Runtime directly. The usual way from Python starts PowerShell,
which is slow and looks suspicious to antivirus software. The older way, an icon next
to the clock, loses notifications that arrive during Do Not Disturb.

Windows needs a name to show. TrapAI stores it for the current user under
``Software\\Classes\\AppUserModelId``, and ``trapai uninstall`` removes it.
"""

from __future__ import annotations

import ctypes
import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from typing import Any
from xml.sax.saxutils import escape

APP_ID = "IkarusAILabs.TrapAI.Personal"
_NAME = "TrapAI"
_KEY = r"Software\Classes\AppUserModelId"
_MAX_TEXT = 500
_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")

# Interface identifiers, and the position of each method in the interface's table.
_XML, _XML_IO = "f7f3a506-1e87-42d6-bcfb-b8c809fa5494", "6cd0e74e-ee65-4489-9ebf-ca43e87ba637"
_MANAGER = "50ac103f-d235-4598-bbef-98fe4d1a3ad4"
_MANAGER_2 = "7ab93c52-0e48-4750-ba9d-1a4113981847"
_TOAST_FACTORY = "04124b20-82c6-4229-b109-fd9ed4662b53"
_HISTORY_2 = "3bc3d253-2f31-4092-9129-8ad5abf067da"
_QUERY, _RELEASE = 0, 2
_LOAD_XML, _CREATE_TOAST, _NOTIFIER_FOR, _SHOW, _SETTING = 6, 6, 7, 6, 8
_GET_HISTORY, _CLEAR_FOR, _HISTORY_FOR, _COUNT = 6, 12, 7, 7
_CHANGED_MODE = -2147417850  # this thread already uses the runtime in another way


def content(title: str, body: str) -> str:
    """The notification as XML. Text from other programs can never become markup."""
    def text(value: str) -> str:
        return escape(_NOT_XML.sub("", value)[:_MAX_TEXT])

    return ('<toast><visual><binding template="ToastGeneric">'
            f"<text>{text(title)}</text><text>{text(body)}</text>"
            "</binding></visual></toast>")


class _Runtime:
    """Just enough of the Windows Runtime. Everything is released at the end."""

    def __init__(self) -> None:
        self._dll: Any = ctypes.WinDLL("combase")  # type: ignore[attr-defined]
        pointer = ctypes.POINTER(ctypes.c_void_p)
        self._dll.WindowsCreateString.argtypes = [wintypes.LPCWSTR, ctypes.c_uint32, pointer]
        self._dll.WindowsDeleteString.argtypes = [ctypes.c_void_p]
        self._dll.RoActivateInstance.argtypes = [ctypes.c_void_p, pointer]
        self._dll.RoGetActivationFactory.argtypes = [ctypes.c_void_p, ctypes.c_char_p, pointer]
        self._strings: list[Any] = []
        self._objects: list[Any] = []
        status = self._dll.RoInitialize(1)
        self._started = status >= 0
        if status < 0 and status != _CHANGED_MODE:
            self._check(status)

    @staticmethod
    def _check(status: int) -> None:
        if status < 0:
            raise OSError(f"Windows refused the notification ({status & 0xFFFFFFFF:#x})")

    def close(self) -> None:
        for item in reversed(self._objects):
            self.call(item, _RELEASE)
        for item in self._strings:
            self._dll.WindowsDeleteString(item)
        if self._started:
            self._dll.RoUninitialize()

    def text(self, value: str) -> Any:
        made = ctypes.c_void_p()
        units = len(value.encode("utf-16-le")) // 2
        self._check(self._dll.WindowsCreateString(value, units, ctypes.byref(made)))
        self._strings.append(made)
        return made

    def _keep(self, item: Any) -> Any:
        if not item.value:
            raise OSError("Windows returned nothing")
        self._objects.append(item)
        return item

    def call(self, item: Any, method: int, *arguments: Any) -> int:
        table = ctypes.cast(item, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        kind: Any = ctypes.WINFUNCTYPE(  # type: ignore[attr-defined]
            ctypes.c_long, ctypes.c_void_p, *([ctypes.c_void_p] * len(arguments)))
        status = int(kind(table[method])(item, *arguments))
        if method != _RELEASE:  # that one returns a count
            self._check(status)
        return status

    def get(self, item: Any, method: int, *arguments: Any) -> Any:
        """Call a method whose last parameter receives an object."""
        found = ctypes.c_void_p()
        self.call(item, method, *arguments, ctypes.byref(found))
        return self._keep(found)

    def number(self, item: Any, method: int) -> int:
        found = ctypes.c_int()
        self.call(item, method, ctypes.byref(found))
        return found.value

    def cast(self, item: Any, interface: str) -> Any:
        return self.get(item, _QUERY, uuid.UUID(interface).bytes_le)

    def new(self, name: str) -> Any:
        made = ctypes.c_void_p()
        self._check(self._dll.RoActivateInstance(self.text(name), ctypes.byref(made)))
        return self._keep(made)

    def factory(self, name: str, interface: str) -> Any:
        made = ctypes.c_void_p()
        self._check(self._dll.RoGetActivationFactory(
            self.text(name), uuid.UUID(interface).bytes_le, ctypes.byref(made)))
        return self._keep(made)


@contextmanager
def _runtime() -> Iterator[_Runtime]:
    runtime = _Runtime()
    try:
        yield runtime
    finally:
        runtime.close()


_MANAGER_NAME = "Windows.UI.Notifications.ToastNotificationManager"


def _register() -> None:
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{_KEY}\{APP_ID}") as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, _NAME)


def _allowed(windows: _Runtime, notifier: Any) -> bool:
    try:
        return windows.number(notifier, _SETTING) == 0
    except OSError:
        return True  # Windows has no setting for a program that never notified before


def show(title: str, body: str) -> None:
    """Raises OSError if Windows refuses it or the user turned TrapAI's notifications off."""
    _register()
    with _runtime() as windows:
        document = windows.new("Windows.Data.Xml.Dom.XmlDocument")
        windows.call(windows.cast(document, _XML_IO), _LOAD_XML,
                     windows.text(content(title, body)))
        toast = windows.get(
            windows.factory("Windows.UI.Notifications.ToastNotification", _TOAST_FACTORY),
            _CREATE_TOAST, windows.cast(document, _XML))
        notifier = windows.get(windows.factory(_MANAGER_NAME, _MANAGER), _NOTIFIER_FOR,
                               windows.text(APP_ID))
        windows.call(notifier, _SHOW, toast)
        if not _allowed(windows, notifier):
            raise OSError("notifications are turned off in the Windows settings")


def enabled() -> bool:
    """False if the user turned notifications off, for TrapAI or for everything."""
    try:
        _register()
        with _runtime() as windows:
            notifier = windows.get(windows.factory(_MANAGER_NAME, _MANAGER), _NOTIFIER_FOR,
                                   windows.text(APP_ID))
            return _allowed(windows, notifier)
    except OSError:
        return False


def waiting() -> int:
    """How many of TrapAI's notifications are in the notification list now."""
    with _runtime() as windows:
        history = windows.get(windows.factory(_MANAGER_NAME, _MANAGER_2), _GET_HISTORY)
        found = windows.get(windows.cast(history, _HISTORY_2), _HISTORY_FOR,
                            windows.text(APP_ID))
        return windows.number(found, _COUNT)


def remove() -> None:
    """Clear TrapAI's notifications and its name from Windows."""
    import winreg

    try:
        with _runtime() as windows:
            history = windows.get(windows.factory(_MANAGER_NAME, _MANAGER_2), _GET_HISTORY)
            windows.call(history, _CLEAR_FOR, windows.text(APP_ID))
    except OSError:
        pass  # nothing was ever shown
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"{_KEY}\{APP_ID}")
    except FileNotFoundError:
        pass
