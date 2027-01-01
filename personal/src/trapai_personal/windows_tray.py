"""Windows notifications, shown through a small TrapAI icon next to the clock.

Windows shows a notification only for a program that has such an icon. TrapAI keeps
the icon for as long as it watches, so the user can also see that it is running.

The text is handed to Windows as plain data. No script or other program is involved.
"""

from __future__ import annotations

import ctypes
import os
import threading
from ctypes import wintypes
from typing import Any

_TIP = "TrapAI is watching your decoys"
_ADD, _MODIFY, _DELETE = 0, 1, 2
_HAS_MESSAGE, _HAS_ICON, _HAS_TIP, _HAS_TEXT = 1, 2, 4, 16
_WARNING_SIGN = 2
_CALLBACK = 0x8001  # the message Windows sends when something happens to the icon
_SHOWN = 0x402  # the notification is on the screen now
_CLOSE, _DESTROY = 0x10, 0x02
_SIZE = 32  # icon width and height


def shorten(text: str, units: int) -> str:
    """Cut to what fits. Windows counts UTF-16 units and needs one for the end."""
    data = text.encode("utf-16-le", "replace")
    if len(data) // 2 < units:
        return text
    return data[:(units - 2) * 2].decode("utf-16-le", "ignore") + "…"


def _pixels() -> bytes:
    """A ring with a dot, in TrapAI's orange. Drawn here, so there is no image file."""
    found = bytearray()
    for y in range(_SIZE):
        for x in range(_SIZE):
            distance = ((x - 15.5) ** 2 + (y - 15.5) ** 2) ** 0.5
            inside = 10.5 <= distance <= 15 or distance <= 5
            found += b"\x1a\x7a\xf2\xff" if inside else b"\0\0\0\0"
    return bytes(found)


class _NotifyIconData(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON), ("szTip", ctypes.c_wchar * 128),
        ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
        ("szInfo", ctypes.c_wchar * 256), ("uVersion", wintypes.UINT),
        ("szInfoTitle", ctypes.c_wchar * 64), ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", wintypes.HICON)]


class Tray:
    """The icon and its notifications. All methods can be called from any thread."""

    def __init__(self) -> None:
        load: Any = ctypes.WinDLL  # type: ignore[attr-defined]
        procedure: Any = ctypes.WINFUNCTYPE(  # type: ignore[attr-defined]
            ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        class WindowClass(ctypes.Structure):
            _fields_ = [
                ("style", wintypes.UINT), ("lpfnWndProc", procedure),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

        self._window_class = WindowClass
        self._user32 = user32 = load("user32", use_last_error=True)
        self._shell32 = load("shell32", use_last_error=True)
        self._shell32.Shell_NotifyIconW.argtypes = [
            wintypes.DWORD, ctypes.POINTER(_NotifyIconData)]
        user32.CreateIcon.restype = wintypes.HICON
        user32.CreateIcon.argtypes = [
            wintypes.HINSTANCE, ctypes.c_int, ctypes.c_int, wintypes.BYTE, wintypes.BYTE,
            ctypes.c_char_p, ctypes.c_char_p]
        user32.DestroyIcon.argtypes = [wintypes.HICON]
        user32.RegisterClassW.argtypes = [ctypes.POINTER(WindowClass)]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
            wintypes.HMENU, wintypes.HINSTANCE, ctypes.c_void_p]
        user32.DefWindowProcW.restype = ctypes.c_ssize_t
        user32.DefWindowProcW.argtypes = [
            wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.PostMessageW.argtypes = user32.DefWindowProcW.argtypes
        for name in ("GetMessageW", "DispatchMessageW"):
            getattr(user32, name).argtypes = [
                ctypes.POINTER(wintypes.MSG),
                *([wintypes.HWND, wintypes.UINT, wintypes.UINT] if name == "GetMessageW" else [])]
        self._handler = procedure(self._on_message)  # kept: Windows calls it later
        self._taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")
        self._window: int | None = None
        self._icon: int | None = None
        self._lock = threading.Lock()
        self._shown = threading.Event()
        ready = threading.Event()
        self._thread = threading.Thread(
            target=self._main, args=(ready,), name="trapai-tray", daemon=True)
        self._thread.start()
        ready.wait(10)
        if not self._window:
            raise OSError("the notification icon could not be created")

    def send(self, title: str, body: str) -> bool:
        """True if Windows accepted it. Use :meth:`was_shown` to know if it appeared."""
        data = self._data(_HAS_TEXT)
        data.szInfoTitle = shorten(title, 64)
        data.szInfo = shorten(body, 256)
        data.dwInfoFlags = _WARNING_SIGN
        self._shown.clear()
        with self._lock:
            # The icon can be missing if the taskbar was not ready at login.
            return self._call(_MODIFY, data) or (self._add() and self._call(_MODIFY, data))

    def was_shown(self, timeout: float) -> bool:
        """False if it did not appear, for example because Do Not Disturb is on."""
        return self._shown.wait(timeout)

    def close(self) -> None:
        if self._window:
            self._user32.PostMessageW(self._window, _CLOSE, 0, 0)
            self._thread.join(timeout=5)

    def _data(self, flags: int) -> _NotifyIconData:
        return _NotifyIconData(
            cbSize=ctypes.sizeof(_NotifyIconData), hWnd=self._window, uID=1, uFlags=flags)

    def _call(self, action: int, data: _NotifyIconData) -> bool:
        return bool(self._shell32.Shell_NotifyIconW(action, ctypes.byref(data)))

    def _add(self) -> bool:
        data = self._data(_HAS_MESSAGE | _HAS_ICON | _HAS_TIP)
        data.uCallbackMessage, data.hIcon, data.szTip = _CALLBACK, self._icon, _TIP
        return self._call(_ADD, data)

    # Windows delivers messages to the thread that made the window.

    def _main(self, ready: threading.Event) -> None:
        user32, name = self._user32, f"TrapAI-{os.getpid()}-{id(self)}"
        try:
            self._icon = user32.CreateIcon(
                None, _SIZE, _SIZE, 1, 32, bytes(_SIZE * _SIZE // 8), _pixels())
            kind = self._window_class(lpfnWndProc=self._handler, lpszClassName=name)
            if user32.RegisterClassW(ctypes.byref(kind)):
                # Never made visible. Not a message-only window, because those are not
                # told when the taskbar restarts.
                self._window = user32.CreateWindowExW(
                    0, name, "TrapAI", 0, 0, 0, 0, 0, None, None, None, None)
            if self._window:
                with self._lock:
                    self._add()
        finally:
            ready.set()
        if not self._window:
            return
        message = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
            user32.DispatchMessageW(ctypes.byref(message))

    def _on_message(self, window: int, message: int, first: int, second: int) -> int:
        if message == _CALLBACK:
            if second & 0xFFFF == _SHOWN:
                self._shown.set()
            return 0
        if message == self._taskbar_created:
            with self._lock:
                self._add()
            return 0
        if message == _DESTROY:
            self._call(_DELETE, self._data(0))
            self._user32.DestroyIcon(self._icon)
            self._window = None
            self._user32.PostQuitMessage(0)
            return 0
        return int(self._user32.DefWindowProcW(window, message, first, second))


def taskbar_exists() -> bool:
    """False without a desktop, for example in a service."""
    find: Any = ctypes.WinDLL("user32").FindWindowW  # type: ignore[attr-defined]
    find.restype = wintypes.HWND
    return bool(find("Shell_TrayWnd", None))


_tray: Tray | None = None
_opening = threading.Lock()


def open_tray() -> Tray | None:
    """The one icon of this process. None if Windows did not allow it."""
    global _tray
    with _opening:
        if _tray is None:
            try:
                _tray = Tray()
            except OSError:
                return None
        return _tray


def close_tray() -> None:
    global _tray
    with _opening:
        if _tray:
            _tray.close()
        _tray = None
