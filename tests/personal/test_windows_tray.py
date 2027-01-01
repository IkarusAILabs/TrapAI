import json
import os
import subprocess
import sys
import threading

import pytest
from conftest import WINDOWS, start_program, stop_program
from trapai_personal import notify, windows_tray
from trapai_personal.config import Home


@pytest.mark.parametrize(("text", "units", "expected"), [
    ("short", 10, "short"), ("x" * 9, 10, "x" * 9), ("x" * 10, 10, "x" * 8 + "…"),
    ("🪤" * 5, 10, "🪤" * 4 + "…"), ("a" + "🪤" * 5, 10, "a" + "🪤" * 3 + "…"),
])
def test_text_is_cut_to_what_windows_can_hold(text, units, expected):
    assert windows_tray.shorten(text, units) == expected
    assert len(expected.encode("utf-16-le")) // 2 < units


@pytest.fixture
def tray():
    if not WINDOWS:
        pytest.skip("Windows behaviour")
    if not windows_tray.taskbar_exists():
        pytest.skip("no desktop here")
    item = windows_tray.open_tray()
    yield item
    windows_tray.close_tray()


def test_windows_accepts_notifications_from_any_thread(tray):
    assert notify.can_notify() and tray is windows_tray.open_tray()  # one icon only
    results = [notify.send_desktop("TrapAI test", "First")]
    hostile = "%s \" & calc.exe 🪤 <b>" * 50
    thread = threading.Thread(target=lambda: results.append(notify.send_desktop(hostile, hostile)))
    thread.start()
    thread.join(20)
    assert results == [True, True]


def test_a_missing_icon_is_added_again(tray):
    with tray._lock:
        assert tray._call(windows_tray._DELETE, tray._data(0))
    assert tray.send("TrapAI test", "The icon was gone")


def test_closing_removes_the_icon_and_its_thread(tray):
    windows_tray.close_tray()
    assert not tray._thread.is_alive() and not tray.send("TrapAI test", "Too late")


@pytest.mark.skipif(not WINDOWS, reason="Windows behaviour")
def test_without_a_desktop_nothing_breaks(monkeypatch):
    def refuse(self):
        raise OSError("no desktop")

    monkeypatch.setattr(windows_tray.Tray, "__init__", refuse)
    assert notify.send_desktop("TrapAI test", "x") is False
    with notify.watching_icon(True):
        pass


@pytest.mark.skipif(not WINDOWS, reason="Windows behaviour")
def test_the_monitor_shows_its_icon_and_stops_normally(tmp_path):
    home = Home(tmp_path / "h")
    home.create()
    assert json.loads((home.directory / "config.json").read_text())["notifications"] is True
    monitor = start_program(
        [sys.executable, "-m", "trapai_personal.cli", "--home", str(home.directory), "monitor"],
        env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)}, stdout=subprocess.PIPE,
        text=True)
    while "Note: If TrapAI freezes" not in monitor.stdout.readline():
        pass
    stop_program(monitor)
    assert "Monitoring stopped" in monitor.communicate(timeout=20)[0]
    assert monitor.returncode == 0
