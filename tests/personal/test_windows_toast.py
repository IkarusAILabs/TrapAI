import time
import xml.etree.ElementTree as ElementTree

import pytest
from conftest import WINDOWS
from trapai_personal import notify, windows_toast
from trapai_personal.cli import main
from trapai_personal.config import Home

HOSTILE = '</text><image src="http://evil.example/x.png"/><text>& \x00\x1b[31m \ud800 🪤 "%s"'


@pytest.mark.parametrize("text", [HOSTILE, "x" * 5000, "", "two\nlines"])
def test_text_never_becomes_markup(text):
    root = ElementTree.fromstring(windows_toast.content(text, text))
    assert [e.tag for e in root.iter()] == ["toast", "visual", "binding", "text", "text"]
    assert len(root.find(".//text").text or "") <= 500


@pytest.fixture
def windows():
    if not WINDOWS:
        pytest.skip("Windows behaviour")
    windows_toast.remove()
    yield windows_toast
    windows_toast.remove()


def count(expected):
    end = time.monotonic() + 10
    while windows_toast.waiting() != expected and time.monotonic() < end:
        time.sleep(0.2)
    return windows_toast.waiting()


def test_notifications_stay_in_the_list(windows):
    """The test machine has Do Not Disturb on, which must not lose them."""
    assert notify.can_notify()
    assert notify.send_desktop("TrapAI test", "First")
    assert notify.send_desktop(HOSTILE, HOSTILE)
    assert count(2) == 2


def test_uninstall_removes_notifications_and_the_name(windows, tmp_path):
    import winreg

    home = Home(tmp_path / "h")
    home.create()
    assert notify.send_desktop("TrapAI test", "x") and count(1) == 1
    assert main(["--home", str(home.directory), "uninstall", "--yes"]) == 0
    assert count(0) == 0
    with pytest.raises(FileNotFoundError):
        winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                       rf"{windows_toast._KEY}\{windows_toast.APP_ID}")


def test_a_refusal_does_not_stop_the_monitor(windows, monkeypatch):
    def refuse(*_):
        raise OSError("off")

    monkeypatch.setattr(windows_toast, "show", refuse)
    assert notify.send_desktop("TrapAI test", "x") is False
