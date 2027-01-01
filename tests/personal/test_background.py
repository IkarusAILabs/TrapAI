"""Running without a window, restarting, stopping, and starting at login.

Every test uses its own data folder. The login tests also use their own home folder,
or on Windows their own registry key, so they never touch the real login settings.
"""

import os
import plistlib
import sqlite3
import subprocess
import sys
import tempfile
import time
import venv
from pathlib import Path

import pytest
from conftest import ROOT, WINDOWS, freeze, read_with_program
from trapai_core import processes
from trapai_core.evidence import EvidenceStore
from trapai_core.models import DecoyType
from trapai_personal import background
from trapai_personal.cli import main
from trapai_personal.config import Home
from trapai_personal.service import Workspace


@pytest.fixture
def short_path():
    """Windows runs login entries of at most 260 characters, and tmp_path is long."""
    with tempfile.TemporaryDirectory(prefix="t", ignore_cleanup_errors=True) as name:
        yield Path(name)


@pytest.fixture
def home(short_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(sys.path))
    item = Home(short_path / "home")
    config = item.create()
    config.notifications = False
    item.save(config)
    yield item
    if item.exists and background.running(item):
        assert background.stop(item)


@pytest.fixture
def login(tmp_path, monkeypatch):
    """A private place for login settings."""
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "user/.config"))
    monkeypatch.setattr(background, "_RUN_KEY", r"Software\TrapAI-Test\Run")
    yield
    if WINDOWS:
        import winreg

        for key in (r"Software\TrapAI-Test\Run", r"Software\TrapAI-Test"):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
            except FileNotFoundError:
                pass


@pytest.fixture
def installed(short_path, monkeypatch):
    """An environment where TrapAI is found without PYTHONPATH, as after pip install."""
    folder = short_path / "env"
    venv.create(folder, with_pip=False, symlinks=not WINDOWS)
    site = next(folder.glob("Lib/site-packages" if WINDOWS else "lib/python*/site-packages"))
    (site / "trapai.pth").write_text(f"{ROOT / 'core/src'}\n{ROOT / 'personal/src'}\n")
    python = folder / ("Scripts/python.exe" if WINDOWS else "bin/python")
    monkeypatch.setattr(sys, "executable", str(python))
    return python


def audit(home):
    store = EvidenceStore(home.directory / "evidence")
    try:
        return [r.payload["action"] for r in store.records("audit")][::-1]
    finally:
        store.close()


def wait_for(check, seconds=20):
    end = time.monotonic() + seconds
    while not (value := check()):
        assert time.monotonic() < end, "timed out"
        time.sleep(0.1)
    return value


def test_start_watch_and_stop(home, tmp_path, need_naming, capsys):
    workspace = Workspace(home)
    decoy = workspace.decoys.deploy_file(DecoyType.DOCUMENT, tmp_path / "a.md")
    workspace.close()
    assert main(["--home", str(home.directory), "start"]) == 0
    assert main(["--home", str(home.directory), "start"]) == 1  # only one at a time
    wait_for(lambda: "monitor.started" in audit(home))
    time.sleep(1)
    subprocess.run(read_with_program(decoy.location), stdout=subprocess.DEVNULL, check=True)

    def alerts():
        capsys.readouterr()
        main(["--home", str(home.directory), "alerts"])
        return "opened a decoy document" in capsys.readouterr().out

    wait_for(alerts)
    assert main(["--home", str(home.directory), "uninstall", "--yes"]) == 1
    assert "trapai stop" in capsys.readouterr().err
    assert main(["--home", str(home.directory), "stop"]) == 0
    assert not background.running(home) and not background.stop_requested(home)
    assert audit(home)[-1] == "monitor.stopped"  # a clean end, so no false warning later
    assert main(["--home", str(home.directory), "stop"]) == 0  # nothing to do


@pytest.mark.skipif(not WINDOWS, reason="Windows notifications")
def test_an_alert_from_the_background_reaches_the_user(home, tmp_path, need_naming):
    from trapai_personal import windows_toast

    windows_toast.remove()
    config = home.load()
    config.notifications = True
    home.save(config)
    workspace = Workspace(home)
    decoy = workspace.decoys.deploy_file(DecoyType.DOCUMENT, tmp_path / "a.md")
    workspace.close()
    assert main(["--home", str(home.directory), "start"]) == 0
    wait_for(lambda: "monitor.started" in audit(home))
    time.sleep(1)
    assert windows_toast.waiting() == 0
    subprocess.run(read_with_program(decoy.location), stdout=subprocess.DEVNULL, check=True)
    try:
        assert wait_for(windows_toast.waiting) == 1
    finally:
        assert background.stop(home)
        windows_toast.remove()


@pytest.fixture
def supervisor(home):
    code = ("import sys; from pathlib import Path; from trapai_personal.config import Home; "
            "from trapai_personal import background as b; "
            "sys.exit(b.supervise(Home(Path(sys.argv[1])), first_delay=0.5))")
    item = subprocess.Popen([sys.executable, "-c", code, home.directory])
    yield item
    # A test can end before this has started, and then there is nothing to stop yet.
    wait_for(lambda: item.poll() is not None or background.monitor_running(home))
    if item.poll() is None:
        assert background.stop(home)
        item.wait(10)


def children(pid):
    return [p for p in processes.pids()
            if (up := processes.ancestors(p)) and pid in [a.pid for a in up]
            and "python" in (processes.inspect(p) or up[0]).name.lower()]


@pytest.mark.skipif(not processes.SUPPORTED, reason="cannot find the monitor's process here")
def test_a_killed_monitor_is_started_again_and_it_is_reported(home, supervisor):
    wait_for(lambda: "monitor.started" in audit(home))
    first = children(supervisor.pid)
    for pid in first:
        try:
            os.kill(pid, 9)  # on Windows this ends the program too
        except OSError:
            pass
    wait_for(lambda: audit(home).count("monitor.started") == 2)
    seen = audit(home)
    assert seen.index("monitor.restarting") < seen.index("monitor.gap")
    assert background.stop(home) and supervisor.wait(10) == 0
    assert audit(home)[-1] == "monitor.stopped"


@pytest.mark.skipif(not WINDOWS, reason="only Windows has the watchdog")
def test_a_frozen_monitor_is_started_again(home, supervisor, need_naming):
    wait_for(lambda: "monitor.started" in audit(home))
    time.sleep(1)
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.OpenProcess.restype = ctypes.c_void_p

    class Program:
        pass

    for pid in children(supervisor.pid):
        if "windows_watchdog" not in processes.inspect(pid).script:
            Program._handle = kernel32.OpenProcess(0x1F0FFF, False, pid)
            freeze(Program)
    wait_for(lambda: audit(home).count("monitor.started") == 2, 40)


def test_stopping_works_while_waiting_to_restart(home, monkeypatch):
    class Failing:
        returncode = 1

        def poll(self):
            return 1

    started = []
    # The history cannot be opened either. That must not stop the restarts.
    monkeypatch.setattr("trapai_personal.service.Workspace",
                        lambda home: (_ for _ in ()).throw(sqlite3.OperationalError("busy")))
    monkeypatch.setattr(background.subprocess, "Popen", lambda *a, **k: started.append(a)
                        or Failing())
    monkeypatch.setattr(background.signal, "signal", lambda *a: None)
    monkeypatch.setattr(background.time, "sleep",
                        lambda s: background.request_stop(home) if len(started) == 3 else None)
    assert background.supervise(home, first_delay=0.01) == 0
    assert len(started) == 3 and not background.stop_requested(home)
    assert "--restarted" not in started[0][0] and "--restarted" in started[1][0]


def test_looking_never_stops_a_monitor_from_starting(home):
    import threading

    done = threading.Event()

    def look():
        while not done.is_set():
            background.monitor_running(home)

    thread = threading.Thread(target=look)
    thread.start()
    try:
        for _ in range(50):
            os.close(background.take_lock(home, "monitor.lock"))
    finally:
        done.set()
        thread.join()


def test_login_entry_runs_trapai(home, login, installed, monkeypatch):
    """Run the stored entry as the system would: no PYTHONPATH, another folder."""
    monkeypatch.delenv("PYTHONPATH")
    assert main(["--home", str(home.directory), "autostart", "on", "--yes"]) == 0
    assert background.starts_at_login(home)
    entry = background._read_entry()
    if WINDOWS:
        command = entry.decode()
    elif sys.platform == "darwin":
        command = plistlib.loads(entry)["ProgramArguments"]
    else:
        import shlex

        line = next(x for x in entry.decode().splitlines() if x.startswith("Exec="))
        command = shlex.split(line.removeprefix("Exec="))
    trapai = subprocess.Popen(command, cwd=ROOT)
    wait_for(lambda: background.monitor_running(home))
    wait_for(lambda: "monitor.started" in audit(home))
    assert background.stop(home) and trapai.wait(10) == 0
    assert main(["--home", str(home.directory), "autostart", "off"]) == 0
    assert background._read_entry() is None


def test_login_needs_consent_and_an_installed_trapai(home, login, monkeypatch, capsys):
    arguments = ["--home", str(home.directory), "autostart", "on"]
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    looked = []
    monkeypatch.setattr("trapai_personal.cli.can_notify", lambda: looked.append(1))
    assert main(arguments) == 1 and background._read_entry() is None
    assert not looked  # on Windows, looking stores a name in the registry
    monkeypatch.setattr(background.subprocess, "run", lambda *a, **k:
                        subprocess.CompletedProcess(a, 1))
    assert main([*arguments, "--yes"]) == 1 and background._read_entry() is None
    assert "must be installed" in capsys.readouterr().err


def test_uninstall_removes_only_its_own_login_entry(home, login, installed, short_path):
    other = Home(short_path / "home2")  # a name that starts the same
    other.create()
    background.enable_at_login(other)
    with pytest.raises(background.BackgroundError):
        background.enable_at_login(home)
    assert main(["--home", str(home.directory), "uninstall", "--yes"]) == 0
    assert not home.directory.exists() and background.starts_at_login(other)
    assert main(["--home", str(other.directory), "uninstall", "--yes"]) == 0
    assert background._read_entry() is None


@pytest.mark.skipif(not WINDOWS, reason="Windows limit")
def test_a_path_too_long_for_windows_is_refused(login, installed, tmp_path):
    with pytest.raises(background.BackgroundError, match="too long"):
        background.enable_at_login(Home(tmp_path / ("x" * 200)))
    assert background._read_entry() is None


@pytest.mark.skipif(WINDOWS or sys.platform == "darwin", reason="Linux desktop entry")
@pytest.mark.parametrize("name", ['a"b', "a$b", "a`b", "a%b", "a\\b", "a\nExec=evil"])
def test_paths_cannot_change_the_login_command(name, tmp_path, login, installed):
    home = Home(tmp_path / name)
    with pytest.raises(background.BackgroundError):
        background.enable_at_login(home)
    assert background._read_entry() is None
