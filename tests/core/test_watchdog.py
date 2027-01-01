"""The Windows watchdog: a frozen TrapAI must not hold up other programs."""

import os
import subprocess
import sys
import time

import pytest
from conftest import ROOT, freeze, read_with_program
from trapai_core import processes

WATCHDOG = ROOT / "core/src/trapai_core/sensors/windows_watchdog.py"

MONITOR = """
import queue, sys, time
from pathlib import Path
from trapai_core.models import DecoyType
from trapai_core.sensors import best_sensor, windows_oplock
from trapai_personal.helper import start_helper

mode, path = sys.argv[1], Path(sys.argv[2])
windows_oplock._FREEZE_LIMIT, windows_oplock._HELPER_RETRY = 2, 0
sensor = best_sensor(path.parent, start_helper)
sensor.watch("d", DecoyType.DOCUMENT, path)
first = sensor._helper
if mode == "restart":
    first.kill()
    time.sleep(1.5)
    assert sensor._helper is not first and sensor._helper.poll() is None
print(sensor._helper.pid, flush=True)
if mode == "stuck":  # only the sensor hangs; the rest of the program is fine
    sensor._commands.put((lambda: time.sleep(60), queue.Queue()))
if mode == "close":
    sensor.close()
    assert sensor._helper.poll() is not None
    print("closed", flush=True)
time.sleep(60)
"""


def test_only_the_watchdog_can_end_a_program():
    for path in (ROOT / "core/src").rglob("*.py"):
        assert path == WATCHDOG or "TerminateProcess(" not in path.read_text(), path


@pytest.fixture
def start(need_naming, tmp_path):
    if sys.platform != "win32":
        pytest.skip("Windows behaviour")
    running = []

    def run(mode):
        decoy = tmp_path / "decoy.txt"
        decoy.write_text("hello")
        monitor = subprocess.Popen([sys.executable, "-c", MONITOR, mode, decoy],
                                   stdout=subprocess.PIPE,
                                   env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)})
        running.append(monitor)
        return monitor, int(monitor.stdout.readline()), decoy

    yield run
    for monitor in running:
        monitor.kill()
        monitor.wait()


def ends(pid, seconds=4):
    end = time.monotonic() + seconds
    while processes.inspect(pid) and time.monotonic() < end:
        time.sleep(0.1)
    return processes.inspect(pid) is None


def test_a_frozen_monitor_is_closed_and_the_reader_continues(start):
    monitor, helper, decoy = start("normal")
    freeze(monitor)
    reader = subprocess.Popen(read_with_program(decoy), stdout=subprocess.PIPE)
    time.sleep(0.5)
    assert reader.poll() is None  # really held up
    assert reader.communicate(timeout=15)[0].strip() == b"hello"
    assert monitor.wait(5) == 75 and ends(helper)


def test_a_hung_sensor_counts_as_frozen(start):
    monitor, helper, _ = start("stuck")
    assert monitor.wait(15) == 75 and ends(helper)


def test_a_healthy_monitor_is_left_alone_and_the_helper_ends_with_it(start):
    monitor, helper, _ = start("restart")  # also: a stopped helper is replaced
    time.sleep(5)  # more than twice the limit
    assert monitor.poll() is None and processes.inspect(helper)
    monitor.kill()
    assert ends(helper)


def test_closing_the_sensor_ends_the_helper(start):
    monitor, helper, _ = start("close")
    assert monitor.stdout.readline().strip() == b"closed" and ends(helper)
    time.sleep(3)
    assert monitor.poll() is None  # the program itself carries on
