import os
import signal
import subprocess
import sys
import time

import pytest
from conftest import READER, read_with_program
from trapai_core.models import (
    AttributionStatus,
    Confidence,
    DecoyType,
    Interaction,
    ProcessRef,
)
from trapai_core.sensors import WatchError, best_sensor
from trapai_core.sensors.polling import PollingSensor, access_times_work

KIND = DecoyType.DOCUMENT
WINDOWS_SEARCH = "SearchProtocolHost"


LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux behaviour")


@pytest.fixture
def sensor(need_naming, tmp_path):
    """The best sensor here, without what Windows Search does.

    Windows 11 opens new files by itself to index them. TrapAI is right to report that, but
    it can happen at any moment, so the tests leave out openings by exactly that program.
    """
    item = best_sensor(tmp_path)
    poll = item.poll

    def poll_others(seconds):
        end = time.monotonic() + seconds
        while True:
            left = max(0, end - time.monotonic())
            found = [o for o in poll(left) if not by_windows_search(o)]
            if found or not left:
                return found

    item.poll = poll_others
    yield item
    item.close()


def by_windows_search(observation):
    who = observation.attribution.process
    return sys.platform == "win32" and who is not None and who.name == WINDOWS_SEARCH


def collect(sensor, seconds=1.0):
    found, end = [], time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        found += sensor.poll(left)
    return found


@pytest.fixture
def decoy(tmp_path):
    path = tmp_path / "decoy.txt"
    path.write_text("hello\n")
    return path


def test_names_every_short_lived_reader(sensor, decoy):
    """The second open matters: re-arming must keep the signal aimed at the sensor.

    On Windows, another program can open files at the same instant. TrapAI then names the
    reader with less confidence, or lists both. It must never name the wrong one.
    """
    sensor.watch("d", KIND, decoy)
    certain = 0
    for _ in range(20):
        child = subprocess.Popen(read_with_program(decoy), stdout=subprocess.PIPE)
        assert child.communicate()[0].strip() == b"hello"  # the reader is not disturbed
        found = sensor.poll(3)
        assert [o.interaction for o in found] == [Interaction.OPENED]
        who = found[0].attribution
        if who.status is AttributionStatus.ATTRIBUTED:
            assert who.process.pid == child.pid and who.process.name == READER
            assert os.getpid() in [p.pid for p in who.ancestors]
            certain += who.confidence is Confidence.HIGH
        else:
            assert (child.pid, READER) in [(p.pid, p.name) for p in who.candidates]
        time.sleep(0.05)  # the lock is taken again once the reader has closed the file
    assert certain >= (15 if sys.platform == "win32" else 20)


def test_tells_decoys_apart(sensor, tmp_path):
    paths = [tmp_path / f"{i}" for i in range(4)]
    for path in paths:
        path.write_text("x")
        sensor.watch(path.name, KIND, path)
    children = {p.name: subprocess.Popen(read_with_program(p), stdout=subprocess.DEVNULL)
                for p in paths}
    for child in children.values():
        child.wait()
    found = collect(sensor)
    assert {o.decoy_id: o.attribution.process.pid for o in found} == {
        name: child.pid for name, child in children.items()}


@pytest.mark.skipif(sys.platform != "win32", reason="on Linux one can stay unnamed")
def test_programs_that_open_a_decoy_together_are_noticed(sensor, decoy):
    """While the first is being named, others can start waiting for the same file.

    An instant remains in which one can slip through, so this allows some misses. Usually 0
    to 5 of 40 are missed on a slow computer. Without the last look before the release, it
    would be far more.
    """
    sensor.watch("d", KIND, decoy)
    expected, seen = set(), set()
    for gap in (0, 0.003, 0.006, 0.01) * 5:
        children = []
        for _ in range(2):
            children.append(subprocess.Popen(read_with_program(decoy), stdout=subprocess.DEVNULL))
            time.sleep(gap)
        for child in children:
            child.wait()
        for found in collect(sensor, 0.2):
            who = found.attribution
            seen |= {p.pid for p in (who.process, *who.candidates) if p}
        expected |= {child.pid for child in children}
    assert len(expected - seen) <= 8, f"{len(expected - seen)} of {len(expected)} missed"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows behaviour")
def test_windows_sees_who_joins_while_the_decoy_cannot_be_locked(sensor, decoy):
    code = "import sys; f=open(sys.argv[1]); print(1, flush=True); input()"

    def hold():
        child = subprocess.Popen([sys.executable, "-c", code, decoy], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE)
        child.stdout.readline()
        return child

    sensor.watch("d", KIND, decoy)
    first = hold()
    assert [o.attribution.process.pid for o in collect(sensor, 0.5)] == [first.pid]
    for _ in range(200):
        os.stat(decoy)  # looking is not opening
    second = hold()
    found = collect(sensor, 0.5)
    assert [o.attribution.process.pid for o in found] == [second.pid]  # once, not repeatedly
    assert found[0].attribution.confidence is Confidence.MEDIUM
    for child in (first, second):
        child.communicate(b"\n")
    time.sleep(0.2)
    third = subprocess.Popen(read_with_program(decoy), stdout=subprocess.DEVNULL)
    third.wait()
    found = collect(sensor, 0.5)
    assert [o.attribution.process.pid for o in found] == [third.pid]
    assert "paused this program" in found[0].attribution.reason  # the lock is back


@LINUX  # Windows can miss very short ones: a documented limit
def test_an_open_while_another_reader_holds_the_file_is_still_detected(sensor, decoy):
    sensor.watch("d", KIND, decoy)
    holder = subprocess.Popen([sys.executable, "-c", "import sys; f=open(sys.argv[1]); input()",
                               decoy], stdin=subprocess.PIPE)
    assert sensor.poll(3)[0].attribution.process.pid == holder.pid
    subprocess.run(["cat", decoy], stdout=subprocess.DEVNULL, check=True)
    assert sensor.poll(3)[0].interaction is Interaction.OPENED
    holder.communicate(b"\n")
    time.sleep(0.2)
    child = subprocess.Popen(read_with_program(decoy), stdout=subprocess.DEVNULL)  # lease is back
    child.wait()
    assert sensor.poll(3)[0].attribution.process.pid == child.pid


def test_reports_change_and_deletion(sensor, decoy):
    sensor.watch("d", KIND, decoy)
    code = "import sys; open(sys.argv[1], 'a').write('more')"
    subprocess.run([sys.executable, "-c", code, decoy], check=True)
    assert {o.interaction for o in collect(sensor)} == {Interaction.OPENED, Interaction.MODIFIED}
    subprocess.run([sys.executable, "-c", "import os,sys; os.unlink(sys.argv[1])", decoy],
                   check=True)
    assert collect(sensor)[-1].interaction is Interaction.DELETED  # Windows also sees an open


def test_the_sensor_recovers_after_a_long_reader(sensor, decoy):
    sensor.watch("d", KIND, decoy)
    holder = subprocess.Popen([sys.executable, "-c", "import sys; f=open(sys.argv[1]); input()",
                               decoy], stdin=subprocess.PIPE)
    assert sensor.poll(3)[0].attribution.process.pid == holder.pid
    holder.communicate(b"\n")
    time.sleep(0.2)
    child = subprocess.Popen(read_with_program(decoy), stdout=subprocess.DEVNULL)
    child.wait()
    assert sensor.poll(3)[0].attribution.process.pid == child.pid


def test_looking_without_opening_is_not_reported(sensor, decoy):
    sensor.watch("d", KIND, decoy)
    code = "import os,sys; os.stat(sys.argv[1]); os.listdir(os.path.dirname(sys.argv[1]))"
    child = subprocess.Popen([sys.executable, "-c", code, decoy])
    assert child.wait(20) == 0
    # If another program was active as well, Windows Search is only listed as possible.
    assert [o for o in collect(sensor) if not (
        sys.platform == "win32"
        and WINDOWS_SEARCH in [p.name for p in o.attribution.candidates]
        and child.pid not in [p.pid for p in o.attribution.candidates])] == []


@LINUX
def test_non_blocking_open_is_reported_as_an_attempt(sensor, decoy):
    sensor.watch("d", KIND, decoy)
    code = "import os,sys\ntry: os.open(sys.argv[1], os.O_RDONLY|os.O_NONBLOCK)\n" \
           "except BlockingIOError: sys.exit(7)"
    assert subprocess.run([sys.executable, "-c", code, decoy]).returncode == 7
    found = collect(sensor, 2)
    assert [o.interaction for o in found] == [Interaction.OPEN_ATTEMPTED]
    assert found[0].attribution.process is None
    assert "did not wait" in found[0].attribution.reason


def test_command_lines_are_not_collected(sensor, decoy):
    sensor.watch("d", KIND, decoy)
    subprocess.run([sys.executable, "-c", "open(__import__('sys').argv[1])", decoy,
                    "--api-key=TOPSECRET"], check=True)
    assert "TOPSECRET" not in repr(sensor.poll(3))


MONITOR = """
import sys, time
from pathlib import Path
from trapai_core.models import DecoyType
from trapai_core.sensors import best_sensor
sensor = best_sensor(Path(sys.argv[1]).parent)
sensor.watch("d", DecoyType.DOCUMENT, Path(sys.argv[1]))
print("ready", flush=True)
time.sleep(60)
"""


# A program with its own lease that pauses readers of its own file for 5 ms.
OTHER_LEASE = """
import fcntl, os, signal, sys, time
signal.signal(signal.SIGIO, signal.SIG_IGN)
open(sys.argv[1], "w").write("x")
fd = os.open(sys.argv[1], os.O_RDONLY)
print("ready", flush=True)
while True:
    try:
        if fcntl.fcntl(fd, fcntl.F_GETLEASE) != fcntl.F_WRLCK:
            time.sleep(0.005)
            try:
                fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
            except OSError:
                pass
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
    except OSError:
        pass
    time.sleep(0.001)
"""


@pytest.fixture
def other_monitor(need_naming, decoy):
    monitor = subprocess.Popen([sys.executable, "-c", MONITOR, decoy], stdout=subprocess.PIPE,
                               env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)})
    assert monitor.stdout.readline().strip() == b"ready"
    yield monitor
    monitor.kill()
    monitor.wait()


def test_a_dead_monitor_does_not_block_readers(other_monitor, decoy):
    other_monitor.kill()
    other_monitor.wait()
    assert subprocess.run(read_with_program(decoy), capture_output=True,
                          timeout=10).stdout.strip() == b"hello"


@LINUX
def test_a_second_monitor_never_causes_a_wrong_name(tmp_path, need_naming):
    """Two monitors pause programs at the same time. Each must name only its own."""
    from trapai_core.sensors.linux_lease import LeaseSensor

    pairs = [(LeaseSensor(), tmp_path / name, set()) for name in "ab"]
    relay = subprocess.Popen([sys.executable, "-c", OTHER_LEASE, tmp_path / "other"],
                             stdout=subprocess.PIPE)
    assert relay.stdout.readline().strip() == b"ready"
    try:
        for watcher, path, _ in pairs:
            path.write_text("x")
            watcher.watch("d", KIND, path)
        for _ in range(15):
            children = [subprocess.Popen(["cat", path], stdout=subprocess.DEVNULL)
                        for path in (*(p for _, p, _ in pairs), tmp_path / "other")]
            for (_, _, own), child in zip(pairs, children, strict=False):
                own.add(child.pid)
            for child in children:
                child.wait()
        for watcher, _, own in pairs:
            named = {o.attribution.process.pid for o in collect(watcher) if o.attribution.process}
            assert named and named <= own
    finally:
        relay.kill()
        relay.wait()
        for watcher, _, _ in pairs:
            watcher.close()


WINDOWS = pytest.mark.skipif(sys.platform != "win32", reason="Windows behaviour")

# Opens its own decoy again and again, and says for each open what TrapAI made of it.
MONITOR_WITH_READER = """
import subprocess, sys, time
from pathlib import Path
from trapai_core.models import DecoyType
from trapai_core.sensors import best_sensor
path = Path(sys.argv[1])
path.write_text("x")
sensor = best_sensor(path.parent)
sensor.watch("d", DecoyType.DOCUMENT, path)
print("ready", flush=True)
sys.stdin.readline()
for _ in range(int(sys.argv[2])):
    child = subprocess.Popen(["cmd", "/c", "type", str(path)], stdout=subprocess.DEVNULL)
    found = [o.attribution for o in sensor.poll(5)]
    child.wait()
    found = [a for a in found if not (a.process and a.process.name == "SearchProtocolHost")]
    named = {a.process.pid for a in found if a.process}
    listed = {p.pid for a in found for p in a.candidates}
    print("right" if named == {child.pid} else "WRONG" if named else
          "listed" if child.pid in listed else "unnamed" if found else "missed", flush=True)
    time.sleep(0.02)
sensor.close()
"""


@WINDOWS
def test_several_monitors_never_name_each_others_programs(need_naming, tmp_path):
    monitors = [subprocess.Popen(
        [sys.executable, "-c", MONITOR_WITH_READER, tmp_path / f"{i}.txt", "15"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)}) for i in range(4)]
    for monitor in monitors:
        assert monitor.stdout.readline().strip() == "ready"
    for monitor in monitors:
        monitor.stdin.write("go\n")
        monitor.stdin.flush()
    results = [line for m in monitors for line in m.communicate(timeout=60)[0].split()]
    assert len(results) == 60 and "WRONG" not in results, results
    assert results.count("right") >= 50, results


@WINDOWS
def test_without_its_turn_a_monitor_names_nobody(sensor, decoy):
    from trapai_core.sensors.windows_turn import Turn

    sensor.watch("d", KIND, decoy)
    other = Turn()  # held by this thread, while the sensor has its own
    assert other.take(1)
    try:
        child = subprocess.Popen(read_with_program(decoy), stdout=subprocess.PIPE)
        assert child.communicate(timeout=10)[0].strip() == b"hello"  # let go all the same
        found = [o.attribution for o in collect(sensor, 2)]
        assert found and all(who.process is None for who in found)
        assert child.pid in [p.pid for who in found for p in who.candidates]
    finally:
        other.give_back()
        other.close()
    for _ in range(3):  # its turn again: Windows Search may get in the way once
        child = subprocess.Popen(read_with_program(decoy), stdout=subprocess.DEVNULL)
        child.wait()
        if child.pid in [o.attribution.process.pid for o in collect(sensor)
                         if o.attribution.process]:
            return
    pytest.fail("the monitor did not name anyone after it got its turn again")


@LINUX
def test_killing_a_hung_monitor_frees_a_paused_reader(other_monitor, decoy):
    other_monitor.send_signal(signal.SIGSTOP)
    reader = subprocess.Popen(["cat", decoy], stdout=subprocess.PIPE)
    time.sleep(0.2)
    assert reader.poll() is None  # paused
    other_monitor.kill()
    assert reader.communicate(timeout=5)[0] == b"hello\n"


def test_missing_file_is_an_error_not_silence(sensor, tmp_path):
    with pytest.raises(WatchError):
        sensor.watch("d", KIND, tmp_path / "nope")
    with pytest.raises(WatchError):
        PollingSensor(tmp_path).watch("d", KIND, tmp_path / "nope")


def test_polling_detects_read_change_and_deletion(tmp_path, decoy):
    """Windows Search can read a new file at any moment, and this sensor cannot tell who did.

    So on Windows an extra read is no fault. Everything else must be exactly as expected.
    """
    sensor = PollingSensor(tmp_path, interval=0.05)
    sensor.watch("d", KIND, decoy)

    def without_extra_reads(seconds):
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            kinds = [o.interaction for o in sensor.poll(left)]
            if kinds and not (sys.platform == "win32" and kinds == [Interaction.CONTENT_READ]):
                return kinds
        return []

    assert without_extra_reads(0.1) == []
    assert sensor.capabilities.detects_open == access_times_work(tmp_path)
    if sensor.capabilities.detects_open:
        for _ in range(2):  # the second read must be seen as well
            decoy.read_text()
            found = sensor.poll(1)
            assert [o.interaction for o in found] == [Interaction.CONTENT_READ]
            assert found[0].attribution.process is None
    decoy.write_text("changed")
    assert without_extra_reads(1) == [Interaction.MODIFIED]
    decoy.unlink()
    assert without_extra_reads(1) == [Interaction.DELETED]
    assert sensor.poll(0.1) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows behaviour")
def test_windows_does_not_guess(monkeypatch, tmp_path):
    from trapai_core.processes import windows
    from trapai_core.processes.windows import Entry, Waiter
    from trapai_core.sensors.windows_oplock import OplockSensor

    monkeypatch.setattr(windows, "describe", lambda e: ProcessRef(e.pid, "1", e.name))
    seen = {pid: Entry(pid, 0, 1, f"p{pid}", {}) for pid in (10, 20)}
    one, two = Waiter(10, 1, 5, True), Waiter(20, 2, 5, True)
    details = {w: (windows.describe(seen[w.pid]), ()) for w in (one, two)}

    def explain(opening, resumed):
        return OplockSensor._explain(opening, resumed, details, seen, 1.0)

    assert explain([one], [one]).confidence is Confidence.HIGH
    likely = explain([one, two], [two])
    assert likely.process.pid == 20 and likely.confidence is Confidence.MEDIUM
    unclear = explain([one, two], [one, two])
    assert unclear.process is None and {c.pid for c in unclear.candidates} == {10, 20}
    assert explain([one], []).status is AttributionStatus.UNATTRIBUTED
    monkeypatch.setattr(windows, "CAN_SEE_CALLS", False)
    sensor = OplockSensor()
    sensor.close()
    assert not sensor.capabilities.attributes_process
