import os
import signal
import subprocess
import sys
import time

import pytest
from trapai_core.models import AttributionStatus, DecoyType, Interaction
from trapai_core.sensors import WatchError
from trapai_core.sensors.polling import PollingSensor, access_times_work

KIND = DecoyType.DOCUMENT


@pytest.fixture
def lease(need_lease):
    from trapai_core.sensors.linux_lease import LeaseSensor

    sensor = LeaseSensor()
    yield sensor
    sensor.close()


def collect(sensor, seconds=0.5):
    found, end = [], time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        found += sensor.poll(left)
    return found


@pytest.fixture
def decoy(tmp_path):
    path = tmp_path / "decoy.txt"
    path.write_text("hello\n")
    return path


def test_names_every_short_lived_reader(lease, decoy):
    """The second open matters: re-arming must keep the signal aimed at the sensor."""
    lease.watch("d", KIND, decoy)
    for _ in range(20):
        child = subprocess.Popen(["cat", decoy], stdout=subprocess.PIPE)
        assert child.communicate()[0] == b"hello\n"  # the reader is not disturbed
        found = lease.poll(3)
        assert [o.interaction for o in found] == [Interaction.OPENED]
        who = found[0].attribution
        assert who.status is AttributionStatus.ATTRIBUTED and who.method == "file-lease"
        assert who.process.pid == child.pid and who.process.name == "cat"
        assert os.getpid() in [p.pid for p in who.ancestors]


def test_tells_decoys_apart(lease, tmp_path):
    paths = [tmp_path / f"{i}" for i in range(4)]
    for path in paths:
        path.write_text("x")
        lease.watch(path.name, KIND, path)
    children = {p.name: subprocess.Popen(["cat", p], stdout=subprocess.DEVNULL) for p in paths}
    for child in children.values():
        child.wait()
    found = collect(lease)
    assert {o.decoy_id: o.attribution.process.pid for o in found} == {
        name: child.pid for name, child in children.items()}


def test_an_open_while_another_reader_holds_the_file_is_still_detected(lease, decoy):
    lease.watch("d", KIND, decoy)
    holder = subprocess.Popen([sys.executable, "-c", "import sys; f=open(sys.argv[1]); input()",
                               decoy], stdin=subprocess.PIPE)
    assert lease.poll(3)[0].attribution.process.pid == holder.pid
    subprocess.run(["cat", decoy], stdout=subprocess.DEVNULL, check=True)
    assert lease.poll(3)[0].interaction is Interaction.OPENED
    holder.communicate(b"\n")
    time.sleep(0.2)
    child = subprocess.Popen(["cat", decoy], stdout=subprocess.DEVNULL)  # lease is back
    child.wait()
    assert lease.poll(3)[0].attribution.process.pid == child.pid


def test_reports_change_and_deletion(lease, decoy):
    lease.watch("d", KIND, decoy)
    subprocess.run(["sh", "-c", 'echo more >> "$0"', decoy], check=True)
    assert {o.interaction for o in collect(lease)} == {Interaction.OPENED, Interaction.MODIFIED}
    subprocess.run(["rm", decoy], check=True)
    assert [o.interaction for o in collect(lease)] == [Interaction.DELETED]


def test_non_blocking_open_is_reported_as_an_attempt(lease, decoy):
    lease.watch("d", KIND, decoy)
    code = "import os,sys\ntry: os.open(sys.argv[1], os.O_RDONLY|os.O_NONBLOCK)\n" \
           "except BlockingIOError: sys.exit(7)"
    assert subprocess.run([sys.executable, "-c", code, decoy]).returncode == 7
    found = collect(lease, 2)
    assert [o.interaction for o in found] == [Interaction.OPEN_ATTEMPTED]


def test_command_lines_are_not_collected(lease, decoy):
    lease.watch("d", KIND, decoy)
    subprocess.run([sys.executable, "-c", "open(__import__('sys').argv[1])", decoy,
                    "--api-key=TOPSECRET"], check=True)
    assert "TOPSECRET" not in repr(lease.poll(3))


def test_a_hung_or_dead_monitor_does_not_block_readers(need_lease, decoy):
    code = ("import sys,time; from pathlib import Path\n"
            "from trapai_core.sensors.linux_lease import LeaseSensor\n"
            "from trapai_core.models import DecoyType\n"
            "s=LeaseSensor(); s.watch('d',DecoyType.DOCUMENT,Path(sys.argv[1]))\n"
            "print('ready',flush=True); time.sleep(60)")
    monitor = subprocess.Popen([sys.executable, "-c", code, decoy], stdout=subprocess.PIPE,
                               env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)})
    monitor.stdout.readline()
    monitor.send_signal(signal.SIGSTOP)
    reader = subprocess.Popen(["cat", decoy], stdout=subprocess.PIPE)
    time.sleep(0.2)
    assert reader.poll() is None  # paused by the lease
    monitor.kill()
    assert reader.communicate(timeout=5)[0] == b"hello\n"
    monitor.wait()


def test_missing_file_is_an_error_not_silence(lease, tmp_path):
    with pytest.raises(WatchError):
        lease.watch("d", KIND, tmp_path / "nope")
    with pytest.raises(WatchError):
        PollingSensor(tmp_path).watch("d", KIND, tmp_path / "nope")


def test_polling_detects_read_change_and_deletion(tmp_path, decoy):
    sensor = PollingSensor(tmp_path, interval=0.05)
    sensor.watch("d", KIND, decoy)
    assert sensor.poll(0.1) == []
    assert sensor.capabilities.detects_open == access_times_work(tmp_path)
    if sensor.capabilities.detects_open:
        for _ in range(2):  # the second read must be seen as well
            decoy.read_text()
            found = sensor.poll(1)
            assert [o.interaction for o in found] == [Interaction.CONTENT_READ]
            assert found[0].attribution.process is None
    decoy.write_text("changed")
    assert [o.interaction for o in sensor.poll(1)] == [Interaction.MODIFIED]
    decoy.unlink()
    assert [o.interaction for o in sensor.poll(1)] == [Interaction.DELETED]
    assert sensor.poll(0.1) == []
