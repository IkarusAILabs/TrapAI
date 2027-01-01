"""Can a file monitor tell *who* opened a decoy? Several methods compared.

    python research/benchmarks/attribution.py [--runs 90]

Methods, all without root or administrator rights:
  lease    TrapAI's Linux sensor (file lease plus inotify)
  oplock   TrapAI's Windows sensor (opportunistic lock)
  inotify  the conventional way on Linux: inotify, then look in /proc for who has it open
  polling  TrapAI's portable fallback, based on access times

Each run starts one reader and waits for the result. ``short`` (cat, or type on
Windows) closes the file at once; ``hold`` keeps it open for 50 ms, as a slower
program might.

Conditions:
  quiet    nothing else is going on
  busy     a second monitor has its own decoy, opened by another program at the same
           moment, while a third program opens files without pause. This is where a
           method that relies on timing names the wrong program.

TrapAI's sensor gets the full number of runs and the others a third, which keeps the
whole comparison to about a minute. This measures one machine. It says nothing about
other users' programs, or how well agents recognise decoys.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import select
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core/src"))

from trapai_core.models import DecoyType  # noqa: E402
from trapai_core.sensors import best_sensor  # noqa: E402
from trapai_core.sensors.polling import PollingSensor  # noqa: E402

WINDOWS = sys.platform == "win32"
SHORT = ["cmd", "/c", "type"] if WINDOWS else ["cat"]
HOLD = "import sys,time\nf=open(sys.argv[1]); f.read(); time.sleep(0.05)"
NOISE = """
import os, sys
while True:
    for folder, _, names in os.walk(os.path.dirname(os.__file__)):
        for name in names:
            open(os.path.join(folder, name), "rb").close()
"""


class SensorMethod:
    def __init__(self, sensor, path: Path) -> None:
        self.sensor = sensor
        sensor.watch("decoy", DecoyType.DOCUMENT, path)

    def result(self, timeout: float) -> tuple[bool, set[int], set[int]]:
        found = self.sensor.poll(timeout)
        named = {o.attribution.process.pid for o in found if o.attribution.process}
        return bool(found), named, {c.pid for o in found for c in o.attribution.candidates}

    def close(self) -> None:
        self.sensor.close()


class InotifyMethod:
    def __init__(self, path: Path) -> None:
        libc = ctypes.CDLL(None)
        self.fd = libc.inotify_init1(os.O_NONBLOCK)
        libc.inotify_add_watch(self.fd, os.fsencode(path), 0x20)  # IN_OPEN
        info = path.stat()
        self.file = (info.st_dev, info.st_ino)

    def result(self, timeout: float) -> tuple[bool, set[int], set[int]]:
        if not select.select([self.fd], [], [], timeout)[0]:
            return False, set(), set()
        os.read(self.fd, 65536)
        from trapai_core.processes.linux import file_holders

        return True, file_holders(*self.file), set()

    def close(self) -> None:
        os.close(self.fd)


def measure(make, command: list[str], folder: Path, runs: int, busy: bool) -> dict[str, object]:
    path, other = folder / "decoy.txt", folder / "other.txt"
    method = make(path)
    companion = SensorMethod(best_sensor(folder), other) if busy else None
    noise = subprocess.Popen([sys.executable, "-c", NOISE]) if busy else None
    detected = correct = listed = wrong = 0
    delays: list[float] = []
    time.sleep(0.3)
    try:
        for _ in range(runs):
            begin = time.monotonic()
            child = subprocess.Popen([*command, path], stdout=subprocess.DEVNULL)
            extra = subprocess.Popen([*command, other], stdout=subprocess.DEVNULL) if busy else None
            seen, pids, possible = method.result(2)
            delays.append((time.monotonic() - begin) * 1000)
            child.wait()
            if extra:
                extra.wait()
            detected += seen
            correct += pids == {child.pid}
            listed += not pids and child.pid in possible
            wrong += bool(pids - {child.pid})
            time.sleep(0.03)
    finally:
        if noise:
            noise.kill()
            noise.wait()
        if companion:
            companion.close()
        method.close()
    return {
        "runs": runs, "detected": detected, "named_correctly": correct,
        "only_listed_as_possible": listed, "named_wrongly": wrong,
        "median_ms_from_program_start_to_result": round(statistics.median(delays), 1),
    }


def main() -> None:
    options = argparse.ArgumentParser()
    options.add_argument("--runs", type=int, default=90, help="runs for TrapAI's own sensor")
    runs = options.parse_args().runs
    readers = {"short": SHORT, "hold": [sys.executable, "-c", HOLD]}
    results: dict[str, object] = {}
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        for file in ("decoy.txt", "other.txt"):
            (folder / file).write_text("synthetic\n" * 50)
        probe = best_sensor(folder)
        best, names_programs = probe.capabilities.name, probe.capabilities.attributes_process
        probe.close()
        if not names_programs:
            sys.exit(f"nothing to compare: the best sensor here is {best}")
        methods = {best: lambda p: SensorMethod(best_sensor(folder), p)}
        if not WINDOWS:
            methods["inotify"] = InotifyMethod
        fallback = PollingSensor(folder, 0.05)
        if fallback.capabilities.detects_open:
            methods["polling"] = lambda p: SensorMethod(PollingSensor(folder, 0.05), p)
        else:
            results["polling"] = "cannot detect opens here: file access times are not recorded"
        fallback.close()
        for condition in ("quiet", "busy"):
            results[condition] = {
                reader: {name: measure(
                    make, command, folder, runs if name == best else max(1, runs // 3),
                    condition == "busy")
                         for name, make in methods.items()}
                for reader, command in readers.items()}
    print(json.dumps({"system": platform.platform(), "python": platform.python_version(),
                      "results": results}, indent=2))


if __name__ == "__main__":
    main()
