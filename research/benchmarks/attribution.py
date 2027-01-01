"""Can a file monitor tell *who* opened a decoy? Three methods compared.

    python research/benchmarks/attribution.py [--runs 200]

Methods, all without root:
  lease    TrapAI's Linux sensor (file lease plus inotify)
  inotify  the conventional way: inotify, then look in /proc for who has it open
  polling  TrapAI's portable fallback, based on access times

Each run starts one reader and waits for the result. ``cat`` closes the file at
once; ``hold`` keeps it open for 50 ms, as a slower program might. This measures
one reader at a time on one machine: it says nothing about bursts, other users'
processes, or how well agents recognise decoys.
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
from trapai_core.processes import linux as processes  # noqa: E402
from trapai_core.sensors.linux_lease import LeaseSensor  # noqa: E402
from trapai_core.sensors.polling import PollingSensor  # noqa: E402

HOLD = "import sys,time\nf=open(sys.argv[1]); f.read(); time.sleep(0.05)"


class SensorMethod:
    def __init__(self, sensor, path: Path) -> None:
        self.sensor = sensor
        sensor.watch("decoy", DecoyType.DOCUMENT, path)

    def result(self, timeout: float) -> tuple[bool, set[int]]:
        found = self.sensor.poll(timeout)
        return bool(found), {o.attribution.process.pid for o in found if o.attribution.process}

    def close(self) -> None:
        self.sensor.close()


class InotifyMethod:
    def __init__(self, path: Path) -> None:
        libc = ctypes.CDLL(None)
        self.fd = libc.inotify_init1(os.O_NONBLOCK)
        libc.inotify_add_watch(self.fd, os.fsencode(path), 0x20)  # IN_OPEN
        info = path.stat()
        self.file = (info.st_dev, info.st_ino)

    def result(self, timeout: float) -> tuple[bool, set[int]]:
        if not select.select([self.fd], [], [], timeout)[0]:
            return False, set()
        os.read(self.fd, 65536)
        return True, processes.file_holders(*self.file)

    def close(self) -> None:
        os.close(self.fd)


def measure(make, command: list[str], path: Path, runs: int) -> dict[str, object]:
    method = make(path)
    detected = correct = wrong = 0
    delays: list[float] = []
    time.sleep(0.1)
    for _ in range(runs):
        begin = time.monotonic()
        child = subprocess.Popen([*command, path], stdout=subprocess.DEVNULL)
        seen, pids = method.result(2)
        delays.append((time.monotonic() - begin) * 1000)
        child.wait()
        detected += seen
        correct += pids == {child.pid}
        wrong += bool(pids - {child.pid})
        time.sleep(0.03)
    method.close()
    return {
        "runs": runs, "detected": detected, "named_correctly": correct, "named_wrongly": wrong,
        "median_ms_from_program_start_to_result": round(statistics.median(delays), 1),
    }


def main() -> None:
    options = argparse.ArgumentParser()
    options.add_argument("--runs", type=int, default=200)
    runs = options.parse_args().runs
    readers = {"cat": ["cat"], "hold": [sys.executable, "-c", HOLD]}
    with tempfile.TemporaryDirectory(dir=Path.home() / ".cache") as folder:
        path = Path(folder) / "decoy.txt"
        path.write_text("synthetic\n" * 50)
        methods = {
            "lease": lambda p: SensorMethod(LeaseSensor(), p),
            "inotify": InotifyMethod,
            "polling": lambda p: SensorMethod(PollingSensor(Path(folder), 0.05), p),
        }
        results = {
            reader: {name: measure(make, command, path, runs) for name, make in methods.items()}
            for reader, command in readers.items()}
    print(json.dumps({"kernel": platform.release(), "python": platform.python_version(),
                      "results": results}, indent=2))


if __name__ == "__main__":
    main()
