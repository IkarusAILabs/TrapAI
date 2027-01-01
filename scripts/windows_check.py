"""Checks TrapAI on a Windows 10 or 11 PC. Takes about two minutes.

    python scripts/windows_check.py             the main check
    python scripts/windows_check.py --sleep     also: does it survive the PC sleeping?
    python scripts/windows_check.py --folder C:\\Some\\Folder     test decoys in that folder

Nothing is installed and no administrator rights are needed. It makes one temporary
folder with an invented file, and deletes it at the end. To test the watchdog, it freezes
a TrapAI that it started itself. Nothing is sent anywhere.

The result is also saved as trapai-windows-report.txt. It has the Windows and Python
versions, the names of antivirus products, and the names of programs that opened the
invented file. It has no user name, computer name or folder paths.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import platform
import queue
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "core/src"), str(ROOT / "personal/src")]
REPORT = Path("trapai-windows-report.txt")
RUNS = 20
lines: list[str] = []
problems: list[str] = []


def say(text: str = "") -> None:
    print(text, flush=True)
    lines.append(text)


def result(ok: bool, text: str) -> None:
    say(f"  [{'OK' if ok else 'PROBLEM'}] {text}")
    if not ok:
        problems.append(text)


# The monitor under test, in its own process so that it can be frozen ------------------


def monitor(path: Path) -> None:
    from trapai_core.models import DecoyType
    from trapai_core.sensors import best_sensor
    from trapai_personal.helper import start_helper

    sensor = best_sensor(path.parent, start_helper)
    sensor.watch("check", DecoyType.DOCUMENT, path)
    print(json.dumps({"sensor": sensor.capabilities.name,
                      "notes": sensor.capabilities.limitations}), flush=True)
    while True:
        for seen in sensor.poll(1):
            who = seen.attribution
            print(json.dumps({
                "action": seen.interaction.value,
                "pids": [who.process.pid, *(p.pid for p in who.ancestors)] if who.process else [],
                "name": who.process.name if who.process else "",
                "possible": [p.pid for p in who.candidates]}), flush=True)


class Monitor:
    def __init__(self, path: Path) -> None:
        self.process = subprocess.Popen(
            [sys.executable, __file__, "--monitor", str(path)], stdout=subprocess.PIPE, text=True)
        self.events: queue.Queue[dict] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.about = self.events.get(timeout=30)

    def _read(self) -> None:
        for line in self.process.stdout or ():
            self.events.put(json.loads(line))

    def collect(self, seconds: float, pid: int = 0) -> list[dict]:
        """Events for some seconds, or until the program ``pid`` was recorded."""
        found: list[dict] = []
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            try:
                found.append(self.events.get(timeout=left))
            except queue.Empty:
                break
            # Some Python installations start the real program as a child.
            if pid and pid in found[-1]["pids"][:2] + found[-1]["possible"]:
                break
        return found

    def stop(self) -> None:
        self.process.kill()
        self.process.wait()


# Checks -------------------------------------------------------------------------------


def system() -> None:
    say(f"Windows: {platform.release()} build {platform.version()}, {platform.machine()}")
    say(f"Python:  {platform.python_version()}"
        + (", from the Microsoft Store" if "WindowsApps" in sys.executable else ""))
    say(f"Administrator: {'yes' if ctypes.windll.shell32.IsUserAnAdmin() else 'no'}")
    query = ("(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)"
             ".displayName -join ', '")
    try:
        names = subprocess.run(["powershell", "-NoProfile", "-Command", query], timeout=30,
                               capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        names = ""
    say(f"Antivirus: {names or 'could not be read'}")


def readers(path: Path) -> dict[str, tuple[list[str], int]]:
    code = "import sys; open(sys.argv[1]).read()"
    quoted = "'" + str(path).replace("'", "''") + "'"
    return {
        "Command Prompt": (["cmd", "/c", "type", str(path)], RUNS),
        "Python": ([sys.executable, "-c", code, str(path)], RUNS),
        "PowerShell": (["powershell", "-NoProfile", "-Command",
                        f"Get-Content -LiteralPath {quoted}"], 5),
    }


def timed(command: list[str]) -> tuple[int, float]:
    begin = time.monotonic()
    child = subprocess.Popen(command, stdout=subprocess.DEVNULL)
    child.wait()
    return child.pid, (time.monotonic() - begin) * 1000


def check_naming(watcher: Monitor, path: Path, others: Counter[str]) -> float:
    say("\n1. Does TrapAI notice and name a program that opens a decoy?")
    delays: list[float] = []
    for label, (command, runs) in readers(path).items():
        named = possible = 0
        for _ in range(runs):
            pid, took = timed(command)
            if label == "Command Prompt":
                delays.append(took)
            for event in watcher.collect(3, pid):
                if pid in event["pids"][:2]:
                    named += 1
                elif pid in event["possible"]:
                    possible += 1
                elif event["action"] == "opened":
                    others[event["name"] or "(not known)"] += 1
            time.sleep(0.05)
        missed = runs - named - possible
        result(named >= runs * 0.9 and not missed,
               f"{label}: named {named} of {runs}, listed as possible {possible}, "
               f"missed {missed}")
    return statistics.median(delays)


def check_freeze(watcher: Monitor, path: Path) -> None:
    say("\n2. If TrapAI freezes, can other programs continue? (about 15 seconds)")
    suspend = ctypes.WinDLL("ntdll").NtSuspendProcess
    suspend.argtypes = [ctypes.c_void_p]
    suspend(int(watcher.process._handle))  # type: ignore[attr-defined]
    begin = time.monotonic()
    reader = subprocess.Popen(readers(path)["Command Prompt"][0], stdout=subprocess.DEVNULL)
    try:
        reader.wait(40)
        waited = time.monotonic() - begin
        result(waited > 2, f"The waiting program continued after {waited:.0f} seconds")
    except subprocess.TimeoutExpired:
        result(False, "The program was still waiting after 40 seconds")
        watcher.stop()
        reader.wait()
        return
    try:
        code = watcher.process.wait(10)
    except subprocess.TimeoutExpired:
        code = None
    result(code == 75, "The watchdog closed the frozen TrapAI" if code == 75
           else f"TrapAI was not closed by the watchdog (exit code {code})")


def check_notification() -> None:
    from trapai_personal import windows_toast

    # Its own identity, so that cleaning up leaves the alerts of an installed TrapAI alone.
    windows_toast.APP_ID += ".Check"
    say("\n4. Can TrapAI show a notification?")
    try:
        windows_toast.show("TrapAI test", "If you can read this, notifications work.")
    except OSError as exc:
        result(False, f"Windows did not accept it: {exc}")
        return
    time.sleep(3)
    result(windows_toast.waiting() > 0, "The notification is in Windows' notification list")
    if sys.stdin and sys.stdin.isatty():
        print("  It should be at the bottom right, or in the list that Windows+N opens\n"
              "  (Windows+A on Windows 10).", flush=True)
        try:
            seen = input("  Did you see it there, with the name TrapAI? [y/n] ").strip().lower()
        except EOFError:
            seen = ""
        if seen:
            result(seen.startswith("y"),
                   "You saw it" if seen.startswith("y") else "You did not see it")
    windows_toast.remove()


def check_sleep(path: Path) -> None:
    say("\n5. Does TrapAI keep running after the PC sleeps?")
    watcher = Monitor(path)
    print("  Now put the PC to sleep: Start > Power > Sleep.\n"
          "  Wait one minute, then wake it. You have 10 minutes.", flush=True)
    begin = last = time.time()
    while time.time() - last < 20:
        last = time.time()
        if last - begin > 600:
            result(False, "The PC did not sleep, so this was not tested")
            watcher.stop()
            return
        time.sleep(1)
    print("  Awake again. Checking for 20 seconds.", flush=True)
    time.sleep(20)
    result(watcher.process.poll() is None, "TrapAI was still running 20 seconds after waking")
    if watcher.process.poll() is None:
        pid, _ = timed(readers(path)["Command Prompt"][0])
        found = watcher.collect(5, pid)
        result(any(pid in e["pids"][:2] for e in found), "It still names programs")
    watcher.stop()


def check(options: argparse.Namespace) -> None:
    say("TrapAI check for Windows\n")
    system()
    with tempfile.TemporaryDirectory(prefix="TrapAI-check-", dir=options.folder) as folder:
        path = Path(folder) / "invented-note.txt"
        path.write_text("This file was invented by the TrapAI check.\n" * 20)
        command = readers(path)["Command Prompt"][0]
        normal = statistics.median(timed(command)[1] for _ in range(RUNS))
        watcher = Monitor(path)
        try:
            result(watcher.about["sensor"] == "windows-oplock",
                   f"Sensor in use: {watcher.about['sensor']}")
            result(any("it is closed after" in n for n in watcher.about["notes"]),
                   "The watchdog is running")
            others: Counter[str] = Counter()
            delay = check_naming(watcher, path, others)
            say(f"  Reading the file took {normal:.0f} ms without TrapAI, "
                f"{delay:.0f} ms with it")
            for event in watcher.collect(15):  # does anything open it unasked?
                others[event["name"] or "(not known)"] += 1
            say("  Other programs that opened the file: " + (", ".join(
                f"{name} ({count})" for name, count in others.most_common(10)) or "none"))
            check_freeze(watcher, path)
        finally:
            watcher.stop()
        say("\n3. Do both products work from start to end?")
        demo = subprocess.run([sys.executable, str(ROOT / "scripts/demo.py")],
                              capture_output=True, timeout=120)
        result(demo.returncode == 0, "The demo passed" if not demo.returncode
               else "The demo failed. Run: python scripts/demo.py")
        check_notification()
        if options.sleep:
            check_sleep(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sleep", action="store_true")
    parser.add_argument("--folder", type=Path)
    parser.add_argument("--monitor", type=Path, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if sys.platform != "win32" or sys.version_info < (3, 11):
        sys.exit("This check needs Windows, and Python 3.11 or newer.")
    if options.monitor:
        monitor(options.monitor)
    try:
        check(options)
    except Exception as exc:  # the report must show a crash too, but without any paths
        result(False, f"The check itself stopped: {type(exc).__name__}")
        raise
    finally:
        say(f"\nRESULT: {'everything worked' if not problems else f'{len(problems)} problem(s)'}")
        REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"Saved as {REPORT.resolve()}")
    return bool(problems)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("Stopped.")
