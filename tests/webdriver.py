"""Drive a real browser through its WebDriver program, which speaks plain HTTP.

Only what the dashboard's tests need. It uses browsers and drivers that are already
installed and never downloads any.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# GitHub's machines name the folders of their drivers in these variables.
_DRIVERS = {
    "chrome": ("chromedriver", "CHROMEWEBDRIVER"),
    "edge": ("msedgedriver", "EDGEWEBDRIVER"),
    "firefox": ("geckodriver", "GECKOWEBDRIVER"),
    "safari": ("safaridriver", ""),
}
_OPTIONS = {
    "chrome": {"browserName": "chrome", "goog:chromeOptions": {"args": ["--headless=new"]},
               "goog:loggingPrefs": {"browser": "ALL"}},
    "edge": {"browserName": "MicrosoftEdge", "ms:edgeOptions": {"args": ["--headless=new"]}},
    "firefox": {"browserName": "firefox", "moz:firefoxOptions": {"args": ["-headless"]}},
    "safari": {"browserName": "safari"},
}
_ELEMENT = "element-6066-11e4-a52e-4f735466cecf"
NAMES = tuple(_DRIVERS)


def driver(name: str) -> str | None:
    program, variable = _DRIVERS[name]
    folder = os.environ.get(variable) if variable else None
    return shutil.which(program, path=folder) if folder else shutil.which(program)


class DriverError(Exception):
    pass


class Browser:
    def __init__(self, name: str) -> None:
        self.name = name
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        option = ["-p", str(port)] if name == "safari" else [f"--port={port}"]
        self._process = subprocess.Popen(
            [driver(name), *option], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._base = f"http://{'localhost' if name == 'safari' else '127.0.0.1'}:{port}"
        try:
            self._until_ready()
            session = self._send("POST", "/session", {
                "capabilities": {"alwaysMatch": _OPTIONS[name]}})
        except BaseException:
            self._end()
            raise
        self._base += f"/session/{session['sessionId']}"

    def _until_ready(self) -> None:
        end = time.monotonic() + 30
        while True:
            try:
                if self._send("GET", "/status")["ready"]:
                    return
            except (OSError, DriverError):
                pass
            if time.monotonic() > end or self._process.poll() is not None:
                raise DriverError(f"the driver for {self.name} did not start")
            time.sleep(0.1)

    def _send(self, method: str, path: str, body: dict | None = None):
        request = urllib.request.Request(
            self._base + path, method=method,
            data=json.dumps(body or {}).encode() if method == "POST" else None,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                return json.load(answer)["value"]
        except urllib.error.HTTPError as exc:
            value = json.load(exc)["value"]
            raise DriverError(f"{value['error']}: {value['message'][:300]}") from exc

    def _end(self) -> None:
        self._process.terminate()
        self._process.wait(20)

    def close(self) -> None:
        try:
            self._send("DELETE", "")
        finally:
            self._end()

    def open(self, url: str) -> None:
        self._send("POST", "/url", {"url": url})

    def reload(self) -> None:
        self._send("POST", "/refresh")

    @property
    def url(self) -> str:
        return self._send("GET", "/url")

    def run(self, script: str, *args):
        """Run JavaScript. An element comes back as something :meth:`click` takes."""
        return self._send("POST", "/execute/sync", {"script": script, "args": list(args)})

    def click(self, element: dict) -> None:
        """A real click. The driver refuses if something else covers the element."""
        self._send("POST", f"/element/{element[_ELEMENT]}/click")

    def type(self, element: dict, text: str) -> None:
        self._send("POST", f"/element/{element[_ELEMENT]}/value", {"text": text})

    def resize(self, width: int, height: int) -> None:
        """Browsers have a smallest window. Chrome and Edge can also pretend a smaller one."""
        self._send("POST", "/window/rect", {"width": width, "height": height})
        vendor = {"chrome": "goog", "edge": "ms"}.get(self.name)
        if vendor:
            self._send("POST", f"/{vendor}/cdp/execute", {
                "cmd": "Emulation.setDeviceMetricsOverride",
                "params": {"width": width, "height": height, "deviceScaleFactor": 1,
                           "mobile": False}})

    def screenshot(self, path: Path) -> None:
        path.write_bytes(base64.b64decode(self._send("GET", "/screenshot")))

    def errors(self) -> list[str]:
        """Script errors and blocked content since the last call. Only Chrome tells."""
        if self.name != "chrome":
            return []
        return [e["message"] for e in self._send("POST", "/se/log", {"type": "browser"})
                if e["level"] == "SEVERE"]


def required(name: str) -> bool:
    return name in os.environ.get("TRAPAI_REQUIRE_BROWSERS", "").split(",")


def possible(name: str) -> bool:
    return {"safari": sys.platform == "darwin", "edge": sys.platform == "win32"}.get(name, True)
