"""The first milestone, through both products, with real separate processes.

    python scripts/demo.py

A controlled test program opens a decoy document. TrapAI must detect it, name
the program, store evidence and explain it. Uses temporary folders only, and
exits with an error if any step fails. Needs Linux or Windows.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

WINDOWS = sys.platform == "win32"
ROOT = Path(__file__).resolve().parents[1]
SOURCES = ["core/src", "personal/src", "corporate/src", "integrations/safeai/src"]
ENV = os.environ | {"PYTHONPATH": os.pathsep.join(str(ROOT / s) for s in SOURCES),
                    "PYTHONUNBUFFERED": "1"}
MANIFEST = ROOT / "tests" / "fixtures" / "safeai-manifest-crewai.json"


def run(module: str, *args: object, stdin: str | None = None) -> str:
    done = subprocess.run([sys.executable, "-m", module, *map(str, args)], env=ENV, input=stdin,
                          capture_output=True, text=True, timeout=30)
    if done.returncode:
        sys.exit(f"step failed: {module} {args[0]}\n{done.stdout}{done.stderr}")
    return done.stdout


def start(module: str, *args: object) -> subprocess.Popen[str]:
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
    return subprocess.Popen([sys.executable, "-m", module, *map(str, args)], env=ENV,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            creationflags=flags)


def stop(process: subprocess.Popen[str]) -> str:
    process.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM)
    return process.communicate(timeout=20)[0]


def until(check, seconds: float = 10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if result := check():
            return result
        time.sleep(0.1)
    sys.exit("timed out waiting for TrapAI")


def test_program(folder: Path, target: Path) -> int:
    """The controlled actor: a script with the name SafeAI found the agent in."""
    script = folder / "research_crew.py"
    script.write_text("import sys\nopen(sys.argv[1]).read()\n")
    child = subprocess.Popen([sys.executable, script, target])
    if child.wait(timeout=20):
        sys.exit("the test program could not read the decoy")
    return child.pid


def personal(work: Path) -> None:
    print("=== TrapAI Personal: one computer, no server ===\n")
    cli, home = "trapai_personal.cli", ("--home", work / "home")
    (work / "Documents").mkdir()
    run(cli, *home, "setup", "--yes")
    config = work / "home" / "config.json"
    config.write_text(json.dumps(json.loads(config.read_text()) | {"notifications": False}))
    run(cli, *home, "decoy", "add", "document", work / "Documents")
    decoy = next((work / "Documents").iterdir())
    monitor = start(cli, *home, "monitor")
    while "Can name the program" not in (line := monitor.stdout.readline()):
        if not line:
            sys.exit("the monitor did not start")
    if "yes" not in line:
        sys.exit("this system cannot name programs, so the demo cannot pass here")
    pid = test_program(work, decoy)
    until(lambda: "opened a decoy" in run(cli, *home, "alerts"))
    output = stop(monitor)
    print(output[output.index("-" * 20):])
    event_id = re.search(r"trapai show (\S+)", output)[1]
    event = json.loads(run(cli, *home, "show", event_id, "--json"))
    assert event["attribution"]["process"]["pid"] == pid, "wrong program named"
    assert event["edition"] == "personal"
    print(run(cli, *home, "verify"))


def corporate(work: Path) -> None:
    print("=== TrapAI Corporate: control plane, sensor node, SafeAI manifest ===\n")
    cli, data = "trapai_corporate.cli", ("--data", work / "control")
    run(cli, "tenant-add", *data, "acme")
    admin = run(cli, "user-add", *data, "acme", "root", "admin").split()[-1]
    server = start(cli, "serve", *data, "--port", "0")
    url = server.stdout.readline().split()[-1]

    def api(path: str, body: object = None):
        request = urllib.request.Request(
            url + path, data=json.dumps(body).encode() if body else None,
            headers={"Authorization": f"Bearer {admin}"})
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read().decode()
            return json.loads(raw) if "json" in response.headers["Content-Type"] else raw

    enrolled = run(cli, "node-enrol", *data, "acme", "--control-url", url, "--decoy-root",
                   work / "srv", "--output", work / "node")
    api("/v1/decoys", {"node_id": re.search(r"node-\w+", enrolled)[0], "label": "Finance plan",
                       "decoy_type": "document", "location": "finance/plan.md"})
    print(run(cli, "policy-import-safeai", MANIFEST, "--control-url", url, stdin=admin + "\n"))
    node = start(cli, "node-run", "--data", work / "node")
    try:
        target = work / "srv" / "finance" / "plan.md"
        until(target.exists)
        time.sleep(0.5)
        pid = test_program(work, target)
        alert = until(lambda: api("/v1/alerts")["alerts"])[0]
        event = api(f"/v1/events/{alert['event_id']}")["observed"]
        assert event["attribution"]["process"]["pid"] == pid, "wrong program named"
        assert event["edition"] == "corporate"
        assert "OUTSIDE_DECLARED_CAPABILITY" in alert["indicators"]
        assert api("/v1/evidence/verification")["ok"]
        print(api(f"/v1/sessions/{alert['session_id']}/report"))
    finally:
        stop(node)
        stop(server)


if __name__ == "__main__":
    for path in (personal, corporate):
        with tempfile.TemporaryDirectory(prefix="trapai-demo-") as folder:
            path(Path(folder))
    print("Both paths passed: detected, attributed to the right program, recorded and explained.")
