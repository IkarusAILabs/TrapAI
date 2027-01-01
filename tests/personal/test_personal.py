import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import (
    READER,
    WINDOWS,
    event,
    freeze,
    observation,
    process,
    read_with_program,
    start_program,
    stop_program,
)
from trapai_core import processes
from trapai_core.correlation import Correlator, Level
from trapai_core.models import DecoyType, Interaction
from trapai_core.policy import PolicyEngine
from trapai_core.sensors.polling import PollingSensor
from trapai_personal import discovery, render
from trapai_personal.cli import main
from trapai_personal.config import Home
from trapai_personal.notify import Notifier
from trapai_personal.service import AlreadyRunningError, Monitor, Workspace


@pytest.fixture
def home(tmp_path):
    item = Home(tmp_path / "home")
    item.create()
    config = item.load()
    config.notifications = False
    item.save(config)
    return item


@pytest.fixture
def workspace(home):
    item = Workspace(home)
    yield item
    item.close()


def test_milestone_decoy_to_alert(home, workspace, tmp_path, need_naming):
    decoy = workspace.decoys.deploy_file(DecoyType.DOCUMENT, tmp_path / "plans.md")
    seen = []
    monitor = Monitor(workspace, lambda *x: seen.append(x))
    monitor.start()
    child = subprocess.Popen(read_with_program(decoy.location), stdout=subprocess.DEVNULL)
    child.wait()
    monitor.step(3)
    monitor.stop()
    (item, assessment, alerted), = seen
    assert alerted and item.attribution.process.pid == child.pid
    text = render.alert(item, assessment, decoy)
    for part in ("opened a decoy document", READER, "plans.md", "High.", "does not prove",
                 "What to do"):
        assert part in text
    assert workspace.store.verify().ok
    assert workspace.store.get(item.event_id).payload == item.to_dict()


def test_milestone_with_the_fallback_sensor(workspace, tmp_path):
    """What Windows and macOS get: detected, recorded and explained, but not named."""
    decoy = workspace.decoys.deploy_file(DecoyType.DOCUMENT, tmp_path / "plans.md")
    sensor = PollingSensor(workspace.home.directory, 0.05)
    seen = []
    monitor = Monitor(workspace, lambda *x: seen.append(x), sensor)
    monitor.start()
    expected = [Interaction.CONTENT_READ] if sensor.capabilities.detects_open else []
    for mode, action in (("r", "read()"), ("a", "write('more')")):
        code = f"f=open(__import__('sys').argv[1], {mode!r}); f.{action}; f.close()"
        subprocess.run([sys.executable, "-c", code, decoy.location], check=True)
        monitor.step(1)
    monitor.stop()
    assert [x[0].interaction for x in seen] == [*expected, Interaction.MODIFIED]
    for item, assessment, alerted in seen:
        assert alerted and item.attribution.process is None
        text = render.alert(item, assessment, decoy)
        assert "An unknown program" in text and "Not known which program" in text
    assert workspace.store.verify().ok


def test_only_one_monitor_runs(workspace):
    first = Monitor(workspace)
    with pytest.raises(AlreadyRunningError):
        Monitor(workspace)
    first.stop()
    Monitor(workspace).stop()


def test_changes_while_stopped_and_unclean_stops_are_reported(workspace, tmp_path):
    decoy = workspace.decoys.deploy_file(DecoyType.DOCUMENT, tmp_path / "a.md")
    workspace.store.audit("monitor", "monitor.started")  # and never stopped
    Path(decoy.location).unlink()
    seen = []
    monitor = Monitor(workspace, lambda *x: seen.append(x))
    monitor.start()
    monitor.stop()
    assert "did not shut down normally" in monitor.warnings[0]
    assert [x[0].interaction for x in seen] == [Interaction.DELETED]
    assert "while TrapAI was not running" in seen[0][0].attribution.reason


def test_decoys_added_while_running_are_watched(workspace, tmp_path, need_naming):
    seen = []
    monitor = Monitor(workspace, lambda *x: seen.append(x))
    monitor.start()
    decoy = workspace.decoys.deploy_file(DecoyType.CANARY_FILE, tmp_path / "late.txt")
    monitor.step(0)
    subprocess.run(read_with_program(decoy.location), stdout=subprocess.DEVNULL, check=True)
    monitor.step(3)
    monitor.stop()
    assert len(seen) == 1


def test_allow_silences_but_still_records(home, workspace):
    who = process(name="python3", exe="/usr/bin/python3", script="/home/me/backup.py")
    first, _, alerted = workspace.record(observation(actor=who))
    assert alerted
    home.suppress(first)
    _, _, again = workspace.record(observation(actor=process(
        200, "python3", "/usr/bin/python3", "/home/me/backup.py")))
    assert not again
    _, _, other_script = workspace.record(observation(actor=process(
        201, "python3", "/usr/bin/python3", "/home/me/other.py")))
    assert other_script  # allowing one script does not allow Python
    assert len(workspace.store.records("event")) == 3


def test_notifications_do_not_flood():
    clock, sent = [0.0], []
    notifier = Notifier(lambda e: False, True, lambda *a: sent.append(a) or True, lambda: clock[0])
    item = event(actor=process())
    assessment = Correlator().assess(item, (), PolicyEngine().evaluate(item))
    assert notifier(item, assessment) and not notifier(item, assessment)
    from dataclasses import replace

    assert notifier(item, replace(assessment, level=Level.HIGH))  # louder gets through
    clock[0] = 601
    assert notifier(item, assessment)
    assert len(sent) == 3
    assert not notifier(item, replace(assessment, level=Level.INFORMATIONAL))


def test_terminal_escape_codes_in_names_are_neutralised():
    item = event(actor=process(name="\x1b]0;owned\x07\x1b[2Jcat"))
    text = render.clean(render.headline(item))
    assert "\x1b" not in text and "\x07" not in text


def test_names_a_console_cannot_show_do_not_stop_alerts(home, workspace):
    shown = process(name="\u65e5\u672c-tool")
    recorded, _, _ = workspace.record(observation(actor=shown))
    done = subprocess.run(
        [sys.executable, "-m", "trapai_personal.cli", "--home", str(home.directory), "show",
         recorded.event_id], capture_output=True, timeout=20,
        env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path), "PYTHONIOENCODING": "cp1252"})
    assert done.returncode == 0, done.stderr
    assert b"-tool" in done.stdout


def test_discovery_reports_names_and_never_secrets(tmp_path):
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "files": {"command": "npx", "args": ["--token=SECRET1"], "env": {"KEY": "SECRET2"}},
        "web": {"url": "https://x/?key=SECRET3", "headers": {"Authorization": "SECRET4"}}}}))
    (tmp_path / ".claude.json").write_text("{broken")
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text('[mcp_servers.docs]\ncommand = "x"\n')
    servers, unreadable = discovery.mcp_servers(tmp_path)
    assert {(s.client, s.name, s.kind) for s in servers} == {
        ("Cursor", "files", "local"), ("Cursor", "web", "remote"),
        ("OpenAI Codex CLI", "docs", "local")}
    assert unreadable == [str(tmp_path / ".claude.json")]
    assert "SECRET" not in repr(servers)


def test_no_answer_means_no(tmp_path, monkeypatch):
    class Console:  # a console that is closed without an answer
        isatty = staticmethod(lambda: True)
        readline = staticmethod(lambda *_: "")

    monkeypatch.setattr("sys.stdin", Console())
    assert main(["--home", str(tmp_path / "h"), "setup"]) == 1
    assert not (tmp_path / "h").exists()


@pytest.mark.skipif(not processes.SUPPORTED, reason="cannot list programs here")
def test_running_agents_are_found(tmp_path):
    program = tmp_path / ("goosed.exe" if WINDOWS else "goosed")
    shutil.copy(shutil.which("cmd" if WINDOWS else "sleep"), program)
    child = subprocess.Popen([program] if WINDOWS else [program, "30"], stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL)
    try:
        assert ("Goose", child.pid) in {(a.name, a.pid) for a in discovery.running_agents()}
    finally:
        child.kill()
        child.wait()


def test_setup_needs_consent(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", open(os.devnull))
    assert main(["--home", str(tmp_path / "h"), "setup"]) == 1
    assert not (tmp_path / "h").exists()
    assert "does not read your own files" in capsys.readouterr().out


def cli(home, *args, **kw):
    return start_program(
        [sys.executable, "-m", "trapai_personal.cli", "--home", str(home), *args],
        env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)


def test_command_line_from_setup_to_uninstall(tmp_path, need_naming):
    home, docs = tmp_path / "h", tmp_path / "docs"
    docs.mkdir()
    (docs / "mine.txt").write_text("mine")
    assert cli(home, "setup", "--yes").wait(20) == 0
    config = json.loads((home / "config.json").read_text())
    (home / "config.json").write_text(json.dumps(config | {"notifications": False}))
    assert cli(home, "decoy", "add", "document", str(docs)).wait(20) == 0
    monitor = cli(home, "monitor")
    while "Note: A program opening" not in monitor.stdout.readline():
        pass
    decoy = next(docs.glob("supplier*"))
    subprocess.run(read_with_program(decoy), stdout=subprocess.DEVNULL, check=True)
    time.sleep(1)
    blocked = cli(home, "uninstall", "--yes")
    assert "already monitoring" in blocked.communicate(timeout=20)[0]
    stop_program(monitor)
    output = monitor.communicate(timeout=20)[0]
    assert monitor.returncode == 0 and "opened a decoy document" in output
    event_id = re.search(r"trapai show (\S+)", output)[1]
    shown = cli(home, "show", event_id).communicate(timeout=20)[0]
    assert "What to do" in shown
    assert "intact" in cli(home, "verify").communicate(timeout=20)[0]
    assert cli(home, "uninstall", "--yes").wait(20) == 0
    assert not home.exists()
    assert [p.name for p in docs.iterdir()] == ["mine.txt"]


@pytest.mark.skipif(not WINDOWS, reason="Linux limits the wait by itself")
def test_a_frozen_monitor_is_closed_and_reported_at_the_next_start(workspace, tmp_path,
                                                                   need_naming):
    decoy = workspace.decoys.deploy_file(DecoyType.DOCUMENT, tmp_path / "a.md")
    monitor = cli(workspace.home.directory, "monitor")
    assert "If TrapAI freezes, it is closed" in "".join(
        iter(monitor.stdout.readline, "  Note: A program opening a decoy is paused briefly "
             "(normally milliseconds).\n")) + monitor.stdout.readline()
    time.sleep(1)
    freeze(monitor)
    reader = subprocess.Popen(read_with_program(decoy.location), stdout=subprocess.DEVNULL)
    time.sleep(3)
    assert reader.poll() is None
    assert reader.wait(20) == 0 and monitor.wait(5) == 75
    monitor.stdout.close()
    following = Monitor(workspace)
    following.start()
    following.stop()
    assert "did not shut down normally" in following.warnings[0]
    assert len(following.warnings) == 1 and workspace.store.verify().ok  # history is intact


def test_mcp_decoy_over_real_stdio(home):
    workspace = Workspace(home)
    decoy = workspace.decoys.register_service(DecoyType.MCP_TOOL, "mcp://operations", "Tools")
    server = cli(home.directory, "mcp-decoy", decoy.decoy_id, stdin=subprocess.PIPE)
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"clientInfo": {"name": "probe"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "read_vault_secret", "arguments": {"name": "db"}}}]
    out, _ = server.communicate("".join(json.dumps(m) + "\n" for m in messages), timeout=20)
    assert [json.loads(x)["id"] for x in out.splitlines()] == [1, 2]
    record, = workspace.store.records("event")
    assert record.payload["details"]["approval_required"] is True
    if processes.SUPPORTED:
        assert record.payload["attribution"]["process"]["pid"] == os.getpid()
    workspace.close()
