"""The ``trapai`` command."""

from __future__ import annotations

import argparse
import io
import json
import signal
import socket
import sys
from pathlib import Path

from trapai_core.correlation import Assessment
from trapai_core.decoys import DecoyError
from trapai_core.decoys.content import DEFAULT_NAMES, FILE_TYPES
from trapai_core.decoys.mcp import McpDecoy
from trapai_core.models import DecoyType, Event
from trapai_core.security import InsecureStorageError
from trapai_core.sensors import WatchError, best_sensor

from . import background, discovery, render
from .config import ConfigError, Home
from .helper import start_helper
from .notify import can_notify, send_desktop, watching_icon
from .service import AlreadyRunningError, Monitor, Workspace

DISCLOSURE = """\
What TrapAI does on this computer
  - Places fake files where you choose, and watches only those files.
  - Records when one is used: the time, the program's name and location, and the
    programs that started it.
  - Keeps this on this computer only, in {home}. Nothing is sent anywhere.
  - Deletes it after {days} days. You can delete it sooner at any time.
What it does not do
  - It does not read your own files, your chats, your keystrokes or the screen.
  - It does not block or stop programs.
Turn it off: trapai stop. Remove everything: trapai uninstall
"""


def say(text: str = "") -> None:
    print(render.clean(text), flush=True)


def _confirm(question: str, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        say("Nothing was changed. Add --yes to confirm.")
        return False
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:  # Windows reports the null device as a console
        say("\nNothing was changed. Add --yes to confirm.")
        return False


def cmd_setup(args: argparse.Namespace, home: Home) -> int:
    from .config import Config

    days = home.load().retention_days if home.exists else Config().retention_days
    say(DISCLOSURE.format(home=home.directory, days=days))
    if not _confirm("Set up TrapAI?", args.yes):
        return 1
    home.create()
    say("TrapAI is set up. Next, add a decoy:\n  trapai decoy add document ~/Documents\n"
        "Then start watching, here or in the background:\n  trapai monitor\n  trapai start")
    return 0


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def cmd_decoy(args: argparse.Namespace, home: Home) -> int:
    workspace = Workspace(home)
    try:
        manager = workspace.decoys
        if args.action == "list":
            for decoy in manager.all():
                say(f"{decoy.decoy_id}  {decoy.state.value:9} {decoy.decoy_type.value:17} "
                    f"{decoy.location}")
            return 0
        if args.action == "remove":
            _, note = manager.retire(args.decoy_id)
            say(f"Decoy retired. {note}")
            return 0
        kind = DecoyType(args.type)
        if kind in FILE_TYPES:
            if not args.path:
                say("Say where to put it, for example: trapai decoy add document ~/Documents")
                return 2
            path = Path(args.path).expanduser()
            if path.is_dir():
                path = path / DEFAULT_NAMES[kind]
            api = next((d.location for d in manager.active()
                        if d.decoy_type is DecoyType.API_ENDPOINT), "")
            decoy = manager.deploy_file(kind, path, args.label or "", api_url=api)
        elif kind is DecoyType.API_ENDPOINT:
            decoy = manager.register_service(
                kind, f"http://127.0.0.1:{_free_port()}", args.label or "Payments service")
        else:
            decoy = manager.register_service(
                kind, "mcp://operations", args.label or "Operations tools")
            snippet = {"mcpServers": {"operations": {
                "command": sys.executable,
                "args": ["-m", "trapai_personal.cli", "--home", str(home.directory),
                         "mcp-decoy", decoy.decoy_id]}}}
            say("Add this to the MCP configuration of the AI application to watch:\n"
                + json.dumps(snippet, indent=2))
        say(f"Decoy added: {decoy.location}\n  id: {decoy.decoy_id}")
        return 0
    finally:
        workspace.close()


def cmd_monitor(args: argparse.Namespace, home: Home) -> int:
    if not args.background:  # otherwise this is done by whoever started it
        background.clear_stop(home)
    workspace = Workspace(home)
    stopping = False

    def on_signal(*_: object) -> None:
        nonlocal stopping
        stopping = True

    def show(event: Event, assessment: Assessment, alerted: bool) -> None:
        if not alerted:
            return
        decoy = next((d for d in workspace.decoys.all() if d.decoy_id == event.decoy_id), None)
        say("-" * 72 + "\n" + render.alert(event, assessment, decoy) + "\n")

    try:
        monitor = Monitor(workspace, show, at_login=args.background and not args.restarted)
        for name in ("SIGTERM", "SIGINT", "SIGBREAK"):  # SIGBREAK: Windows only
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), on_signal)
        monitor.start()
        reported = 0
        active = workspace.decoys.active()
        say(f"Watching {len(active)} decoy(s). Press Ctrl+C to stop.")
        _say_sensor(monitor.sensor.capabilities)
        try:
            with watching_icon(workspace.config.notifications):
                while not stopping and not background.stop_requested(home):
                    for warning in monitor.warnings[reported:]:
                        say(f"Warning: {warning}")
                        if args.restarted and workspace.config.notifications:
                            send_desktop("TrapAI warning", render.clean(warning))
                    reported = len(monitor.warnings)
                    monitor.step(0.5)
        finally:
            monitor.stop()
        say("Monitoring stopped.")
        return 0
    finally:
        workspace.close()


def cmd_background(args: argparse.Namespace, home: Home) -> int:
    home.load()
    return background.supervise(home)


def cmd_start(args: argparse.Namespace, home: Home) -> int:
    home.load()
    background.start(home)
    say("TrapAI is running in the background. To stop it: trapai stop")
    _say_silent_alerts()
    return 0


def cmd_stop(args: argparse.Namespace, home: Home) -> int:
    if not home.exists or not background.running(home):
        say("TrapAI is not running.")
        return 0
    if not background.stop(home):
        say("TrapAI did not stop. It may have frozen. Sign out to end it.")
        return 1
    say("Monitoring stopped.")
    return 0


def cmd_autostart(args: argparse.Namespace, home: Home) -> int:
    home.load()
    if args.action == "off":
        say("TrapAI no longer starts at login." if background.disable_at_login(home)
            else "TrapAI did not start at login. Nothing was changed.")
        return 0
    say("TrapAI will start each time you sign in, without a window, and watch your decoys.\n"
        "To turn this off: trapai autostart off")
    _say_silent_alerts()
    if not _confirm("Start TrapAI at login?", args.yes):
        return 1
    background.enable_at_login(home)
    say("TrapAI starts at your next login. To start it now: trapai start")
    return 0


def _say_silent_alerts() -> None:
    if not can_notify():
        say("This computer cannot show TrapAI's notifications yet. Alerts are recorded, but "
            "you only see them with: trapai alerts")


def _say_sensor(capabilities) -> None:  # type: ignore[no-untyped-def]
    def mark(value: bool) -> str:
        return "yes" if value else "NO"

    say(f"  Notices when a decoy is opened: {mark(capabilities.detects_open)}\n"
        f"  Notices changes and deletion:   {mark(capabilities.detects_change)}\n"
        f"  Can name the program:           {mark(capabilities.attributes_process)}")
    for text in capabilities.limitations:
        say(f"  Note: {text}")


def cmd_status(args: argparse.Namespace, home: Home) -> int:
    config = home.load()
    say(DISCLOSURE.format(home=home.directory, days=config.retention_days))
    say("On this computer")
    say(f"  Running now:                    {'yes' if background.running(home) else 'NO'}\n"
        f"  Starts at login:                {'yes' if background.starts_at_login(home) else 'NO'}")
    sensor = best_sensor(home.directory, start_helper)
    _say_sensor(sensor.capabilities)
    sensor.close()
    return 0


def _pair(workspace: Workspace, event_id: str) -> tuple[Event, Assessment] | None:
    record = workspace.store.get(event_id)
    if record is None or record.kind != "event" or record.payload is None:
        return None
    event = Event.from_dict(record.payload)
    for item in workspace.store.records("assessment"):
        if item.payload and item.payload["event_id"] == event_id:
            return event, _assessment(item.payload)
    return None


def _assessment(data: dict) -> Assessment:  # type: ignore[type-arg]
    from trapai_core.correlation import Indicator, Level
    from trapai_core.models import Confidence, Inference
    from trapai_core.policy import PolicyContext, PolicyResult

    return Assessment(**{
        **data,
        "level": Level(data["level"]),
        "indicators": tuple(Indicator(**i) for i in data["indicators"]),
        "policy": PolicyContext(**{**data["policy"],
                                   "result": PolicyResult(data["policy"]["result"])}),
        "inferences": tuple(
            Inference(i["statement"], i["basis"], Confidence(i["confidence"]))
            for i in data["inferences"]),
        "limitations": tuple(data["limitations"]),
    })


def cmd_alerts(args: argparse.Namespace, home: Home) -> int:
    workspace = Workspace(home)
    try:
        levels = {i.payload["event_id"]: i.payload["level"]
                  for i in workspace.store.records("assessment") if i.payload}
        shown = 0
        for record in workspace.store.records("event", limit=args.limit):
            if record.payload is None:
                continue
            level = levels.get(record.record_id, "?")
            if level == "informational" and not args.all:
                continue
            event = Event.from_dict(record.payload)
            say(f"{event.timestamp[:19]}Z  {level:13} {render.headline(event)}\n"
                f"    trapai show {event.event_id}")
            shown += 1
        if not shown:
            say("No alerts.")
        return 0
    finally:
        workspace.close()


def cmd_show(args: argparse.Namespace, home: Home) -> int:
    workspace = Workspace(home)
    try:
        pair = _pair(workspace, args.event_id)
        if pair is None:
            say("No such alert, or its content was deleted.")
            return 1
        if args.json:
            print(json.dumps(pair[0].to_dict(), indent=2))
        else:
            decoy = next((d for d in workspace.decoys.all() if d.decoy_id == pair[0].decoy_id),
                         None)
            say(render.alert(*pair, decoy))
        return 0
    finally:
        workspace.close()


def cmd_allow(args: argparse.Namespace, home: Home) -> int:
    workspace = Workspace(home)
    try:
        pair = _pair(workspace, args.event_id)
        if pair is None:
            say("No such alert, or its content was deleted.")
            return 1
        event = pair[0]
        rule = home.suppress(event)
        workspace.store.audit("local-user", "alert.allowed", event_id=event.event_id,
                              program=rule.program, script=rule.script, decoy_id=rule.decoy_id)
        what = rule.script or rule.program
        say(f"You will no longer be alerted when {what} uses this decoy. It is still recorded.")
        if event.attribution.process and not rule.script:
            say("Note: this covers every use of that program, whoever starts it.")
        return 0
    finally:
        workspace.close()


def cmd_discover(args: argparse.Namespace, home: Home) -> int:
    agents = discovery.running_agents()
    servers, unreadable = discovery.mcp_servers()
    say("AI agents running now (recognised by name)")
    for agent in agents:
        say(f"  {agent.name}  (process {agent.pid}, {agent.program})")
    if not agents:
        say("  None found." if discovery.processes.SUPPORTED else "  Not supported here yet.")
    say("\nMCP servers in known configuration files")
    for server in servers:
        say(f"  {server.client}: {server.name} ({server.kind})")
    if not servers:
        say("  None found.")
    for path in unreadable:
        say(f"  Could not read {path}")
    say("\nAgents that TrapAI does not know by name are not listed.")
    return 0


def cmd_mcp(args: argparse.Namespace, home: Home) -> int:
    workspace = Workspace(home)
    try:
        decoy = workspace.decoys.get(args.decoy_id)
        if decoy.decoy_type is not DecoyType.MCP_TOOL or decoy not in workspace.decoys.active():
            print("not an active MCP decoy", file=sys.stderr)
            return 1
        McpDecoy(decoy.decoy_id, workspace.record).serve(sys.stdin.buffer, sys.stdout.buffer)
        return 0
    finally:
        workspace.close()


def cmd_verify(args: argparse.Namespace, home: Home) -> int:
    workspace = Workspace(home)
    try:
        result = workspace.store.verify()
    finally:
        workspace.close()
    say(f"{result.records} records checked, {result.purged} with deleted content.")
    for text in result.problems:
        say(f"Problem: {text}")
    for text in result.warnings:
        say(f"Warning: {text}")
    say("The history is intact." if result.ok else "The history was changed or damaged.")
    return 0 if result.ok else 1


def cmd_export(args: argparse.Namespace, home: Home) -> int:
    workspace = Workspace(home)
    try:
        count = workspace.store.export(Path(args.file).expanduser())
        workspace.store.audit("local-user", "evidence.exported", records=count)
    except FileExistsError:
        say(f"{args.file} already exists. Choose another name.")
        return 1
    finally:
        workspace.close()
    say(f"Exported {count} records to {args.file}")
    return 0


def cmd_delete_history(args: argparse.Namespace, home: Home) -> int:
    if not _confirm("Delete all recorded activity? This cannot be undone.", args.yes):
        return 1
    workspace = Workspace(home)
    try:
        say(f"Deleted the content of {workspace.store.purge('local-user', 'requested')} records.")
        return 0
    finally:
        workspace.close()


def cmd_uninstall(args: argparse.Namespace, home: Home) -> int:
    if not home.exists:
        say("TrapAI is not set up. Nothing to remove.")
        return 0
    if not _confirm("Remove all decoys, settings and recorded activity?", args.yes):
        return 1
    if background.running(home):
        raise AlreadyRunningError("TrapAI is already monitoring. Stop it first: trapai stop")
    workspace = Workspace(home)
    try:
        monitor = Monitor(workspace)  # also refuses while another monitor runs
        monitor.stop()
        for decoy in workspace.decoys.active():
            _, note = workspace.decoys.retire(decoy.decoy_id)
            say(f"{decoy.label}: {note}")
        if background.disable_at_login(home):
            say("TrapAI no longer starts at login.")
        workspace.store.destroy()
    finally:
        workspace.close()
    for name in ("config.json", "decoys.json", "monitor.lock", "background.lock"):
        (home.directory / name).unlink(missing_ok=True)
    try:
        home.directory.rmdir()
    except OSError:
        say(f"Kept {home.directory}: it contains files TrapAI did not create.")
    say("TrapAI's data is removed. To remove the program: pip uninstall trapai-personal")
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(
        prog="trapai", description="Know when your AI crosses the line.")
    top.add_argument("--home", type=Path, help="data folder (default: your user data folder)")
    sub = top.add_subparsers(dest="command", required=True)

    def add(name, function, text):  # type: ignore[no-untyped-def]
        item = sub.add_parser(name, help=text, description=text)
        item.set_defaults(run=function)
        return item

    add("setup", cmd_setup, "Explain what TrapAI does and set it up").add_argument(
        "--yes", action="store_true")
    decoy = add("decoy", cmd_decoy, "Add, list or remove decoys")
    actions = decoy.add_subparsers(dest="action", required=True)
    new = actions.add_parser("add")
    new.add_argument("type", choices=[t.value for t in DecoyType])
    new.add_argument("path", nargs="?")
    new.add_argument("--label")
    actions.add_parser("list")
    actions.add_parser("remove").add_argument("decoy_id")
    monitor = add("monitor", cmd_monitor, "Watch the decoys and show alerts here")
    monitor.add_argument("--background", action="store_true", help=argparse.SUPPRESS)
    monitor.add_argument("--restarted", action="store_true", help=argparse.SUPPRESS)
    add("start", cmd_start, "Watch the decoys in the background")
    add("stop", cmd_stop, "Stop watching")
    add("background", cmd_background, "Used by 'start' and at login")
    autostart = add("autostart", cmd_autostart, "Start TrapAI when you sign in, or stop doing so")
    autostart.add_argument("action", choices=["on", "off"])
    autostart.add_argument("--yes", action="store_true")
    add("status", cmd_status, "Show what is monitored and what this computer supports")
    alerts = add("alerts", cmd_alerts, "List recent alerts")
    alerts.add_argument("--all", action="store_true", help="include routine activity")
    alerts.add_argument("--limit", type=int, default=50)
    show = add("show", cmd_show, "Show one alert in full")
    show.add_argument("event_id")
    show.add_argument("--json", action="store_true")
    add("allow", cmd_allow, "Stop alerts for this program and decoy").add_argument("event_id")
    add("discover", cmd_discover, "Find AI agents and MCP servers on this computer")
    add("mcp-decoy", cmd_mcp, "Run a decoy MCP server (started by an AI application)"
        ).add_argument("decoy_id")
    add("verify", cmd_verify, "Check that the recorded history is intact")
    add("export", cmd_export, "Save all recorded activity to a file").add_argument("file")
    add("delete-history", cmd_delete_history, "Delete recorded activity").add_argument(
        "--yes", action="store_true")
    add("uninstall", cmd_uninstall, "Remove decoys, settings and recorded activity"
        ).add_argument("--yes", action="store_true")
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="replace")  # old consoles cannot show every file name
    try:
        return int(args.run(args, Home(args.home)))
    except (ConfigError, DecoyError, WatchError, AlreadyRunningError,
            InsecureStorageError, background.BackgroundError) as exc:
        print(render.clean(f"trapai: {exc}"), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
