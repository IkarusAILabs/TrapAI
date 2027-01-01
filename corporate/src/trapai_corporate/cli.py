"""The ``trapai-corporate`` command, for operators of the control plane and nodes."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import signal
import sys
import time
import urllib.request
from ipaddress import ip_address
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from trapai_core.security import InsecureStorageError

from .control_plane import ControlPlane
from .directory import Directory, DirectoryError, Role, policy_to_dict
from .node import NodeConfig, SensorNode


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class QuietHandler(WSGIRequestHandler):
    timeout = 15

    def log_message(self, format: str, *args: object) -> None:
        pass


def make_http_server(app: ControlPlane, host: str, port: int) -> WSGIServer:
    return make_server(host, port, app, ThreadedServer, QuietHandler)  # type: ignore[arg-type]


def _stop_flag() -> list[bool]:
    flag = [False]

    def stop(*_: object) -> None:
        flag[0] = True

    for name in ("SIGTERM", "SIGINT", "SIGBREAK"):  # SIGBREAK: Windows only
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), stop)
    return flag


def cmd_control(args: argparse.Namespace) -> int:
    directory = Directory(args.data)
    try:
        if args.command == "tenant-add":
            directory.add_tenant(args.tenant)
            print(f"Tenant {args.tenant} created.")
        elif args.command == "user-add":
            token = directory.add_user(args.tenant, args.name, Role(args.role))
            print(f"Token for {args.name} ({args.role}). It is shown once:\n{token}")
        elif args.command == "node-enrol":
            node = directory.enrol_node(args.tenant)
            NodeConfig(args.control_url, node.node_id, node.secret,
                       str(args.decoy_root.resolve())).save(args.output)
            print(f"Node {node.node_id} enrolled. Move this folder to the node over a secure "
                  f"channel: {args.output}")
        elif args.command == "serve":
            return _serve(args, directory)
        return 0
    finally:
        directory.close()


def _serve(args: argparse.Namespace, directory: Directory) -> int:
    if not ip_address(args.host).is_loopback and not args.behind_tls_proxy:
        print("This server speaks plain HTTP. Listen on 127.0.0.1 behind a TLS proxy, or pass "
              "--behind-tls-proxy if the network in between is private.", file=sys.stderr)
        return 1
    server = make_http_server(ControlPlane(directory), args.host, args.port)
    flag = _stop_flag()
    server.timeout = 0.5
    print(f"Control plane on http://{args.host}:{server.server_port}", flush=True)
    while not flag[0]:
        server.handle_request()
    server.server_close()
    return 0


def cmd_node(args: argparse.Namespace) -> int:
    node = SensorNode(args.data, NodeConfig.load(args.data))
    flag = _stop_flag()
    print(f"Node {node.config.node_id} running with sensor "
          f"{node.sensor.capabilities.name}", flush=True)
    next_sync = 0.0
    try:
        while not flag[0]:
            if time.monotonic() >= next_sync:
                node.sync()
                next_sync = time.monotonic() + args.sync_interval
            node.step(0.5)
    finally:
        node.close()
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    try:
        from trapai_safeai import ManifestError, load_manifest
    except ImportError:
        print("Install trapai-safeai to import SafeAI manifests.", file=sys.stderr)
        return 1
    try:
        result = load_manifest(json.loads(args.manifest.read_text(encoding="utf-8")))
    except (ManifestError, ValueError) as exc:
        print(f"Cannot use this manifest: {exc}", file=sys.stderr)
        return 1
    token = getpass.getpass("Admin token: ") if sys.stdin.isatty() else sys.stdin.readline()
    for policy in result.policies:
        request = urllib.request.Request(
            args.control_url.rstrip("/") + "/v1/policies",
            data=json.dumps(policy_to_dict(policy)).encode(),
            headers={"Authorization": f"Bearer {token.strip()}"})
        with urllib.request.urlopen(request, timeout=10):
            pass
        print(f"Policy stored: {policy.name}: {', '.join(sorted(policy.capabilities))}")
    for note in result.notes:
        print(f"Note: {note}")
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="trapai-corporate")
    sub = top.add_subparsers(dest="command", required=True)

    def control(name: str) -> argparse.ArgumentParser:
        item = sub.add_parser(name)
        item.add_argument("--data", type=Path, required=True, help="control plane data folder")
        item.set_defaults(run=cmd_control)
        return item

    control("tenant-add").add_argument("tenant")
    user = control("user-add")
    user.add_argument("tenant")
    user.add_argument("name")
    user.add_argument("role", choices=[r.value for r in Role])
    enrol = control("node-enrol")
    enrol.add_argument("tenant")
    enrol.add_argument("--control-url", required=True)
    enrol.add_argument("--decoy-root", type=Path, required=True)
    enrol.add_argument("--output", type=Path, required=True)
    serve = control("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8740)
    serve.add_argument("--behind-tls-proxy", action="store_true")
    node = sub.add_parser("node-run")
    node.add_argument("--data", type=Path, required=True, help="node data folder")
    node.add_argument("--sync-interval", type=float, default=30)
    node.set_defaults(run=cmd_node)
    importer = sub.add_parser("policy-import-safeai")
    importer.add_argument("manifest", type=Path)
    importer.add_argument("--control-url", required=True)
    importer.set_defaults(run=cmd_import)
    return top


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    args = parser().parse_args(argv)
    try:
        return int(args.run(args))
    except (DirectoryError, InsecureStorageError, ValueError, OSError) as exc:
        print(f"trapai-corporate: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
