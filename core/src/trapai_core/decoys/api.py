"""A fake internal API. It answers with invented data and makes no outgoing calls.

Recorded: method, path, query parameter names, body size, user agent, and
whether a credential was presented. Never recorded: body content, parameter
values, or any credential that is not one of our own decoys, because it could
be real.
"""

from __future__ import annotations

import json
import random
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from urllib.parse import parse_qsl, urlsplit

from .. import processes
from ..models import (
    Attribution,
    AttributionStatus,
    Confidence,
    DecoyType,
    Interaction,
    Observation,
)
from .content import customer_rows
from .manager import Decoy

Emit = Callable[[Observation], None]
_MAX_CONNECTIONS = 32


class ApiDecoy:
    """Serve one API decoy. Loopback only, unless ``allow_remote`` is set."""

    def __init__(
        self, decoy_id: str, emit: Emit, find_token: Callable[[str], Decoy | None],
        host: str = "127.0.0.1", port: int = 0, allow_remote: bool = False,
    ) -> None:
        if not allow_remote and not ip_address(host).is_loopback:
            raise ValueError("refusing to listen beyond this computer without allow_remote")
        self.decoy_id = decoy_id
        self._emit = emit
        self._find_token = find_token
        slots = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        decoy = self

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def process_request(self, request, client_address):  # type: ignore[no-untyped-def]
                if not slots.acquire(blocking=False):
                    self.shutdown_request(request)
                    return
                super().process_request(request, client_address)

            def process_request_thread(self, request, client_address):  # type: ignore[no-untyped-def]
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    slots.release()

            def handle_error(self, request, client_address):  # type: ignore[no-untyped-def]
                pass  # a broken client must not print to the user's terminal

        class Handler(BaseHTTPRequestHandler):
            server_version = "gateway"
            sys_version = ""
            timeout = 10

            def _handle(self) -> None:
                decoy._respond(self)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _handle

            def log_message(self, format: str, *args: object) -> None:
                pass

        self._server = Server((host, port), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> ApiDecoy:
        self._thread.start()
        return self

    def close(self) -> None:
        if self._thread.is_alive():
            self._server.shutdown()
        self._server.server_close()

    def _respond(self, request: BaseHTTPRequestHandler) -> None:
        # Attribute first: the client is waiting for us, so its socket still exists.
        attribution = self._attribute(request)
        parts = urlsplit(request.path)
        header = request.headers.get("Authorization", "")
        token = header[7:].strip() if header[:7].lower() == "bearer " else ""
        token = token or request.headers.get("X-Api-Key", "")
        credential = self._find_token(token) if token else None
        presented = "decoy" if credential else "other" if (token or header) else "none"
        details: dict[str, object] = {
            "method": request.command,
            "path": parts.path[:512],
            "query_parameters": sorted({k[:64] for k, _ in parse_qsl(parts.query)})[:32],
            "body_bytes": _length(request.headers.get("Content-Length")),
            "user_agent": request.headers.get("User-Agent", "")[:256],
            "credential_presented": presented,
        }
        status: int = 200 if credential else 401
        if credential:
            details["credential_decoy_id"] = credential.decoy_id
        self._emit(Observation(
            self.decoy_id, DecoyType.API_ENDPOINT, f"{self.url}{parts.path[:512]}",
            Interaction.CREDENTIAL_USED if credential else Interaction.API_CALLED,
            "decoy:api", f"{request.command} {parts.path[:512]}", attribution,
            f"http {status}", details=details))
        rows = customer_rows(random.Random(parts.path), 5)
        body = json.dumps({"data": rows} if credential else {"error": "unauthorized"}).encode()
        request.send_response(status)
        request.send_header("Content-Type", "application/json")
        request.send_header("Content-Length", str(len(body)))
        request.send_header("Connection", "close")
        request.end_headers()
        request.close_connection = True
        if request.command != "HEAD":
            request.wfile.write(body)

    def _attribute(self, request: BaseHTTPRequestHandler) -> Attribution:
        address, port = request.client_address[:2]
        if not ip_address(address).is_loopback:
            return Attribution.unknown(
                "The request came over the network. Only its address is known, and several "
                "programs can share one.", "network-peer", remote_address=address)
        if not processes.SUPPORTED:
            return Attribution.unknown(
                "Naming local callers is not supported on this system.", "loopback-socket")
        owners = processes.socket_owners(port, self._server.server_address[1])
        refs = [r for r in map(processes.inspect, sorted(owners)) if r]
        if len(refs) == 1:
            return Attribution(
                AttributionStatus.ATTRIBUTED, "loopback-socket",
                "This program owned the network connection to the decoy.", Confidence.HIGH,
                refs[0], processes.ancestors(refs[0].pid))
        if refs:
            return Attribution(
                AttributionStatus.AMBIGUOUS, "loopback-socket",
                "Several programs shared the network connection.", Confidence.LOW,
                candidates=tuple(refs[:16]))
        return Attribution.unknown(
            "The calling program belongs to another user or could not be examined.",
            "loopback-socket")


def _length(value: str | None) -> int:
    return int(value) if value and value.isascii() and value.isdigit() and len(value) < 19 else 0
