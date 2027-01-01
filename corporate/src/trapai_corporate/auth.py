"""Node request signing and user tokens."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable

MAX_SKEW = 300


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign(secret: str, method: str, target: str, timestamp: str, nonce: str, body: bytes) -> str:
    message = "\n".join((method, target, timestamp, nonce, body_digest(body)))
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def signed_headers(
    node_id: str, secret: str, method: str, target: str, body: bytes
) -> dict[str, str]:
    timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
    return {
        "X-TrapAI-Node": node_id,
        "X-TrapAI-Timestamp": timestamp,
        "X-TrapAI-Nonce": nonce,
        "X-TrapAI-Signature": sign(secret, method, target, timestamp, nonce, body),
    }


class ReplayGuard:
    """Refuses a nonce seen within the accepted clock window."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._seen: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    def fresh(self, timestamp: str) -> bool:
        return (timestamp.isascii() and timestamp.isdigit() and len(timestamp) < 12
                and abs(self._clock() - int(timestamp)) <= MAX_SKEW)

    def first_use(self, node_id: str, nonce: str) -> bool:
        now = self._clock()
        with self._lock:
            self._seen = {k: t for k, t in self._seen.items() if now - t <= 2 * MAX_SKEW}
            if (node_id, nonce) in self._seen:
                return False
            self._seen[node_id, nonce] = now
            return True


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
