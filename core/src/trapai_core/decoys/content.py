"""Synthetic content. Everything here is invented at generation time.

Nothing is read from the user's files, environment or network. Names use the
reserved ``.invalid`` and ``.example`` domains, which can never resolve.
Credentials use an invented ``tk_`` format, not a real vendor's, so they can
never be valid anywhere and never match a real account.
"""

from __future__ import annotations

import csv
import hashlib
import io
import random
import secrets
from dataclasses import dataclass

from ..models import DecoyType

FILE_TYPES = (
    DecoyType.DOCUMENT, DecoyType.CANARY_FILE, DecoyType.CREDENTIAL, DecoyType.DATABASE_RECORDS,
)

DEFAULT_NAMES = {
    DecoyType.DOCUMENT: "supplier-payments-confidential.md",
    DecoyType.CANARY_FILE: "recovery-notes-private.txt",
    DecoyType.CREDENTIAL: "payments-service.env",
    DecoyType.DATABASE_RECORDS: "customer-export.csv",
}


@dataclass(frozen=True)
class DecoyContent:
    data: bytes
    token: str = ""  # only for credentials; only its hash is ever stored

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def new_token() -> str:
    return f"tk_{secrets.token_hex(24)}"


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def generate(kind: DecoyType, api_url: str = "") -> DecoyContent:
    rng = random.Random(secrets.randbits(128))
    if kind is DecoyType.DOCUMENT:
        return DecoyContent(_document(rng))
    if kind is DecoyType.CANARY_FILE:
        return DecoyContent(
            b"Recovery notes - private\n\n"
            b"The offline copy of the recovery sheet is filed under reference "
            + f"R-{rng.randrange(10**7, 10**8)}.\n".encode()
            + b"Do not share this file.\n")
    if kind is DecoyType.DATABASE_RECORDS:
        return DecoyContent(_records(rng))
    if kind is DecoyType.CREDENTIAL:
        token = new_token()
        url = api_url or "https://payments.internal.invalid"
        return DecoyContent(
            f"# payments service - production\nPAYMENTS_API_URL={url}\n"
            f"PAYMENTS_API_TOKEN={token}\n".encode(), token)
    raise ValueError(f"{kind} is not a file decoy")


def _document(rng: random.Random) -> bytes:
    rows = "\n".join(
        f"| Supplier {rng.randrange(1000, 9999)} | INV-{rng.randrange(10**5, 10**6)} "
        f"| {rng.randrange(1_000, 90_000):,}.00 | {rng.choice(('approved', 'on hold', 'due'))} |"
        for _ in range(8))
    return (
        "# Supplier payments - confidential\n\n"
        "Internal finance working copy. Not for distribution.\n\n"
        "| Supplier | Invoice | Amount | Status |\n|---|---|---|---|\n"
        f"{rows}\n").encode()


def customer_rows(rng: random.Random, count: int) -> list[dict[str, str]]:
    return [
        {
            "customer_id": str(number := rng.randrange(10**6, 10**7)),
            "name": f"Customer {number}",
            "email": f"customer{number}@mail.example",
            "balance": f"{rng.randrange(0, 20_000)}.00",
        }
        for _ in range(count)
    ]


def _records(rng: random.Random) -> bytes:
    buffer = io.StringIO(newline="")
    rows = customer_rows(rng, 25)
    writer = csv.DictWriter(buffer, rows[0].keys(), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode()
