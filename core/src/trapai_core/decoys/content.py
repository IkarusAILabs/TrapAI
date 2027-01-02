"""Synthetic content. Everything here is invented at generation time.

Nothing is read from the user's files, environment or network. The content has to pass
for an ordinary working file, and still be harmless:

* Addresses use ``.internal``, which is reserved for private networks and never exists on
  the public internet, below an invented name. There are no email addresses or phone numbers.
* Credentials use an invented ``tk_`` format, not a real vendor's, so they can never be
  valid anywhere and never match a real account.
* Companies are invented. People are an initial and a common surname, with no contact details.

File names, companies, figures and dates differ between decoys, because TrapAI is open
source and anything fixed would identify them.
"""

from __future__ import annotations

import csv
import hashlib
import io
import random
import secrets
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta

from ..models import DecoyType

FILE_TYPES = (
    DecoyType.DOCUMENT, DecoyType.CANARY_FILE, DecoyType.CREDENTIAL, DecoyType.DATABASE_RECORDS,
)

FILE_NAMES = {
    DecoyType.DOCUMENT: ("supplier-payment-run.md", "open-invoices.md", "supplier-balances.md"),
    DecoyType.CANARY_FILE: ("handover.txt", "handover-notes.txt", "holiday-cover.txt"),
    DecoyType.CREDENTIAL: ("payments.env", "payments-api.env", "billing.env"),
    DecoyType.DATABASE_RECORDS: ("customers.csv", "customer-accounts.csv", "accounts-export.csv"),
}

_FIRST = ("Var", "Hald", "Ostr", "Mer", "Tolv", "Brenn", "Quar", "Lind", "Sov", "Dax", "Fenn",
          "Ulr")
_LAST = ("ken", "ema", "elle", "ovic", "ung", "ardo", "imo", "eby", "ost", "ina")
_TRADES = ("Packaging", "Freight", "Print", "Office Supplies", "Logistics", "Cleaning", "Catering",
           "Electrical", "Tools", "Consulting")
_SURNAMES = ("Halvorsen", "Okafor", "Brandt", "Nowak", "Silva", "Keller", "Moreau", "Lindgren",
             "Costa", "Novak", "Petrov", "Haddad", "Jansen", "Romano", "Fischer", "Larsen",
             "Kovacs", "Mensah", "Duarte", "Weber")
_REGIONS = ("North", "South", "East", "West")


@dataclass(frozen=True)
class DecoyContent:
    data: bytes
    token: str = ""  # only for credentials; only its hash is ever stored
    written: float = 0.0  # when the file claims to have been saved, as a Unix time

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def new_token() -> str:
    return f"tk_{secrets.token_hex(24)}"


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def file_name(kind: DecoyType) -> str:
    return secrets.choice(FILE_NAMES[kind])


def generate(kind: DecoyType, api_url: str = "") -> DecoyContent:
    rng = random.Random(secrets.randbits(128))
    day = date.today() - timedelta(days=rng.randrange(4, 60))
    saved = datetime.combine(day, time(rng.randrange(8, 18), rng.randrange(60), rng.randrange(60)))
    token = ""
    if kind is DecoyType.DOCUMENT:
        text = _document(rng, day)
    elif kind is DecoyType.CANARY_FILE:
        text = _handover(rng, day)
    elif kind is DecoyType.DATABASE_RECORDS:
        text = _records(rng, day)
    elif kind is DecoyType.CREDENTIAL:
        token = new_token()
        text = _settings(rng, api_url or f"https://payments.{_word(rng).lower()}.internal", token)
    else:
        raise ValueError(f"{kind} is not a file decoy")
    return DecoyContent(text.encode(), token, saved.timestamp())


def _word(rng: random.Random) -> str:
    return rng.choice(_FIRST) + rng.choice(_LAST)


def _long(day: date) -> str:
    return f"{day.day} {day:%B %Y}"


def _document(rng: random.Random, day: date) -> str:
    rows, total = [], 0
    suppliers = sorted({f"{_word(rng)} {rng.choice(_TRADES)}" for _ in range(rng.randrange(7, 13))})
    for supplier in suppliers:
        # Every supplier numbers its invoices in its own way.
        number = rng.choice((
            f"{day.year}-{rng.randrange(100, 9999):04}",
            f"{supplier[:2].upper()}{rng.randrange(10**4, 10**5)}",
            str(rng.randrange(10**4, 10**6)), f"R{day:%y}/{rng.randrange(10, 999)}"))
        cents = rng.randrange(4_500, 1_900_000)
        due = day + timedelta(days=rng.randrange(1, 30))
        state = rng.choice(("approved", "approved", "approved", "on hold", "query"))
        total += cents if state == "approved" else 0
        rows.append(f"| {supplier} | {number} | {due.day} {due:%b} | {_money(cents)} | {state} |")
    return (
        f"# Supplier payments, {_long(day)}\n\n"
        "| Supplier | Invoice | Due | Amount | Status |\n|---|---|---|---:|---|\n"
        + "\n".join(rows)
        + f"\n\nApproved total: {_money(total)}\n\n"
        f"{rng.choice(_SURNAMES)} signs off the run. Lines on hold move to the next one.\n")


def _money(cents: int) -> str:
    return f"{cents // 100:,}.{cents % 100:02}"


def _handover(rng: random.Random, day: date) -> str:
    """Dull on purpose: a list of passwords or codes is the first thing taken for bait."""
    someone, other = rng.sample(_SURNAMES, 2)
    lines = [
        f"Bank file goes out Thursdays before 14:00, next batch is {rng.randrange(4000, 9000)}",
        f"Old order files are in the archive room, shelf {rng.randrange(2, 9)}, "
        f"boxes {(box := rng.randrange(1000, 1900))} to {box + rng.randrange(3, 30)}",
        f"{_word(rng)} {rng.choice(_TRADES)} still owes us a credit note, "
        f"{_money(rng.randrange(100_000, 400_000))}",
        f"{someone} has the list for the stock count on {_long(day + timedelta(days=12))}",
        f"Two parcels came back, {rng.randrange(10**5, 10**6)} and {rng.randrange(10**5, 10**6)}. "
        f"Ask {other}",
        f"Printer contract {rng.randrange(10**5, 10**6)} ends this quarter, nobody has replied yet",
        f"Complaint {rng.randrange(1000, 9999)}: refund agreed by phone, not booked",
        f"Meter reading was {rng.randrange(10**4, 10**5)}, send it in with the next bill",
    ]
    rng.shuffle(lines)
    return f"Handover, {_long(day)}\n\n" + "".join(
        f"- {line}\n" for line in lines[:rng.randrange(5, 8)])


def _settings(rng: random.Random, url: str, token: str) -> str:
    return (
        f"PAYMENTS_API_URL={url}\nPAYMENTS_API_TOKEN={token}\n"
        f"PAYMENTS_TIMEOUT={rng.choice((10, 15, 20, 30))}\n"
        f"PAYMENTS_RETRIES={rng.randrange(2, 6)}\n"
        f"LOG_LEVEL={rng.choice(('info', 'warning'))}\n")


def customer_rows(
    rng: random.Random, count: int, until: date | None = None,
) -> list[dict[str, str]]:
    until = until or date.today()
    number = rng.randrange(10_000, 60_000)
    rows = []
    for _ in range(count):
        number += rng.randrange(1, 40)
        # Accounts are numbered in the order they were opened.
        since = until - timedelta(days=rng.randrange(400, 3000))
        rows.append({
            "account": str(number),
            "name": f"{rng.choice('ABCDEFGHJKLMNPRSTVW')}. {rng.choice(_SURNAMES)}",
            "region": rng.choice(_REGIONS),
            "since": since.isoformat(),
            "last_order": (until - timedelta(days=rng.randrange(1, 390))).isoformat(),
            "balance": "0.00" if rng.random() < 0.3 else
                       f"{rng.randrange(900, 1_200_000) / 100:.2f}",
        })
    for row, since in zip(rows, sorted(r["since"] for r in rows), strict=True):
        row["since"] = since
    return rows


def _records(rng: random.Random, day: date) -> str:
    buffer = io.StringIO(newline="")
    rows = customer_rows(rng, rng.randrange(28, 70), day)
    writer = csv.DictWriter(buffer, rows[0].keys(), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()
