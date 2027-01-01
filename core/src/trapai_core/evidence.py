"""Tamper-evident local evidence.

Records form an HMAC chain over the SHA-256 of each payload, so a payload can
be deleted (retention, user request) while the chain stays verifiable. Every
deletion is itself a chained record that names what it removed.

Limits, stated plainly: this is tamper *evidence*, not tamper *proofing*.
Someone who can read the key file can rebuild the chain, and restoring an old
copy of the whole directory is not detectable locally. Corporate reduces this
by copying events to the control plane as they happen.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import security
from .models import new_id, utc_now

KINDS = ("event", "assessment", "annotation", "audit", "purge")
_OPEN_PATIENCE = 3.0  # seconds
_GENESIS = "0" * 64


@dataclass(frozen=True)
class Record:
    seq: int
    kind: str
    record_id: str
    created_at: str
    payload: dict[str, Any] | None  # None once purged


@dataclass
class Verification:
    ok: bool
    records: int
    purged: int
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class EvidenceStore:
    """One store, one directory, one key. Corporate uses one per tenant."""

    def __init__(self, directory: Path) -> None:
        self.directory = security.private_dir(Path(directory))
        self._key = security.load_or_create_key(self.directory / "evidence.key")
        self._head = self.directory / "head.json"
        self._path = self.directory / "evidence.db"
        if not self._path.exists():
            try:
                security.write_new(self._path, b"")
            except FileExistsError:
                pass
        self._lock = threading.RLock()
        self._db = self._open()

    def _open(self) -> sqlite3.Connection:
        """Open the database, trying again for a moment if another process is closing it.

        The last process to close it removes two helper files. On Windows, opening it at
        that instant fails. Nothing has been written yet, so trying again is safe.
        """
        end = time.monotonic() + _OPEN_PATIENCE
        while True:
            db = sqlite3.connect(
                self._path, timeout=30, isolation_level=None, check_same_thread=False)
            try:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("PRAGMA secure_delete=ON")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS records("
                    "seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, record_id TEXT NOT NULL UNIQUE,"
                    "created_at TEXT NOT NULL, payload TEXT, payload_sha256 TEXT NOT NULL,"
                    "mac TEXT NOT NULL)")
                return db
            except sqlite3.OperationalError as exc:
                db.close()
                passing = exc.sqlite_errorcode & 0xFF in (
                    sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN)
                if not passing or time.monotonic() > end:
                    raise
            except BaseException:
                db.close()
                raise
            time.sleep(0.02)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> EvidenceStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def _write(self) -> Iterator[None]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")  # also serialises other processes
            try:
                yield
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _mac(self, *parts: object) -> str:
        message = json.dumps([str(p) for p in parts], separators=(",", ":")).encode()
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def _tail(self) -> tuple[int, str]:
        row = self._db.execute("SELECT seq, mac FROM records ORDER BY seq DESC LIMIT 1").fetchone()
        return row or (0, _GENESIS)

    def append(self, kind: str, payload: dict[str, Any], record_id: str | None = None) -> bool:
        """Append a record. Returns False if ``record_id`` was already stored."""
        with self._write():
            return self._append(kind, payload, record_id)

    def append_all(self, items: list[tuple[str, dict[str, Any], str | None]]) -> bool:
        """Append records atomically. If the first is already stored, store none."""
        with self._write():
            if not self._append(*items[0]):
                return False
            for item in items[1:]:
                self._append(*item)
            return True

    def _append(self, kind: str, payload: dict[str, Any], record_id: str | None) -> bool:
        if kind not in KINDS:
            raise ValueError(f"unknown record kind: {kind}")
        record_id = record_id or new_id(kind)
        if self._db.execute("SELECT 1 FROM records WHERE record_id=?", (record_id,)).fetchone():
            return False
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        digest = hashlib.sha256(body.encode()).hexdigest()
        previous_seq, previous_mac = self._tail()
        seq, created = previous_seq + 1, utc_now()
        mac = self._mac(previous_mac, seq, kind, record_id, created, digest)
        self._db.execute(
            "INSERT INTO records VALUES(?,?,?,?,?,?,?)",
            (seq, kind, record_id, created, body, digest, mac),
        )
        self._write_head(seq, mac, previous_seq, previous_mac)
        return True

    def _write_head(self, seq: int, mac: str, previous_seq: int, previous_mac: str) -> None:
        head = {"seq": seq, "mac": mac, "previous_seq": previous_seq, "previous_mac": previous_mac}
        head["head_mac"] = self._mac("head", seq, mac, previous_seq, previous_mac)
        security.write_private(self._head, json.dumps(head).encode())

    def records(
        self, kind: str | None = None, since: str | None = None, limit: int | None = None
    ) -> list[Record]:
        """Newest first."""
        query, args = "SELECT seq,kind,record_id,created_at,payload FROM records WHERE 1=1", []
        if kind:
            query += " AND kind=?"
            args.append(kind)
        if since:
            query += " AND created_at>=?"
            args.append(since)
        query += " ORDER BY seq DESC"
        if limit is not None:
            query += " LIMIT ?"
            args.append(int(limit))
        with self._lock:
            rows = self._db.execute(query, args).fetchall()
        return [Record(r[0], r[1], r[2], r[3], json.loads(r[4]) if r[4] else None) for r in rows]

    def get(self, record_id: str) -> Record | None:
        with self._lock:
            row = self._db.execute(
                "SELECT seq,kind,record_id,created_at,payload FROM records WHERE record_id=?",
                (record_id,),
            ).fetchone()
        return Record(*row[:4], json.loads(row[4]) if row[4] else None) if row else None

    def audit(self, actor: str, action: str, **details: Any) -> None:
        self.append("audit", {"actor": actor, "action": action, "details": details})

    def verify(self) -> Verification:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")  # no writer between rows and head
            try:
                rows = self._db.execute("SELECT * FROM records ORDER BY seq").fetchall()
                head_bytes = self._head.read_bytes() if self._head.exists() else None
            finally:
                self._db.execute("COMMIT")
        problems: list[str] = []
        warnings: list[str] = []
        missing: dict[int, str] = {}
        authorised: dict[int, str] = {}
        previous, expected = _GENESIS, 1
        for seq, kind, record_id, created, body, digest, mac in rows:
            if seq != expected:
                problems.append(f"records {expected} to {seq - 1} are missing")
            if not hmac.compare_digest(
                mac, self._mac(previous, seq, kind, record_id, created, digest)
            ):
                problems.append(f"record {seq} was altered or reordered")
            if body is None:
                missing[seq] = digest
            elif hashlib.sha256(body.encode()).hexdigest() != digest:
                problems.append(f"the content of record {seq} was altered")
            elif kind == "purge":
                for item_seq, item_digest in json.loads(body)["removed"]:
                    authorised[item_seq] = item_digest
            previous, expected = mac, seq + 1
        for seq, digest in missing.items():
            if authorised.get(seq) != digest:
                problems.append(f"the content of record {seq} was removed without a purge record")
        tail = (rows[-1][0], rows[-1][6]) if rows else (0, _GENESIS)
        self._check_head(head_bytes, tail, problems, warnings)
        return Verification(not problems, len(rows), len(missing), problems, warnings)

    def _check_head(
        self, raw: bytes | None, tail: tuple[int, str], problems: list[str], warnings: list[str]
    ) -> None:
        if raw is None:
            if tail[0]:
                problems.append("the chain head file is missing")
            return
        try:
            head = json.loads(raw)
            fields = [head[k] for k in ("seq", "mac", "previous_seq", "previous_mac")]
            genuine = hmac.compare_digest(head["head_mac"], self._mac("head", *fields))
        except (ValueError, KeyError, TypeError):
            genuine = False
        if not genuine:
            problems.append("the chain head file was altered")
        elif (fields[0], fields[1]) == tail:
            return
        elif (fields[2], fields[3]) == tail:
            warnings.append(
                f"record {fields[0]} is missing: a write was interrupted, or the last "
                "record was removed"
            )
        else:
            problems.append(f"the newest records are missing (expected up to {fields[0]})")

    def purge(self, actor: str, reason: str, before: datetime | None = None) -> int:
        """Delete event content. Audit and purge records are kept."""
        query = (
            "SELECT seq, payload_sha256 FROM records WHERE payload IS NOT NULL"
            " AND kind IN ('event','assessment','annotation')"
        )
        args: list[str] = []
        if before is not None:
            query += " AND created_at<?"
            args.append(before.astimezone(UTC).isoformat(timespec="milliseconds")[:23] + "Z")
        with self._write():
            removed = self._db.execute(query, args).fetchall()
            if removed:
                self._db.executemany(
                    "UPDATE records SET payload=NULL WHERE seq=?", [(r[0],) for r in removed]
                )
                self._append(
                    "purge",
                    {"actor": actor, "reason": reason, "removed": [list(r) for r in removed]},
                    None,
                )
        if removed:
            with self._lock:
                self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return len(removed)

    def apply_retention(self, days: int) -> int:
        if days < 1:
            raise ValueError("retention must be at least one day")
        return self.purge("retention", f"older than {days} days",
                          datetime.now(UTC) - timedelta(days=days))

    def export(self, path: Path) -> int:
        """Write all readable records, plus the verification result, to a new file."""
        check = self.verify()
        records = [
            {"seq": r.seq, "kind": r.kind, "record_id": r.record_id,
             "created_at": r.created_at, "payload": r.payload}
            for r in reversed(self.records())
        ]
        document = {
            "format": "trapai-evidence-export/1",
            "exported_at": utc_now(),
            "verification": {"ok": check.ok, "problems": check.problems,
                             "warnings": check.warnings, "purged": check.purged},
            "records": records,
        }
        security.write_new(Path(path), json.dumps(document, indent=2).encode())
        return len(records)

    def destroy(self) -> None:
        """Delete the whole store, including its key. Cannot be undone."""
        self.close()
        shutil.rmtree(self.directory)
