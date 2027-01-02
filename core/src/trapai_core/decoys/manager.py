"""Decoy lifecycle: deployed -> retired, with the registry kept on disk."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from pathlib import Path

from .. import security
from ..evidence import EvidenceStore
from ..models import DecoyType, new_id, utc_now, valid_identifier
from .content import FILE_TYPES, generate, token_hash


class DecoyError(RuntimeError):
    """A decoy could not be deployed or retired safely."""


class DecoyState(StrEnum):
    DEPLOYED = "deployed"
    RETIRED = "retired"


@dataclass(frozen=True)
class Decoy:
    decoy_id: str
    decoy_type: DecoyType
    label: str
    location: str
    created_at: str
    state: DecoyState = DecoyState.DEPLOYED
    content_sha256: str = ""
    token_sha256: str = ""
    created_directories: tuple[str, ...] = ()
    retired_at: str = ""

    @property
    def is_file(self) -> bool:
        return self.decoy_type in FILE_TYPES


class DecoyManager:
    """Creates and removes decoys. It never overwrites, and only deletes its own files."""

    def __init__(self, directory: Path, store: EvidenceStore, actor: str = "local-user") -> None:
        self._path = security.private_dir(Path(directory)) / "decoys.json"
        self._store = store
        self._actor = actor
        self._lock = threading.RLock()

    def all(self) -> list[Decoy]:
        with self._lock:
            if not self._path.exists():
                return []
            raw = json.loads(security.read_private(self._path))
        return [
            Decoy(**{
                **item,
                "decoy_type": DecoyType(item["decoy_type"]),
                "state": DecoyState(item["state"]),
                "created_directories": tuple(item["created_directories"]),
            })
            for item in raw["decoys"]
        ]

    def active(self) -> list[Decoy]:
        return [d for d in self.all() if d.state is DecoyState.DEPLOYED]

    def get(self, decoy_id: str) -> Decoy:
        for decoy in self.all():
            if decoy.decoy_id == decoy_id:
                return decoy
        raise DecoyError(f"no decoy with id {decoy_id}")

    def find_token(self, token: str) -> Decoy | None:
        digest = token_hash(token)
        return next((d for d in self.active() if d.token_sha256 == digest), None)

    def deploy_file(
        self, kind: DecoyType, path: Path, label: str = "", decoy_id: str | None = None,
        api_url: str = "",
    ) -> Decoy:
        if kind not in FILE_TYPES:
            raise DecoyError(f"{kind} is not a file decoy")
        # Resolve the folder, not the file, so a symlink at the target is refused.
        path = Path(path).expanduser()
        parent = path.parent
        created: list[str] = []
        try:
            missing = parent
            while not missing.exists():
                created.append(str(missing))
                missing = missing.parent
            parent.mkdir(parents=True, exist_ok=True)
            target = parent.resolve() / path.name
            content = generate(kind, api_url)
            security.write_new(target, content.data)
            # Decoys all saved at the same moment would stand out. The registry keeps the real
            # time. Not every system can set a time without following a link that appears now.
            os.utime(target, (content.written, content.written),
                     **({"follow_symlinks": False} if os.utime in os.supports_follow_symlinks
                        else {}))
        except FileExistsError as exc:
            raise DecoyError(f"{path} already exists; TrapAI never overwrites files") from exc
        except OSError as exc:
            raise DecoyError(f"cannot create {path}: {exc.strerror}") from exc
        decoy = Decoy(
            self._new_id(decoy_id), kind, label or target.name, str(target), utc_now(),
            content_sha256=content.sha256,
            token_sha256=token_hash(content.token) if content.token else "",
            created_directories=tuple(created),
        )
        try:
            self._save(decoy)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        return decoy

    def register_service(
        self, kind: DecoyType, location: str, label: str, decoy_id: str | None = None
    ) -> Decoy:
        """Register an API or MCP decoy, which has no file."""
        if kind in FILE_TYPES:
            raise DecoyError(f"{kind} needs a file")
        decoy = Decoy(self._new_id(decoy_id), kind, label, location, utc_now())
        self._save(decoy)
        return decoy

    def retire(self, decoy_id: str) -> tuple[Decoy, str]:
        """Retire a decoy. Returns it with a note about what happened to the file."""
        decoy = self.get(decoy_id)
        if decoy.state is DecoyState.RETIRED:
            return decoy, "It was already retired."
        note = self._remove_file(decoy) if decoy.is_file else "No file to remove."
        decoy = replace(decoy, state=DecoyState.RETIRED, retired_at=utc_now(), token_sha256="")
        self._save(decoy)
        return decoy, note

    @staticmethod
    def _remove_file(decoy: Decoy) -> str:
        path = Path(decoy.location)
        try:
            if path.is_symlink():
                return f"Kept {path}: it was replaced by a link."
            data = path.read_bytes()
        except FileNotFoundError:
            return "The file was already gone."
        except OSError as exc:
            return f"Kept {path}: {exc.strerror}."
        if hashlib.sha256(data).hexdigest() != decoy.content_sha256:
            return f"Kept {path}: its content changed, so it may hold something you need."
        path.unlink()
        for directory in decoy.created_directories:
            try:
                os.rmdir(directory)  # only succeeds if empty
            except OSError:
                break
        return f"Removed {path}."

    def _new_id(self, decoy_id: str | None) -> str:
        decoy_id = decoy_id or new_id("decoy")
        if not valid_identifier(decoy_id):
            raise DecoyError("invalid decoy id")
        if any(d.decoy_id == decoy_id for d in self.all()):
            raise DecoyError(f"decoy id {decoy_id} is already in use")
        return decoy_id

    def _save(self, decoy: Decoy) -> None:
        with self._lock:
            items = [d for d in self.all() if d.decoy_id != decoy.decoy_id] + [decoy]
            security.write_private(
                self._path,
                json.dumps({"version": 1, "decoys": [asdict(d) for d in items]}, indent=2).encode())
        self._store.audit(self._actor, f"decoy.{decoy.state.value}", decoy_id=decoy.decoy_id,
                          decoy_type=decoy.decoy_type.value, location=decoy.location)
