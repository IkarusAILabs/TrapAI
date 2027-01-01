"""Tenants, nodes, users, decoy assignments and policies.

Each tenant's evidence lives in its own folder with its own database and key.
No query can reach another tenant's evidence, because no store holds both.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from trapai_core import security
from trapai_core.decoys import FILE_TYPES
from trapai_core.evidence import EvidenceStore
from trapai_core.models import DecoyType, new_id, utc_now
from trapai_core.policy import AgentPolicy

from .auth import new_secret, token_hash


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return list(Role).index(self)


@dataclass(frozen=True)
class User:
    tenant_id: str
    name: str
    role: Role


@dataclass(frozen=True)
class Node:
    tenant_id: str
    node_id: str
    secret: str


@dataclass(frozen=True)
class Assignment:
    decoy_id: str
    node_id: str
    decoy_type: DecoyType
    location: str  # relative path for files, port for API decoys
    label: str
    active: bool = True


class DirectoryError(ValueError):
    pass


_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants(tenant_id TEXT PRIMARY KEY, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nodes(node_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  secret TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS users(token_sha256 TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  name TEXT NOT NULL, role TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
  UNIQUE(tenant_id, name));
CREATE TABLE IF NOT EXISTS decoys(decoy_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  node_id TEXT NOT NULL, decoy_type TEXT NOT NULL, location TEXT NOT NULL,
  label TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS policies(tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
  body TEXT NOT NULL, PRIMARY KEY(tenant_id, agent_id));
"""


class Directory:
    def __init__(self, root: Path) -> None:
        self.root = security.private_dir(Path(root))
        path = self.root / "control.db"
        if not path.exists():
            security.write_new(path, b"")
        self._db = sqlite3.connect(path, timeout=30, isolation_level=None,
                                   check_same_thread=False)
        self._db.executescript(_SCHEMA)
        self._lock = threading.RLock()
        self._stores: dict[str, EvidenceStore] = {}

    def close(self) -> None:
        with self._lock:
            for store in self._stores.values():
                store.close()
            self._db.close()

    def _run(self, query: str, *args: Any) -> list[tuple[Any, ...]]:
        with self._lock:
            return self._db.execute(query, args).fetchall()

    def _insert(self, query: str, *args: Any) -> None:
        try:
            self._run(query, *args)
        except sqlite3.IntegrityError as exc:
            raise DirectoryError("that name is already in use") from exc

    # tenants ------------------------------------------------------------------

    def add_tenant(self, tenant_id: str) -> None:
        if not _NAME.fullmatch(tenant_id):
            raise DirectoryError("use lower-case letters, digits and hyphens")
        self._insert("INSERT INTO tenants VALUES(?,?)", tenant_id, utc_now())
        self.evidence(tenant_id).audit("operator", "tenant.created")

    def evidence(self, tenant_id: str) -> EvidenceStore:
        with self._lock:
            if tenant_id not in self._stores:
                self._require_tenant(tenant_id)
                parent = security.private_dir(self.root / "tenants")
                self._stores[tenant_id] = EvidenceStore(
                    security.confined(parent, tenant_id))
            return self._stores[tenant_id]

    def _require_tenant(self, tenant_id: str) -> None:
        if not self._run("SELECT 1 FROM tenants WHERE tenant_id=?", tenant_id):
            raise DirectoryError("no such tenant")

    # identities ---------------------------------------------------------------

    def enrol_node(self, tenant_id: str) -> Node:
        self._require_tenant(tenant_id)
        node = Node(tenant_id, new_id("node"), new_secret())
        self._insert("INSERT INTO nodes(node_id,tenant_id,secret) VALUES(?,?,?)",
                     node.node_id, tenant_id, node.secret)
        self.evidence(tenant_id).audit("operator", "node.enrolled", node_id=node.node_id)
        return node

    def node(self, node_id: str) -> Node | None:
        rows = self._run(
            "SELECT tenant_id,node_id,secret FROM nodes WHERE node_id=? AND revoked=0", node_id)
        return Node(*rows[0]) if rows else None

    def revoke_node(self, tenant_id: str, node_id: str) -> None:
        self._run("UPDATE nodes SET revoked=1 WHERE tenant_id=? AND node_id=?",
                  tenant_id, node_id)
        self.evidence(tenant_id).audit("operator", "node.revoked", node_id=node_id)

    def add_user(self, tenant_id: str, name: str, role: Role) -> str:
        """Return the user's token. It is shown once; only its hash is kept."""
        self._require_tenant(tenant_id)
        if not _NAME.fullmatch(name):
            raise DirectoryError("use lower-case letters, digits and hyphens")
        token = new_secret()
        self._insert("INSERT INTO users(token_sha256,tenant_id,name,role) VALUES(?,?,?,?)",
                     token_hash(token), tenant_id, name, role.value)
        self.evidence(tenant_id).audit("operator", "user.added", name=name, role=role.value)
        return token

    def user(self, token: str) -> User | None:
        rows = self._run("SELECT tenant_id,name,role FROM users WHERE token_sha256=? "
                         "AND revoked=0", token_hash(token))
        return User(rows[0][0], rows[0][1], Role(rows[0][2])) if rows else None

    def revoke_user(self, tenant_id: str, name: str) -> None:
        self._run("UPDATE users SET revoked=1 WHERE tenant_id=? AND name=?", tenant_id, name)
        self.evidence(tenant_id).audit("operator", "user.revoked", name=name)

    # decoys -------------------------------------------------------------------

    def assign(self, tenant_id: str, node_id: str, kind: DecoyType, location: str,
               label: str) -> Assignment:
        node = self.node(node_id)
        if node is None or node.tenant_id != tenant_id:
            raise DirectoryError("no such node")
        if kind in FILE_TYPES:
            security.confined(Path("/decoy-root"), location)  # the node checks again
        elif kind is DecoyType.API_ENDPOINT:
            if not location.isascii() or not location.isdigit() or not (
                    1024 <= int(location) <= 65535):
                raise DirectoryError("location must be a port from 1024 to 65535")
        else:
            raise DirectoryError("MCP decoys cannot be assigned to a node yet")
        item = Assignment(new_id("decoy"), node_id, kind, location, label[:256] or location)
        self._insert("INSERT INTO decoys(decoy_id,tenant_id,node_id,decoy_type,location,label)"
                     " VALUES(?,?,?,?,?,?)",
                     item.decoy_id, tenant_id, node_id, kind.value, location, item.label)
        return item

    def assignments(self, tenant_id: str, node_id: str | None = None) -> list[Assignment]:
        rows = self._run(
            "SELECT decoy_id,node_id,decoy_type,location,label,active FROM decoys "
            "WHERE tenant_id=? AND (? IS NULL OR node_id=?)", tenant_id, node_id, node_id)
        return [Assignment(r[0], r[1], DecoyType(r[2]), r[3], r[4], bool(r[5])) for r in rows]

    def unassign(self, tenant_id: str, decoy_id: str) -> bool:
        with self._lock:
            return self._db.execute(
                "UPDATE decoys SET active=0 WHERE tenant_id=? AND decoy_id=? AND active=1",
                (tenant_id, decoy_id)).rowcount == 1

    # policies -----------------------------------------------------------------

    def set_policy(self, tenant_id: str, policy: AgentPolicy) -> None:
        self._run("INSERT OR REPLACE INTO policies VALUES(?,?,?)", tenant_id, policy.agent_id,
                  json.dumps(policy_to_dict(policy)))

    def policies(self, tenant_id: str) -> tuple[AgentPolicy, ...]:
        rows = self._run("SELECT body FROM policies WHERE tenant_id=? ORDER BY agent_id",
                         tenant_id)
        return tuple(policy_from_dict(json.loads(r[0])) for r in rows)


def policy_to_dict(policy: AgentPolicy) -> dict[str, Any]:
    return {
        "agent_id": policy.agent_id, "name": policy.name, "source": policy.source,
        "capabilities": sorted(policy.capabilities),
        "match_names": sorted(policy.match_names),
        "match_scripts": sorted(policy.match_scripts),
    }


def policy_from_dict(data: Any) -> AgentPolicy:
    def texts(key: str) -> frozenset[str]:
        value = data.get(key, [])
        if not isinstance(value, list) or len(value) > 64 or not all(
                isinstance(v, str) and 0 < len(v) <= 256 for v in value):
            raise DirectoryError(f"{key} must be a short list of text")
        return frozenset(value)

    if not isinstance(data, dict):
        raise DirectoryError("a policy must be an object")
    for key in ("agent_id", "name", "source"):
        if not isinstance(data.get(key), str) or not 0 < len(data[key]) <= 256:
            raise DirectoryError(f"{key} is required")
    try:
        return AgentPolicy(data["agent_id"], data["name"], texts("capabilities"),
                           data["source"], texts("match_names"), texts("match_scripts"))
    except ValueError as exc:
        raise DirectoryError(str(exc)) from exc
