import json
import os
import sqlite3
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest
from trapai_core.evidence import EvidenceStore
from trapai_core.security import InsecureStorageError, confined, private_dir


def fill(store, count=5):
    for index in range(count):
        store.append("event", {"n": index}, f"event-{index}")


def tamper(store, sql, *args):
    with sqlite3.connect(store.directory / "evidence.db") as db:
        db.execute(sql, args)


def test_intact_history_verifies(store):
    fill(store)
    result = store.verify()
    assert result.ok and result.records == 5 and not result.warnings


@pytest.mark.parametrize("sql", [
    "UPDATE records SET payload='{\"n\":99}' WHERE seq=2",
    "UPDATE records SET created_at='2020-01-01T00:00:00.000Z' WHERE seq=2",
    "UPDATE records SET kind='audit' WHERE seq=2",
    "UPDATE records SET payload=NULL WHERE seq=2",
    "DELETE FROM records WHERE seq=2",
    "DELETE FROM records WHERE seq>=4",
    "DELETE FROM records",
])
def test_tampering_is_detected(store, sql):
    fill(store)
    tamper(store, sql)
    assert not store.verify().ok


def test_removing_only_the_last_record_is_reported(store):
    fill(store)
    tamper(store, "DELETE FROM records WHERE seq=5")
    assert "record 5 is missing" in store.verify().warnings[0]


def test_forged_record_without_the_key_is_detected(store):
    fill(store)
    tamper(store, "INSERT INTO records VALUES(6,'event','fake','2027','{}','aa','bb')")
    assert not store.verify().ok


def test_head_file_tampering_is_detected(store):
    fill(store)
    head = json.loads((store.directory / "head.json").read_text())
    (store.directory / "head.json").write_text(json.dumps(head | {"seq": 3}))
    assert not store.verify().ok
    (store.directory / "head.json").unlink()
    assert not store.verify().ok


def test_purge_removes_content_and_keeps_the_chain(store):
    fill(store)
    store.append("event", {"secret": "find-me-on-disk" * 2000}, "event-s")
    store.audit("me", "something")
    assert store.purge("me", "requested") == 6
    assert store.verify().ok and store.verify().purged == 6
    assert all(r.payload is None for r in store.records("event"))
    assert len([r for r in store.records("audit") if r.payload]) == 1
    for path in store.directory.iterdir():
        assert b"find-me-on-disk" not in path.read_bytes()


def test_retention_only_removes_old_records(store):
    fill(store, 2)
    assert store.apply_retention(1) == 0
    assert store.purge("x", "y", datetime.now(UTC) + timedelta(minutes=1)) == 2


def test_duplicate_ids_are_ignored_atomically(store):
    assert store.append_all([("event", {"a": 1}, "e"), ("assessment", {"b": 1}, "a1")])
    assert not store.append_all([("event", {"a": 1}, "e"), ("assessment", {"b": 2}, "a2")])
    assert len(store.records()) == 2


WRITER = """
import sys
from pathlib import Path
from trapai_core.evidence import EvidenceStore
with EvidenceStore(Path(sys.argv[1])) as item:
    for index in range(25):
        item.append("event", {"n": index}, f"{sys.argv[2]}-{index}")
"""


def test_several_processes_can_write(store):
    jobs = [subprocess.Popen([sys.executable, "-c", WRITER, store.directory, f"p{i}"],
                             env=os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)})
            for i in range(4)]
    assert [job.wait(60) for job in jobs] == [0, 0, 0, 0]
    result = store.verify()
    assert result.ok and result.records == 100 and not result.warnings


def test_export_never_overwrites(store, tmp_path):
    fill(store)
    target = tmp_path / "out.json"
    assert store.export(target) == 5
    assert json.loads(target.read_text())["verification"]["ok"]
    with pytest.raises(FileExistsError):
        store.export(target)


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_files_are_private(store):
    fill(store)
    for path in store.directory.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0, path.name


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_shared_storage_is_refused(tmp_path, store):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    with pytest.raises(InsecureStorageError):
        private_dir(shared)
    store.close()
    (store.directory / "evidence.key").chmod(0o644)
    with pytest.raises(InsecureStorageError):
        EvidenceStore(store.directory)


@pytest.mark.parametrize("path", [
    "../x", "/etc/passwd", "a/../../x", "", ".", "C:\\x", "..\\x", "a\0b"])
def test_confined_refuses_escape(tmp_path, path):
    with pytest.raises(ValueError):
        confined(tmp_path, path)


def test_confined_refuses_symlink_escape(tmp_path):
    (tmp_path / "root").mkdir()
    (tmp_path / "root" / "link").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        confined(tmp_path / "root", "link/x")
    assert confined(tmp_path / "root", "a/b.txt").name == "b.txt"


def test_opening_while_other_processes_close(tmp_path):
    """On Windows this can fail for an instant. It must not reach the user."""
    code = ("import sys; from pathlib import Path; from trapai_core.evidence import EvidenceStore\n"
            "for i in range(40):\n"
            "    s = EvidenceStore(Path(sys.argv[1])); s.audit('a', 'b'); s.close()")
    EvidenceStore(tmp_path / "e").close()
    env = os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)}
    workers = [subprocess.Popen([sys.executable, "-c", code, tmp_path / "e"], env=env)
               for _ in range(4)]
    assert [w.wait(60) for w in workers] == [0] * 4
    with EvidenceStore(tmp_path / "e") as store:
        assert store.verify().ok and len(list(store.records("audit", limit=1000))) == 160


def test_opening_retries_only_passing_errors(tmp_path, monkeypatch):
    real, calls = sqlite3.connect, []

    def connect(code):
        class Broken:
            def execute(self, *_):
                error = sqlite3.OperationalError("disk I/O error")
                error.sqlite_errorcode = code
                raise error

            def close(self):
                pass

        def choose(*args, **kw):
            calls.append(1)
            return Broken() if len(calls) < 3 else real(*args, **kw)
        return choose

    monkeypatch.setattr(sqlite3, "connect", connect(sqlite3.SQLITE_IOERR))
    EvidenceStore(tmp_path / "a").close()
    assert len(calls) == 3
    calls.clear()
    monkeypatch.setattr(sqlite3, "connect", connect(sqlite3.SQLITE_FULL))
    with pytest.raises(sqlite3.OperationalError):
        EvidenceStore(tmp_path / "b")
    assert len(calls) == 1
