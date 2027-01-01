from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest
from trapai_core.evidence import EvidenceStore
from trapai_core.models import (
    Attribution,
    AttributionStatus,
    Confidence,
    DecoyType,
    Edition,
    Interaction,
    Observation,
    ProcessRef,
)
from trapai_core.pipeline import EventFactory
from trapai_core.sensors import best_sensor

ROOT = Path(__file__).resolve().parents[1]


WINDOWS = sys.platform == "win32"
READER = "cmd" if WINDOWS else "cat"  # a small program that opens a file and exits


def read_with_program(path) -> list[str]:
    return ["cmd", "/c", "type", str(path)] if WINDOWS else ["cat", str(path)]


def start_program(command, **kw) -> subprocess.Popen:
    """Start a program that :func:`stop_program` can ask to stop."""
    flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {}
    return subprocess.Popen(command, **flags, **kw)


def stop_program(program) -> None:
    program.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM)


def freeze(program) -> None:
    """Suspend every thread of a program, as a debugger or Task Manager can."""
    import ctypes
    from ctypes import wintypes

    suspend = ctypes.WinDLL("ntdll").NtSuspendProcess
    suspend.argtypes = [wintypes.HANDLE]
    assert suspend(int(program._handle)) == 0


@pytest.fixture
def need_naming(tmp_path):
    """For tests that need a sensor able to name the program behind an open."""
    sensor = best_sensor(tmp_path)
    able = sensor.capabilities.attributes_process
    sensor.close()
    if not able:
        if os.environ.get("TRAPAI_REQUIRE_NAMING"):
            pytest.fail("naming programs is required in this environment")
        pytest.skip("this system cannot name programs")


@pytest.fixture
def private(tmp_path):
    path = tmp_path / "private"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def store(private):
    with EvidenceStore(private / "evidence") as item:
        yield item


def process(pid=100, name="cat", exe="/usr/bin/cat", script="", started="5"):
    return ProcessRef(pid, started, name, exe, script, 1000)


def observation(
    interaction=Interaction.OPENED, decoy_id="decoy-1", decoy_type=DecoyType.DOCUMENT,
    actor=None, parents=(), **kw,
):
    who = Attribution(
        AttributionStatus.ATTRIBUTED, "test", "test", Confidence.HIGH, actor, tuple(parents)
    ) if actor else Attribution.unknown("not seen")
    return Observation(decoy_id, decoy_type, "/x/doc.md", interaction, "test", "open", who, **kw)


def event(edition=Edition.PERSONAL, environment="device-1", **kw):
    return EventFactory(edition, environment).build(observation(**kw))
