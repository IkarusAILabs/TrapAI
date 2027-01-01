from __future__ import annotations

import os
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

ROOT = Path(__file__).resolve().parents[1]


def lease_supported(path: Path) -> bool:
    if not sys.platform.startswith("linux"):
        return False
    from trapai_core.sensors.linux_lease import LeaseSensor

    return LeaseSensor.supported(path)


@pytest.fixture
def need_lease(tmp_path):
    if not lease_supported(tmp_path):
        if os.environ.get("TRAPAI_REQUIRE_LEASE"):
            pytest.fail("file leases are required in this environment")
        pytest.skip("file leases are not supported here")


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
