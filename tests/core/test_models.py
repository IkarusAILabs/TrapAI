import pytest
from conftest import event, process
from trapai_core.models import Event, SchemaError


def test_round_trip_keeps_everything():
    original = event(actor=process(), parents=[process(5, "claude", "/opt/claude")])
    assert Event.from_dict(original.to_dict()) == original
    assert original.agent.name == "Claude Code"


def test_newer_minor_version_with_unknown_fields_is_accepted():
    data = event().to_dict() | {"schema_version": "1.9", "new_field": {"a": 1}}
    assert Event.from_dict(data).schema_version == "1.9"


@pytest.mark.parametrize("change", [
    {"schema_version": "2.0"}, {"schema_version": "x"}, {"schema_version": 1},
    {"timestamp": "yesterday"}, {"timestamp": "2027-01-01T00:00:00"},
    {"event_id": "../../etc"}, {"event_id": "a b"}, {"event_id": ""},
    {"interaction": "exploded"}, {"edition": None}, {"details": []},
    {"details": {"a": {"b": {"c": {"d": {"e": {}}}}}}}, {"details": {"a": "x" * 5000}},
    {"attribution": None}, {"attribution": {"status": "attributed", "method": "m",
                                            "reason": "r", "confidence": "high"}},
    {"inferences": "x"}, {"inferences": [1]}, {"agent": "claude"},
])
def test_bad_input_is_refused(change):
    with pytest.raises(SchemaError):
        Event.from_dict(event().to_dict() | change)


@pytest.mark.parametrize("value", [None, [], "x", 3])
def test_non_objects_are_refused(value):
    with pytest.raises(SchemaError):
        Event.from_dict(value)


def test_unknown_actors_are_never_merged_into_one_session():
    assert event().session_id != event().session_id


def test_a_reused_pid_is_a_different_session():
    first, second = event(actor=process(started="1")), event(actor=process(started="2"))
    assert first.session_id != second.session_id
