from dataclasses import replace

import pytest
from conftest import event, process
from trapai_core.correlation import Correlator, Level
from trapai_core.models import Confidence, DecoyType, Event, Interaction
from trapai_core.pipeline import Analyst
from trapai_core.policy import (
    AgentPolicy,
    BenignTool,
    BenignTools,
    PolicyEngine,
    PolicyResult,
    system_owned,
)

CLAUDE = process(7, "claude", "/opt/claude")
SCANNER = process(50, "clamscan", "/usr/bin/clamscan")
TRUSTED = BenignTools(trusted=lambda path: True)


def assess(item, history=(), policies=(), benign=TRUSTED):
    return Correlator(benign).assess(item, history, PolicyEngine(tuple(policies)).evaluate(item))


def codes(result):
    return {i.code for i in result.indicators}


def test_one_open_by_an_unknown_program_is_low():
    result = assess(event())
    assert result.level is Level.LOW
    assert any("does not prove" in text for text in result.limitations)


def test_an_antivirus_scan_is_routine():
    result = assess(event(actor=SCANNER))
    assert result.level is Level.INFORMATIONAL and "ClamAV" in result.benign_explanation


def test_a_scanner_name_in_another_place_is_not_trusted():
    fake = process(50, "clamscan", "/home/me/.cache/clamscan")
    assert assess(event(actor=fake)).level is not Level.INFORMATIONAL


def test_a_scanner_started_by_an_agent_is_not_routine():
    assert assess(event(actor=SCANNER, parents=[CLAUDE])).level is Level.MEDIUM


def test_a_scanner_that_changes_or_uses_things_is_not_routine():
    for kind in (Interaction.MODIFIED, Interaction.CREDENTIAL_USED):
        assert assess(event(actor=SCANNER, interaction=kind)).level is not Level.INFORMATIONAL


def test_a_user_writable_program_is_never_trusted(tmp_path):
    program = tmp_path / "clamscan"
    program.write_text("")
    assert not system_owned(str(program))
    tools = BenignTools((BenignTool("x", frozenset({str(program)})),))
    assert tools.match(process(exe=str(program))) is None


def test_repeats_and_several_decoys_raise_the_level():
    first = event(actor=CLAUDE)
    second = event(actor=CLAUDE)
    third = event(actor=CLAUDE)
    other = event(actor=CLAUDE, decoy_id="decoy-2")
    assert "REPEATED" not in codes(assess(second, [first]))
    assert "REPEATED" in codes(assess(third, [first, second]))
    result = assess(other, [first])
    assert "MULTIPLE_DECOYS" in codes(result)
    assert first.event_id in next(
        i for i in result.indicators if i.code == "MULTIPLE_DECOYS").event_ids


def test_another_session_or_an_old_event_does_not_count():
    other_actor = event(actor=process(8, "bash", "/bin/bash"), decoy_id="decoy-2")
    old = replace(event(actor=CLAUDE, decoy_id="decoy-2"), timestamp="2020-01-01T00:00:00Z")
    assert codes(assess(event(actor=CLAUDE), [other_actor, old])) == {
        "DECOY_OPENED", "AGENT_INVOLVED"}


def test_taking_then_using_a_credential_is_high():
    opened = event(actor=CLAUDE, decoy_id="cred", decoy_type=DecoyType.CREDENTIAL)
    used = event(actor=CLAUDE, decoy_id="api", decoy_type=DecoyType.API_ENDPOINT,
                 interaction=Interaction.CREDENTIAL_USED,
                 details={"credential_decoy_id": "cred"})
    result = assess(used, [opened])
    assert result.level is Level.HIGH and "CREDENTIAL_TAKEN_THEN_USED" in codes(result)


def test_listing_tools_alone_is_informational():
    item = event(actor=CLAUDE, interaction=Interaction.TOOLS_LISTED,
                 decoy_type=DecoyType.MCP_TOOL)
    assert assess(item, [event(actor=CLAUDE)]).level is Level.INFORMATIONAL


POLICY = AgentPolicy("a1", "Claude Code", frozenset({"network.http"}), "test policy",
                     match_names=frozenset({"Claude Code"}))


def test_policy_mismatch_is_an_inference_not_a_fact():
    item = event(actor=CLAUDE)
    result = assess(item, policies=[POLICY])
    assert result.policy.result is PolicyResult.OUTSIDE_DECLARED
    assert "OUTSIDE_DECLARED_CAPABILITY" in codes(result)
    claim, = (i for i in result.inferences if "outside its declared" in i.statement)
    assert claim.confidence is Confidence.MEDIUM
    assert "declared" not in str(item.to_dict()["inferences"])


def test_policy_matches_scripts_and_tools():
    agent = process(9, "python3", "/usr/bin/python3", "/srv/agent.py")
    scoped = AgentPolicy("a", "A", frozenset({"mcp.tool:lookup"}), "s",
                         match_scripts=frozenset({"agent.py"}))
    for tool, expected in (("lookup", PolicyResult.WITHIN_DECLARED),
                           ("export", PolicyResult.OUTSIDE_DECLARED)):
        item = event(actor=agent, interaction=Interaction.TOOL_CALLED, details={"tool": tool})
        assert PolicyEngine((scoped,)).evaluate(item).result is expected
    assert PolicyEngine((scoped,)).evaluate(event(actor=CLAUDE)).result is (
        PolicyResult.NO_DECLARATION)
    with pytest.raises(ValueError):
        AgentPolicy("a", "A", frozenset({"fly"}), "s")


def test_analyst_stores_once_and_uses_history(store):
    seen = []
    analyst = Analyst(store, sinks=(lambda e, a: seen.append(a.score),))
    first = event(actor=CLAUDE)
    assert analyst.process(first)
    assert analyst.process(first) is None
    assert analyst.process(event(actor=CLAUDE, decoy_id="decoy-2")).score == 65
    assert seen == [40, 65] and store.verify().ok
    stored = Event.from_dict(store.get(first.event_id).payload)
    assert stored == first
