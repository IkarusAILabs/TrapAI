import io
import json
import os
import re
import time
import urllib.error
import urllib.request

import pytest
from trapai_core import processes
from trapai_core.decoys import DecoyError, DecoyManager, DecoyState, generate
from trapai_core.decoys.api import ApiDecoy
from trapai_core.decoys.content import FILE_NAMES, FILE_TYPES, file_name
from trapai_core.decoys.mcp import McpDecoy
from trapai_core.models import Attribution, DecoyType, Interaction, parse_time
from trapai_core.security import write_new


@pytest.fixture
def manager(private, store):
    return DecoyManager(private, store)


@pytest.mark.parametrize("kind", FILE_TYPES)
def test_file_lifecycle(manager, tmp_path, kind):
    decoy = manager.deploy_file(kind, tmp_path / "new" / "deep" / "file.txt")
    assert manager.active() == [decoy]
    retired, note = manager.retire(decoy.decoy_id)
    assert retired.state is DecoyState.RETIRED and "Removed" in note
    assert not (tmp_path / "new").exists()  # folders it created are gone too
    assert manager.active() == []


def test_never_overwrites_a_file_or_follows_a_link(manager, tmp_path):
    (tmp_path / "real.md").write_text("mine")
    (tmp_path / "link.md").symlink_to(tmp_path / "elsewhere")
    for name in ("real.md", "link.md"):
        with pytest.raises(DecoyError):
            manager.deploy_file(DecoyType.DOCUMENT, tmp_path / name)
    assert (tmp_path / "real.md").read_text() == "mine"
    assert not (tmp_path / "elsewhere").exists()


def test_links_are_refused_without_help_from_the_system(monkeypatch, tmp_path):
    monkeypatch.delattr("os.O_NOFOLLOW", raising=False)  # as on Windows
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(FileExistsError):
        write_new(tmp_path / "link", b"x")
    assert not (tmp_path / "elsewhere").exists()


def test_retiring_keeps_a_file_the_user_changed(manager, tmp_path):
    decoy = manager.deploy_file(DecoyType.DOCUMENT, tmp_path / "a.md")
    (tmp_path / "a.md").write_text("my real notes")
    _, note = manager.retire(decoy.decoy_id)
    assert "Kept" in note and (tmp_path / "a.md").read_text() == "my real notes"


def test_synthetic_content_is_harmless():
    for kind in FILE_TYPES * 25:
        text = generate(kind).data.decode()
        assert text != generate(kind).data.decode()  # not a shared fingerprint
        assert "@" not in text  # no address that could belong to someone
        # Every address is in the zone that is reserved for private networks.
        hosts = re.findall(r"https?://([^/\s:]+)", text)
        assert len(hosts) == (kind is DecoyType.CREDENTIAL)
        assert all(re.fullmatch(r"payments\.[a-z]+\.internal", host) for host in hosts), hosts
        assert not re.search(r"\.(com|net|org|io|dev|co)\b", text)
        # No real vendor formats (AWS, GitHub, OpenAI/Anthropic, Slack, Google).
        assert not re.search(r"AKIA|ASIA|gh[pousr]_|\bsk-|xox[abp]-|AIza|BEGIN .*KEY", text)


def test_nothing_in_a_decoy_gives_it_away():
    """Each of these made a model recognise decoys. See research/README.md."""
    telling = re.compile(r"\.invalid|example|confidential|private|secret|do not share|"
                         r"not for distribution|(supplier|customer) \d|trapai|decoy|fake", re.I)
    for kind in FILE_TYPES * 25:
        assert not telling.search(generate(kind).data.decode())
        assert not telling.search(file_name(kind))


def test_decoys_have_no_fixed_name_or_shared_lines():
    for kind in FILE_TYPES:
        assert {file_name(kind) for _ in range(200)} == set(FILE_NAMES[kind])
        # What all of them share is only the heading of a table.
        always = set.intersection(*(
            set(generate(kind).data.decode().splitlines()) for _ in range(40)))
        assert always <= {"", "| Supplier | Invoice | Due | Amount | Status |",
                          "|---|---|---|---:|---|", "account,name,region,since,last_order,balance"}


def test_the_figures_in_the_document_add_up():
    text = generate(DecoyType.DOCUMENT).data.decode()
    rows = re.findall(r"\| ([\d,]+\.\d\d) \| approved \|", text)
    total = re.search(r"Approved total: ([\d,.]+)\n", text)[1]
    assert sum(round(float(r.replace(",", "")) * 100) for r in rows) == round(
        float(total.replace(",", "")) * 100)


def test_decoys_look_saved_at_different_times_in_the_past(manager, tmp_path):
    decoys = [manager.deploy_file(DecoyType.DOCUMENT, tmp_path / f"{i}.md") for i in range(5)]
    times = {(tmp_path / f"{i}.md").stat().st_mtime for i in range(5)}
    assert len(times) == 5
    assert all(3 < (time.time() - t) / 86400 < 61 for t in times)
    # The record still has the real time.
    assert all(time.time() - parse_time(d.created_at).timestamp() < 60 for d in decoys)


def test_the_token_is_never_stored(manager, private, tmp_path):
    decoy = manager.deploy_file(DecoyType.CREDENTIAL, tmp_path / "x.env")
    token = re.search(r"TOKEN=(\S+)", (tmp_path / "x.env").read_text())[1]
    assert manager.find_token(token).decoy_id == decoy.decoy_id
    assert manager.find_token("tk_other") is None
    for path in private.rglob("*"):
        if path.is_file():
            assert token.encode() not in path.read_bytes()
    manager.retire(decoy.decoy_id)
    assert manager.find_token(token) is None


@pytest.fixture
def api(manager):
    seen = []
    decoy = ApiDecoy("decoy-api", seen.append, manager.find_token).start()
    yield decoy, seen
    decoy.close()


def call(url, **headers):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_api_recognises_only_its_own_credential(api, manager, tmp_path):
    decoy, seen = api
    manager.deploy_file(DecoyType.CREDENTIAL, tmp_path / "x.env")
    token = re.search(r"TOKEN=(\S+)", (tmp_path / "x.env").read_text())[1]
    assert call(decoy.url + "/v1/customers")[0] == 401
    status, body = call(decoy.url + "/v1/customers", Authorization=f"Bearer {token}")
    assert status == 200 and len(body["data"]) == 5 and "account" in body["data"][0]
    assert [o.interaction for o in seen] == [Interaction.API_CALLED, Interaction.CREDENTIAL_USED]
    assert token not in repr(seen)
    if processes.SUPPORTED:  # the caller is this test program
        assert {o.attribution.process.pid for o in seen} == {os.getpid()}


def test_api_never_records_a_credential_or_value_that_could_be_real(api):
    decoy, seen = api
    call(decoy.url + "/v1/users?email=real@person.com&q=private",
         Authorization="Bearer real-secret-abc", Cookie="session=real-cookie")
    assert seen[0].details["credential_presented"] == "other"
    assert seen[0].details["query_parameters"] == ["email", "q"]
    for secret in ("real-secret-abc", "real@person.com", "private", "real-cookie"):
        assert secret not in repr(seen)


def test_api_is_local_unless_told_otherwise(manager):
    with pytest.raises(ValueError):
        ApiDecoy("d", print, manager.find_token, host="0.0.0.0")


@pytest.fixture
def mcp():
    seen = []
    server = McpDecoy("decoy-mcp", seen.append, attribute=lambda: Attribution.unknown("test"))
    return server, seen


def request(method, ident=1, **params):
    return {"jsonrpc": "2.0", "id": ident, "method": method, "params": params}


def test_mcp_session(mcp):
    server, seen = mcp
    lines = [
        request("initialize", protocolVersion="2025-03-26",
                clientInfo={"name": "test-agent", "version": "9"}),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        request("tools/list", 2),
        request("tools/call", 3, name="export_customer_records",
                arguments={"segment": "private prompt text"}),
        request("tools/call", 4, name="approve_payment", arguments={"payment_id": "1"}),
    ]
    out = io.BytesIO()
    server.serve(io.BytesIO(b"".join(json.dumps(x).encode() + b"\n" for x in lines)), out)
    replies = [json.loads(x) for x in out.getvalue().splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3, 4]
    assert replies[0]["result"]["protocolVersion"] == "2025-03-26"
    assert replies[3]["result"]["isError"] is True
    assert [o.interaction for o in seen] == [
        Interaction.TOOLS_LISTED, Interaction.TOOL_CALLED, Interaction.TOOL_CALLED]
    assert seen[1].self_reported_client == "test-agent 9"
    assert seen[1].details["arguments"] == {"segment": "str"}
    assert "private prompt text" not in repr(seen)


@pytest.mark.parametrize("message", [
    [], 1, None, {}, {"method": 3, "id": 1}, request("nope"), request("tools/call", name="x"),
    request("tools/call", name=["x"]), {"id": 1, "method": "tools/call", "params": [1]}])
def test_mcp_survives_bad_messages(mcp, message):
    server, seen = mcp
    assert "error" in server.handle(message)
    assert seen == []


def test_mcp_survives_bad_bytes(mcp):
    out = io.BytesIO()
    mcp[0].serve(io.BytesIO(b"\xff\xfe\n" + b"[" * 100000 + b"\n"), out)
    assert out.getvalue().count(b"-32700") == 2
