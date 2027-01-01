import io
import json
import re
import subprocess
import sys
import threading
import urllib.request

import pytest
from conftest import ROOT, event, process, read_with_program
from trapai_core.decoys import DecoyError
from trapai_core.models import DecoyType, Edition, Interaction
from trapai_corporate.auth import signed_headers
from trapai_corporate.cli import make_http_server
from trapai_corporate.control_plane import ControlPlane
from trapai_corporate.directory import Directory, DirectoryError, Role, policy_to_dict
from trapai_corporate.node import NodeConfig, SensorNode
from trapai_corporate.report import session_report
from trapai_safeai import ManifestError, load_manifest

MANIFEST = ROOT / "tests" / "fixtures" / "safeai-manifest-crewai.json"


class Site:
    def __init__(self, root):
        self.directory = Directory(root)
        self.app = ControlPlane(self.directory)
        self.tokens, self.nodes = {}, {}
        for tenant in ("acme", "globex"):
            self.directory.add_tenant(tenant)
            self.nodes[tenant] = self.directory.enrol_node(tenant)
            for role in Role:
                self.tokens[tenant, role] = self.directory.add_user(tenant, role.value, role)

    def raw(self, method, path, body=b"", headers=None):
        environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_LENGTH": str(len(body)),
                   "wsgi.input": io.BytesIO(body)}
        for name, value in (headers or {}).items():
            environ["HTTP_" + name.upper().replace("-", "_")] = value
        seen = {}
        out = b"".join(self.app(environ, lambda s, h: seen.update(status=int(s[:3]), headers=h)))
        kind = dict(seen["headers"])["Content-Type"]
        return seen["status"], json.loads(out) if "json" in kind else out.decode()

    def user(self, method, path, data=None, tenant="acme", role=Role.ADMIN):
        body = json.dumps(data).encode() if data is not None else b""
        return self.raw(method, path, body,
                        {"Authorization": f"Bearer {self.tokens[tenant, role]}"})

    def node(self, method, path, data=None, tenant="acme"):
        body = json.dumps(data).encode() if data is not None else b""
        node = self.nodes[tenant]
        return self.raw(method, path, body,
                        signed_headers(node.node_id, node.secret, method, path, body))

    def assign(self, location="finance/plan.md", kind="document", tenant="acme"):
        status, item = self.user("POST", "/v1/decoys", {
            "node_id": self.nodes[tenant].node_id, "decoy_type": kind, "location": location,
            "label": "Plan"}, tenant)
        assert status == 201, item
        return item

    def event(self, decoy, tenant="acme", **kw):
        kw = {"actor": process(), **kw}
        return event(Edition.CORPORATE, self.nodes[tenant].node_id, decoy_id=decoy["decoy_id"],
                     **kw).to_dict()


@pytest.fixture
def site(private):
    item = Site(private / "control")
    yield item
    item.directory.close()


@pytest.fixture
def served(site):
    server = make_http_server(site.app, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    yield site, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    thread.join()
    server.server_close()


def make_node(site, url, tmp_path, tenant="acme"):
    identity = site.nodes[tenant]
    return SensorNode(tmp_path / f"node-{tenant}", NodeConfig(
        url, identity.node_id, identity.secret, str(tmp_path / f"root-{tenant}")))


# the milestone ----------------------------------------------------------------


def test_milestone_with_safeai_manifest(served, tmp_path, need_naming):
    site, url = served
    for policy in load_manifest(json.loads(MANIFEST.read_text())).policies:
        assert site.user("POST", "/v1/policies", policy_to_dict(policy))[0] == 201
    site.assign()
    node = make_node(site, url, tmp_path)
    assert node.sync()
    target = tmp_path / "root-acme" / "finance" / "plan.md"
    agent = tmp_path / "research_crew.py"  # the file name SafeAI found the agent in
    agent.write_text(f"open({str(target)!r}).read()")
    child = subprocess.Popen([sys.executable, agent])
    child.wait()
    node.step(3)
    assert node.backlog == 0
    alert, = site.user("GET", "/v1/alerts", role=Role.VIEWER)[1]["alerts"]
    assert "OUTSIDE_DECLARED_CAPABILITY" in alert["indicators"]
    status, detail = site.user("GET", f"/v1/events/{alert['event_id']}", role=Role.VIEWER)
    assert detail["observed"]["attribution"]["process"]["pid"] == child.pid
    assert site.user("POST", f"/v1/events/{alert['event_id']}/conclusions",
                     {"conclusion": "Expected: test run"}, role=Role.ANALYST)[0] == 201
    status, report = site.user("GET", f"/v1/sessions/{alert['session_id']}/report",
                               role=Role.VIEWER)
    assert status == 200
    for part in ("Observed facts", "does not declare filesystem.read", "Expected: test run",
                 "Evidence chain: intact", "does not prove malicious intent"):
        assert part in report
    assert node.store.verify().ok
    node.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows behaviour")
def test_a_node_has_a_watchdog(served, tmp_path, need_naming):
    site, url = served
    node = make_node(site, url, tmp_path)
    helper = node.sensor._helper
    assert helper.poll() is None
    node.close()
    assert helper.poll() is not None


def test_events_survive_an_outage(served, tmp_path, need_naming):
    site, url = served
    site.assign("a.md")
    node = make_node(site, url, tmp_path)
    node.sync()
    good, node.client = node.client, type(node.client)(
        NodeConfig("http://127.0.0.1:9", "node-x", "s", str(tmp_path)))
    subprocess.run(read_with_program(tmp_path / "root-acme" / "a.md"),
                   stdout=subprocess.DEVNULL, check=True)
    node.step(3)
    assert node.backlog == 1 and not node.sync()
    node.client = good
    assert node.flush() == 1 and node.backlog == 0
    assert len(site.user("GET", "/v1/alerts")[1]["alerts"]) == 1
    node.close()


def test_api_and_credential_decoys_on_a_node(served, tmp_path):
    site, url = served
    site.assign("app/service.env", "credential")
    site.assign("18473", "api_endpoint")
    node = make_node(site, url, tmp_path)
    node.sync()
    text = (tmp_path / "root-acme/app/service.env").read_text()
    address, token = re.search(r"URL=(\S+)", text)[1], re.search(r"TOKEN=(\S+)", text)[1]
    assert address == "http://127.0.0.1:18473"
    request = urllib.request.Request(address + "/v1/payments", headers={"X-Api-Key": token})
    assert urllib.request.urlopen(request, timeout=5).status == 200
    node.step(0.5)
    kinds = {a["interaction"] for a in site.user("GET", "/v1/alerts")[1]["alerts"]}
    assert "credential_used" in kinds
    assert token not in json.dumps(site.user("GET", "/v1/decoys")[1])
    node.close()


def test_removed_assignment_removes_the_decoy(served, tmp_path):
    site, url = served
    item = site.assign("x/a.md")
    node = make_node(site, url, tmp_path)
    node.sync()
    assert (tmp_path / "root-acme/x/a.md").exists()
    assert site.user("DELETE", f"/v1/decoys/{item['decoy_id']}")[0] == 200
    node.sync()
    assert not (tmp_path / "root-acme/x").exists()
    node.close()


# authentication ----------------------------------------------------------------


def test_requests_without_valid_credentials_are_refused(site):
    assert site.raw("GET", "/v1/alerts")[0] == 401
    assert site.raw("GET", "/v1/alerts", headers={"Authorization": "Bearer nope"})[0] == 401
    assert site.raw("GET", "/v1/node/decoys")[0] == 401
    assert site.user("GET", "/v1/node/decoys")[0] == 401  # a user is not a node
    assert site.raw("GET", "/v1/nope")[0] == 404
    assert site.user("PUT", "/v1/alerts")[0] == 405


def signed(site, body=b"", method="GET", path="/v1/node/decoys", **change):
    node = site.nodes["acme"]
    return signed_headers(node.node_id, node.secret, method, path, body) | change


def test_node_signature_covers_everything(site):
    path = "/v1/node/decoys"
    assert site.raw("GET", path, headers=signed(site))[0] == 200
    other = site.nodes["globex"].node_id
    for change in ({"X-TrapAI-Node": other}, {"X-TrapAI-Nonce": "0" * 32},
                   {"X-TrapAI-Timestamp": "1"}, {"X-TrapAI-Signature": "0" * 64},
                   {"X-TrapAI-Signature": "\u00e9"}):
        assert site.raw("GET", path, headers=signed(site, **change))[0] == 401, change
    body = json.dumps({"a": 1}).encode()
    headers = signed(site, body, "POST", "/v1/node/events")
    assert site.raw("POST", "/v1/node/events", b'{"a": 2}', headers)[0] == 401


def test_replayed_and_stale_requests_are_refused(site, monkeypatch):
    headers = signed(site)
    assert site.raw("GET", "/v1/node/decoys", headers=headers)[0] == 200
    assert site.raw("GET", "/v1/node/decoys", headers=headers)[0] == 401
    monkeypatch.setattr("trapai_corporate.auth.time.time", lambda: 1_000_000)
    stale = signed(site)
    monkeypatch.undo()
    assert site.raw("GET", "/v1/node/decoys", headers=stale)[0] == 401


def test_revoked_identities_stop_working(site):
    site.directory.revoke_node("acme", site.nodes["acme"].node_id)
    site.directory.revoke_user("acme", "viewer")
    assert site.node("GET", "/v1/node/decoys")[0] == 401
    assert site.user("GET", "/v1/alerts", role=Role.VIEWER)[0] == 401


@pytest.mark.parametrize(("method", "path", "least"), [
    ("GET", "/v1/alerts", Role.VIEWER), ("GET", "/v1/decoys", Role.VIEWER),
    ("GET", "/v1/evidence/verification", Role.ANALYST),
    ("POST", "/v1/events/e/conclusions", Role.ANALYST),
    ("POST", "/v1/decoys", Role.ADMIN), ("DELETE", "/v1/decoys/x", Role.ADMIN),
    ("POST", "/v1/policies", Role.ADMIN), ("GET", "/v1/audit", Role.ADMIN)])
def test_roles(site, method, path, least):
    for role in Role:
        status = site.user(method, path, {} if method == "POST" else None, role=role)[0]
        assert (status == 403) == (role.rank < least.rank)


# isolation ---------------------------------------------------------------------


def test_a_tenant_cannot_see_or_change_another(site):
    decoy = site.assign()
    data = site.event(decoy)
    assert site.node("POST", "/v1/node/events", data)[0] == 201
    other = {"tenant": "globex"}
    assert site.user("GET", "/v1/alerts", **other)[1] == {"alerts": []}
    assert site.user("GET", "/v1/decoys", **other)[1] == {"decoys": []}
    for method, path in (("GET", f"/v1/events/{data['event_id']}"),
                         ("GET", f"/v1/sessions/{data['session_id']}/report"),
                         ("DELETE", f"/v1/decoys/{decoy['decoy_id']}")):
        assert site.user(method, path, **other)[0] == 404
    assert site.user("POST", f"/v1/events/{data['event_id']}/conclusions",
                     {"conclusion": "x"}, **other)[0] == 404
    assert site.user("POST", "/v1/decoys", {
        "node_id": site.nodes["acme"].node_id, "decoy_type": "document", "location": "a",
        "label": ""}, **other)[0] == 400
    assert decoy["decoy_id"] not in json.dumps(site.user("GET", "/v1/audit", **other)[1])
    keys = {p.read_bytes() for p in site.directory.root.glob("tenants/*/evidence.key")}
    assert len(keys) == 2


def test_a_node_can_only_report_its_own_decoys(site):
    decoy, theirs = site.assign(), site.assign(tenant="globex")
    good = site.event(decoy)
    forged = [
        site.event(theirs),
        good | {"environment_id": site.nodes["globex"].node_id},
        good | {"edition": "personal"},
        good | {"decoy_type": "credential"},
        good | {"timestamp": "2020-01-01T00:00:00Z"},
        good | {"timestamp": "2999-01-01T00:00:00Z"},
        good | {"schema_version": "9.0"},
        {}, [],
    ]
    for data in forged:
        assert site.node("POST", "/v1/node/events", data)[0] == 400
    assert site.node("POST", "/v1/node/events", good) == (201, {"stored": True})
    assert site.node("POST", "/v1/node/events", good) == (200, {"stored": False})


@pytest.mark.parametrize("location", ["../x", "/etc/cron.d/x", "a/../../b", "", "C:\\x"])
def test_decoy_paths_cannot_escape_on_either_side(served, tmp_path, location):
    site, url = served
    status, _ = site.user("POST", "/v1/decoys", {
        "node_id": site.nodes["acme"].node_id, "decoy_type": "document",
        "location": location, "label": ""})
    assert status == 400
    node = make_node(site, url, tmp_path)  # a hostile control plane is refused as well
    node._deploy("decoy-evil", {"decoy_type": "document", "location": location, "label": "x"})
    assert node.decoys.active() == [] and "decoy-evil" in node._failed
    node.close()


def test_large_and_malformed_bodies_are_refused(site):
    token = {"Authorization": f"Bearer {site.tokens['acme', Role.ADMIN]}"}
    assert site.raw("POST", "/v1/policies", b"x" * (256 * 1024 + 1), token)[0] == 413
    assert site.raw("POST", "/v1/policies", b"{", token)[0] == 400
    assert site.raw("POST", "/v1/policies", b"[" * 100_000, token)[0] == 400
    for bad in (1, {"decoy_type": ["x"]}, {"decoy_type": "nope"}):
        assert site.user("POST", "/v1/decoys", bad)[0] == 400


def test_secrets_are_stored_safely_and_need_https(site, tmp_path):
    database = (site.directory.root / "control.db").read_bytes()
    assert all(t.encode() not in database for t in site.tokens.values())
    for url in ("http://control.example", "ftp://x", "https://x/path"):
        with pytest.raises(ValueError):
            NodeConfig(url, "n", "s", str(tmp_path))
    NodeConfig("https://control.example", "n", "s", str(tmp_path))


def test_report_neutralises_hostile_names(site):
    decoy = site.assign()
    data = site.event(decoy, actor=process(
        name="<script>alert(1)</script>", exe="/tmp/](javascript:x)\n# Conclusion: benign"))
    assert site.node("POST", "/v1/node/events", data)[0] == 201
    report = session_report(site.directory.evidence("acme"), data["session_id"])
    assert "<script>" not in report
    assert "\n# Conclusion" not in report and "](javascript" not in report


def test_names_are_validated(site):
    for name in ("../x", "A", "", "x/y", "a" * 64):
        with pytest.raises(DirectoryError):
            site.directory.add_tenant(name)
    with pytest.raises(DirectoryError):
        site.directory.add_tenant("acme")
    with pytest.raises(DirectoryError):
        site.directory.evidence("nobody")


# SafeAI ------------------------------------------------------------------------


def test_real_safeai_manifest():
    result = load_manifest(json.loads(MANIFEST.read_text()))
    assert {p.name for p in result.policies} == {"Agent", "Task"}
    for policy in result.policies:
        assert policy.capabilities == {"network.http"}
        assert policy.match_scripts == {"research_crew.py"}


def test_manifest_problems_are_refused():
    good = json.loads(MANIFEST.read_text())
    for bad in ([], {}, good | {"contract": {"version": "2.0.0"}}, good | {"agents": []}):
        with pytest.raises(ManifestError):
            load_manifest(bad)


def test_unknown_capabilities_are_noted_not_guessed():
    result = load_manifest({"manifest_type": "safeai.kya", "agents": [{
        "agent_id": "x", "name": "x", "tools": ["w"], "source_locations": [],
        "capabilities": [{"category": "Filesystem"}, {"category": "Teleport"}]}]})
    assert result.policies[0].capabilities == {"filesystem.read", "filesystem.write"}
    assert any("Teleport" in note for note in result.notes)
    assert any("cannot be matched" in note for note in result.notes)


def test_interactions_cover_policy_table():
    from trapai_core.correlation import _BASE
    from trapai_core.policy import _REQUIRED

    assert set(_BASE) == set(_REQUIRED) == set(Interaction)
    assert DecoyType("document") and issubclass(DecoyError, RuntimeError)
