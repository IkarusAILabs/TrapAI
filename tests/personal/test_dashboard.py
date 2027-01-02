import http.client
import json
import os
import re
import subprocess
import sys
import time
from importlib import resources

import pytest
from conftest import observation, process, start_program, stop_program
from trapai_core import processes
from trapai_personal import background
from trapai_personal.config import Home
from trapai_personal.dashboard import KEY_HEADER, Dashboard
from trapai_personal.service import Workspace

ATTACK = '"><img src=x onerror=alert(1)>'


class Page:
    """Asks what the real page asks."""

    def __init__(self, link):
        self.port, self.code = re.fullmatch(r"http://127\.0\.0\.1:(\d+)/#(\S+)", link).groups()
        self.key = ""

    def ask(self, path, body=None, raw=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", int(self.port), timeout=60)
        headers = {KEY_HEADER: self.key, "Content-Type": "application/json",
                   **{k.replace("_", "-"): v for k, v in headers.items()}}
        data = raw if raw is not None else None if body is None else json.dumps(body)
        try:
            connection.request("GET" if data is None else "POST", path, data, headers)
            answer = connection.getresponse()
            return answer, answer.read()
        finally:
            connection.close()

    def get(self, path, body=None, status=200):
        answer, data = self.ask("/api/" + path, body)
        assert answer.status == status, data
        return json.loads(data)

    def connect(self):
        self.key = self.get("key", {"code": self.code})["key"]
        return self


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(sys.path))
    item = Home(tmp_path / "home")
    config = item.create()
    config.notifications = False
    item.save(config)
    return item


@pytest.fixture
def dashboard(home):
    with Dashboard(home) as item:
        yield item


@pytest.fixture
def page(dashboard):
    return Page(dashboard.link).connect()


def record(home, **kw):
    workspace = Workspace(home)
    try:
        return workspace.record(observation(**kw))[0]
    finally:
        workspace.close()


def audit(home):
    workspace = Workspace(home)
    try:
        return [r.payload["action"] for r in workspace.store.records("audit")]
    finally:
        workspace.close()


# Who may use it -------------------------------------------------------------------------


def test_the_link_works_once_and_nothing_works_without_the_key(home, dashboard):
    record(home)
    page = Page(dashboard.link)
    requests = [("overview", None), ("computer", None), ("alert/x", None), ("start", {}),
                ("stop", {}), ("allow", {}), ("alert-again", {}), ("add-decoy", {}),
                ("remove-decoy", {}), ("verify", {})]
    for key in ("", "wrong", page.code, "\u00e9"):
        page.key = key
        for path, body in requests:
            assert set(page.get(path, body, status=403)) == {"error"}
    page.get("key", {"code": "wrong"}, status=403)
    page.get("key", {"code": None}, status=403)
    page.connect()
    assert len(page.get("overview")["alerts"]) == 1
    assert "already used" in page.get("key", {"code": page.code}, status=403)["error"]


@pytest.mark.parametrize("headers", [
    {"Host": "evil.example"}, {"Host": "localhost:PORT"}, {"Host": "127.0.0.1"},
    {"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "http://127.0.0.1:1"},
])
def test_other_web_pages_are_refused_even_with_the_key(page, home, headers):
    headers = {k: v.replace("PORT", page.port) for k, v in headers.items()}
    for path, body in (("/", None), ("/api/overview", None), ("/api/verify", {}),
                       ("/api/key", {"code": page.code})):
        answer, data = page.ask(path, body, **headers)
        assert answer.status == 403 and set(json.loads(data)) == {"error"}
        assert not any("access-control" in name.lower() for name, _ in answer.getheaders())


def test_it_listens_on_this_computer_only(dashboard):
    assert dashboard._server.server_address[0] == "127.0.0.1"


def test_other_users_are_refused(page, monkeypatch):
    monkeypatch.setattr(processes, "socket_is_mine", lambda *_: False)
    answer, _ = page.ask("/")
    assert answer.status == 403
    page.get("overview", status=403)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="only Linux tells the user")
def test_the_user_of_a_connection_is_looked_up(page, monkeypatch):
    page.get("overview")
    assert processes.socket_is_mine(1, int(page.port)) is False  # unknown counts as foreign
    monkeypatch.setattr("os.getuid", lambda: 54321)
    page.get("overview", status=403)


def test_bad_requests_are_answered_and_change_nothing(page, home):
    before = audit(home)
    for raw, kind, status in (("[]", "application/json", 400), ("{", "application/json", 400),
                              ("[" * 8000, "application/json", 400), ("{}", "text/plain", 415),
                              ("{}", "application/x-www-form-urlencoded", 415)):
        answer, _ = page.ask("/api/verify", raw=raw, Content_Type=kind)
        assert answer.status == status
    for length in ("-1", "9999999999", "x"):
        answer, _ = page.ask("/api/verify", raw="", Content_Length=length)
        assert answer.status == 413
    for path in ("/../config.json", "/web/app.js", "/api/", "/api/nothing", "/%2e%2e/config.json"):
        answer, _ = page.ask(path)
        assert answer.status == 404
    for body in ({}, {"id": 5}, {"id": ["x"]}, {"id": "\ud800"}):
        answer, data = page.ask("/api/allow", body)
        assert answer.status in (404, 500) and set(json.loads(data)) == {"error"}
    assert audit(home) == before
    page.get("overview")


# The page -------------------------------------------------------------------------------


def test_the_page_loads_nothing_from_elsewhere_and_puts_names_in_as_text(page):
    answer, _ = page.ask("/")
    policy = answer.getheader("Content-Security-Policy")
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
    assert "unsafe" not in policy and "http" not in policy
    assert answer.getheader("Cache-Control") == "no-store"
    assert answer.getheader("Set-Cookie") is None
    web = resources.files("trapai_personal") / "web"
    for name in ("index.html", "app.js", "style.css"):
        text = (web / name).read_text("utf-8")
        assert not re.search(r"https?:|//[a-z]+\.|@import|url\(", text), name
        assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|eval\(|"
                             r"new Function|srcdoc|\son[a-z]+=|<style|<script>", text), name


def test_names_from_an_attacker_arrive_unchanged_as_data(page, home):
    event = record(home, actor=process(name=ATTACK, exe=f"/tmp/{ATTACK}"))
    answer, data = page.ask("/api/overview")
    assert answer.getheader("Content-Type") == "application/json"
    assert answer.getheader("X-Content-Type-Options") == "nosniff"
    assert ATTACK in json.loads(data)["alerts"][0]["headline"]
    assert ["Location", f"/tmp/{ATTACK}"] in page.get(f"alert/{event.event_id}")["facts"]


def test_hidden_characters_cannot_disguise_a_name(page, home):
    event = record(home, actor=process(name="gpj.\u202eexe", exe="/tmp/gpj.\u202eexe"))
    for path in ("overview", f"alert/{event.event_id}"):
        text = json.dumps(page.get(path), ensure_ascii=False)
        assert "gpj.\ufffdexe" in text and "\u202e" not in text


# What it does ---------------------------------------------------------------------------


def test_allow_an_alert_and_take_it_back(page, home):
    script = "/home/me/backup.py"
    who = process(name="python3", exe="/usr/bin/python3", script=script)
    event = record(home, actor=who)
    alert = page.get(f"alert/{event.event_id}")
    assert alert["can_allow"] and not alert["allowed"] and alert["by_script"]
    assert script in page.get("allow", {"id": event.event_id})["message"]
    now = page.get("overview")
    assert now["alerts"][0]["allowed"] and now["allowed"][0]["program"] == script
    assert page.get(f"alert/{event.event_id}")["allowed"]
    page.get("alert-again", {"id": now["allowed"][0]["id"]})
    now = page.get("overview")
    assert not now["alerts"][0]["allowed"] and not now["allowed"]
    page.get("alert-again", {"id": "allow-unknown"}, status=400)
    assert audit(home)[:2] == ["alert.allowed-withdrawn", "alert.allowed"]


def test_an_unknown_program_cannot_be_allowed(page, home):
    event = record(home)
    assert not page.get(f"alert/{event.event_id}")["can_allow"]
    assert "not known" in page.get("allow", {"id": event.event_id}, status=400)["error"]


def test_add_and_remove_a_decoy(page, tmp_path):
    folder = tmp_path / "Documents"
    folder.mkdir()
    (folder / "mine.txt").write_text("mine")
    page.get("add-decoy", {"kind": "document", "place": f" {folder} "})
    decoy, = page.get("overview")["decoys"]
    assert len(list(folder.iterdir())) == 2 and decoy["location"].startswith(str(folder))
    for kind, place in (("document", str(folder / "missing")), ("document", "Documents"),
                        ("document", ""), ("document", str(folder / "mine.txt")),
                        ("document", "a\0b"), ("document", "~no-such-user-here/x"),
                        ("document", "/" + "x" * 5000), ("api_endpoint", str(folder)),
                        ("other", str(folder)), (None, str(folder)), ("document", 5)):
        page.get("add-decoy", {"kind": kind, "place": place}, status=400)
    page.get("remove-decoy", {"id": decoy["id"]})
    assert not page.get("overview")["decoys"]
    assert [p.name for p in folder.iterdir()] == ["mine.txt"]
    page.get("remove-decoy", {"id": "decoy-unknown"}, status=400)


def test_start_and_stop_watching(page, home):
    assert not page.get("overview")["running"]
    try:
        page.get("start", {})
        assert page.get("overview")["running"] and background.monitor_running(home)
        assert "already" in page.get("start", {}, status=400)["error"]
    finally:
        page.get("stop", {})
    assert not page.get("overview")["running"]
    assert "not running" in page.get("stop", {})["message"]


def test_closing_the_dashboard_does_not_stop_watching(home):
    with Dashboard(home) as dashboard:
        Page(dashboard.link).connect().get("start", {})
    try:
        assert background.running(home)
    finally:
        assert background.stop(home)


def test_the_history_check_finds_tampering(page, home):
    record(home)
    assert page.get("verify", {})["ok"]
    (home.directory / "evidence" / "head.json").write_text("{}")
    assert not page.get("verify", {})["ok"]


def test_this_computer_shows_settings_and_only_names(page, home):
    data = page.get("computer")
    assert data["folder"] == str(home.directory) and data["retention_days"] == 30
    assert all(set(s) == {"client", "name", "kind"} for s in data["servers"])
    assert all(set(a) == {"name", "program"} for a in data["agents"])


def test_it_ends_by_itself_when_no_page_is_open(home):
    with Dashboard(home, idle_limit=2) as dashboard:
        page = Page(dashboard.link).connect()
        begin = time.monotonic()
        for _ in range(3):  # a page that keeps asking keeps it open
            time.sleep(1)
            page.get("overview")
        dashboard.wait()
        assert 4.5 < time.monotonic() - begin < 10
    with pytest.raises(OSError):
        page.get("overview")


def test_the_command_runs_until_stopped(home):
    program = start_program(
        [sys.executable, "-u", "-m", "trapai_personal.cli", "--home", str(home.directory),
         "dashboard", "--no-browser"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        link = next(line.strip() for line in program.stdout if "http://" in line)
        page = Page(link).connect()
        page.get("overview")
    finally:
        stop_program(program)
        rest, _ = program.communicate(timeout=20)
    assert program.returncode == 0 and rest.strip() == "Dashboard closed."


def test_it_needs_setup_first(tmp_path):
    from trapai_personal.cli import main

    assert main(["--home", str(tmp_path / "none"), "dashboard"]) == 1
    assert not (tmp_path / "none").exists()
