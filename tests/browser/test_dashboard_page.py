"""The dashboard's page in real browsers. Its server has tests in tests/personal.

Skipped where no browser with a driver is installed. TRAPAI_REQUIRE_BROWSERS, such as
"chrome,firefox", makes a missing one a failure. TRAPAI_SCREENSHOTS names a folder for a
picture of how each test ended.
"""

import os
import re
import sys
import time
from pathlib import Path

import pytest
import webdriver
from conftest import observation, process
from trapai_core.models import DecoyType, Interaction
from trapai_personal import background
from trapai_personal.config import Home
from trapai_personal.dashboard import Dashboard
from trapai_personal.service import Workspace

ATTACK = "<img src=x onerror=document.title='attacked'>"
SCRIPT = "/home/me/backup.py"


@pytest.fixture(scope="module", params=[n for n in webdriver.NAMES if webdriver.possible(n)])
def browser(request):
    name = request.param
    if webdriver.driver(name) is None:
        if webdriver.required(name):
            pytest.fail(f"{name} is required in this environment")
        pytest.skip(f"no driver for {name}")
    try:
        item = webdriver.Browser(name)
    except (webdriver.DriverError, OSError) as exc:
        if webdriver.required(name):
            raise
        pytest.skip(f"{name} did not start: {exc}")
    yield item
    item.close()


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


class Page:
    """Uses the page as a person does: by what it says and by clicking."""

    def __init__(self, browser, link):
        self.browser = browser
        browser.resize(1200, 850)
        browser.open(link)

    def text(self, selector="body"):
        return self.browser.run(
            "return document.querySelector(arguments[0])?.innerText ?? ''", selector)

    def wait(self, check, seconds=15):
        """``check`` is text that must appear, or a function."""
        end = time.monotonic() + seconds
        while True:
            value = check in self.text() if isinstance(check, str) else check()
            if value:
                return value
            assert time.monotonic() < end, f"waited for {check!r}, but the page says:\n" \
                                           f"{self.text()}"
            time.sleep(0.1)

    def button(self, text, index=0):
        return self.browser.run(
            "return [...document.querySelectorAll('button')].filter(b => b.offsetParent"
            " && b.innerText.includes(arguments[0])).at(arguments[1]) ?? null", text, index)

    def press(self, text, index=0):
        self.browser.click(self.wait(lambda: self.button(text, index)))

    def element(self, selector):
        return self.wait(lambda: self.browser.run(
            "return document.querySelector(arguments[0])", selector))

    def go(self, name):
        self.press(name)
        self.wait(lambda: self.text("nav [aria-current]") == name)


@pytest.fixture
def page(browser, dashboard, request):
    item = Page(browser, dashboard.link)
    item.wait("Not watching")
    browser.errors()
    yield item
    if os.environ.get("TRAPAI_SCREENSHOTS"):
        name = re.sub(r"\W+", "-", request.node.name)
        browser.screenshot(Path(os.environ["TRAPAI_SCREENSHOTS"]) / f"{name}.png")
    assert browser.errors() == []


def record(home, **kw):
    workspace = Workspace(home)
    try:
        return workspace.record(observation(**kw))[0]
    finally:
        workspace.close()


def add_decoy(home, folder):
    workspace = Workspace(home)
    try:
        return workspace.add_file_decoy(DecoyType.DOCUMENT, str(folder))
    finally:
        workspace.close()


def backup(home, **kw):
    return record(home, actor=process(name="python3", exe="/usr/bin/python3", script=SCRIPT), **kw)


def test_an_alert_appears_by_itself_and_is_explained(page, home):
    page.wait("You have no decoys yet")
    backup(home)
    page.wait("opened a decoy document")
    page.press("opened a decoy document")
    page.wait("What to do")
    facts = page.browser.run("return [...document.querySelectorAll('dl > *')]"
                             ".map(e => [e.tagName, e.innerText])")
    assert [tag for tag, _ in facts] == ["DT", "DD"] * (len(facts) // 2)
    facts = {facts[i][1]: facts[i + 1][1] for i in range(0, len(facts), 2)}
    assert facts["Program"] == "python3 (backup.py)"
    assert facts["Location"] == "/usr/bin/python3" and facts["Importance"] == "low"
    for part in ("Why you are seeing this", "Keep in mind", "does not prove"):
        assert part in page.text("#alert")


def test_no_view_shows_broken_content(page, home, tmp_path):
    add_decoy(home, tmp_path)
    backup(home)
    page.press("opened a decoy document")
    page.wait("What to do")
    texts = [page.text()]
    for view, sign in (("Decoys", "Your decoys (1)"), ("This computer", "Your data")):
        page.go(view)
        page.wait(sign)
        texts.append(page.text())
    for text in texts:
        assert not re.search(r"\[object|undefined|\bnull\b|NaN|Invalid Date", text), text


def test_names_from_an_attacker_stay_text(page, home):
    event = record(home, actor=process(name=ATTACK, exe=f"/tmp/{ATTACK}"))
    page.press(ATTACK)
    page.wait(f"/tmp/{ATTACK}")
    page.press("Allow this program")
    page.wait(lambda: ATTACK in page.text("#ask"))
    page.press("Allow", -1)
    page.wait("No more alerts when")
    page.go("Decoys")
    page.wait("Programs you allowed")
    assert f"/tmp/{ATTACK}" in page.text("main")
    # Even if a name did become HTML, the browser must refuse to run what is in it.
    page.browser.run("document.body.insertAdjacentHTML('beforeend', arguments[0])", ATTACK)
    time.sleep(0.5)
    assert page.browser.run("return document.images.length") == 1  # only the one from here
    assert page.browser.run("return document.title") == "TrapAI"
    page.browser.errors()  # the refusal is reported as an error, as it should be
    assert event


def test_allow_asks_first_and_can_be_taken_back(page, home):
    backup(home)
    page.press("opened a decoy document")
    page.press("Allow this program")
    page.press("Cancel")
    time.sleep(0.5)
    assert not home.load().suppressions
    page.press("Allow this program")
    page.press("Allow", -1)
    page.wait("You allowed this program")
    page.wait("Show routine and allowed activity (1)")
    assert home.load().suppressions[0].script == SCRIPT
    assert not page.button("opened a decoy document")
    page.browser.click(page.element("label.check input"))
    page.wait(lambda: page.button("opened a decoy document"))
    page.go("Decoys")
    page.press("Alert me again")
    page.wait("You will be alerted again")
    assert not home.load().suppressions
    page.go("Alerts")
    page.wait(lambda: page.button("opened a decoy document"))


def test_add_and_remove_a_decoy(page, home, tmp_path):
    folder = tmp_path / "Documents"
    page.go("Decoys")
    page.browser.type(page.element("main form input"), str(folder))
    page.press("Add decoy")
    page.wait("There is no folder called")
    page.browser.errors()  # the browser reports the refusal
    folder.mkdir()

    def typed():
        return page.browser.run("return document.querySelector('main form input').value")

    page.browser.run("document.querySelector('main form input').focus()")
    backup(home)  # new data arrives while the form is being filled in
    time.sleep(3.5)
    assert typed() == str(folder)
    page.browser.run("document.activeElement.blur()")
    backup(home)  # and while the person looks at something else
    time.sleep(3.5)
    assert typed() == str(folder)
    page.press("Add decoy")
    page.wait("Your decoys (1)")
    decoy, = folder.iterdir()
    assert decoy.name in page.text("main")
    row, button = page.browser.run(
        "return ['.item > div', '.item > button'].map(s => {"
        " const r = document.querySelector(s).getBoundingClientRect();"
        " return [r.left, r.right, r.top, r.bottom]})")
    assert button[0] >= row[1] and row[2] <= button[3] and button[2] <= row[3]  # beside it
    page.press("Remove")
    page.press("Remove", -1)
    page.wait("Your decoys (0)")
    assert not list(folder.iterdir())


def test_start_and_stop_watching(page, home):
    try:
        page.press("Start watching")
        page.wait("TrapAI is watching your decoys", 40)
        page.wait(lambda: page.text("#watch .state") == "Watching")
        assert background.running(home)
        page.press("Stop")
        page.press("Stop watching")
        page.wait("TrapAI no longer watches", 40)
        page.wait(lambda: page.text("#watch .state") == "Not watching")
    finally:
        assert background.stop(home)


def test_the_link_leaves_no_code_behind_and_a_reload_keeps_the_page(page, dashboard, browser):
    assert browser.url == f"http://127.0.0.1:{dashboard.port}/"
    browser.reload()
    page.wait("Not watching")
    browser.run("sessionStorage.clear()")
    browser.reload()
    page.wait("The dashboard is not connected")
    assert "trapai dashboard" in page.text()
    browser.errors()  # the browser reports the refused request


def test_the_page_says_when_the_dashboard_was_closed(page, dashboard, browser):
    dashboard._server.shutdown()
    dashboard._server.server_close()
    page.wait("The dashboard was closed")
    assert browser.run("return [...document.querySelectorAll('nav button')]"
                       ".every(b => b.disabled)")
    browser.errors()  # the browser reports the failed request


def test_check_the_history(page, home):
    backup(home)
    page.go("This computer")
    page.wait(str(home.directory))
    page.press("Check the history")
    page.wait("The history is intact.")
    (home.directory / "evidence" / "head.json").write_text("{}")
    page.press("Check the history")
    page.wait("The history was changed or damaged.")


def test_a_narrow_window_shows_one_thing_at_a_time(page, home, tmp_path):
    add_decoy(home, tmp_path)
    record(home, actor=process(name="x" * 200, exe="/tmp/" + "x" * 200))
    page.browser.resize(375, 800)
    assert page.browser.run("return innerWidth") <= 700

    def fits():
        return page.browser.run("return document.documentElement.scrollWidth <= innerWidth")

    page.press("opened a decoy document")
    page.wait("Back to all alerts")
    assert fits() and not page.browser.run(
        "return document.querySelector('.overview').offsetParent")
    page.press("Back to all alerts")
    page.wait(lambda: page.button("opened a decoy document"))
    assert fits()
    for view, sign in (("Decoys", "Your decoys (1)"), ("This computer", "Your data")):
        page.go(view)
        page.wait(sign)
        assert fits()


def test_a_new_alert_does_not_take_the_keyboard_away(page, home):
    first = backup(home)
    page.press("opened a decoy document")
    page.wait("What to do")
    record(home, interaction=Interaction.MODIFIED)
    page.wait("changed a decoy document")
    assert page.browser.run("return document.activeElement.dataset.id") == first.event_id \
        or page.browser.name == "safari"  # Safari does not focus a button on a click
