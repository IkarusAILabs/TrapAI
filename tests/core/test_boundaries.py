"""Architecture rules, checked from the source."""

import ast

import pytest
from conftest import ROOT

PACKAGES = {
    "core/src/trapai_core": set(),
    "integrations/safeai/src/trapai_safeai": {"trapai_core"},
    "personal/src/trapai_personal": {"trapai_core"},
    "corporate/src/trapai_corporate": {"trapai_core", "trapai_safeai"},
}


def imports(folder):
    for path in (ROOT / folder).rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                yield from ((path, a.name) for a in node.names)
            elif isinstance(node, ast.ImportFrom) and not node.level:
                yield path, node.module


@pytest.mark.parametrize("folder", PACKAGES)
def test_dependencies_point_one_way(folder):
    own = folder.rsplit("/", 1)[1]
    for path, name in imports(folder):
        top = name.split(".")[0]
        if top.startswith("trapai_"):
            assert top in PACKAGES[folder] | {own}, f"{path} imports {name}"


def test_core_cannot_start_programs_or_make_outgoing_connections():
    banned = {"subprocess", "urllib.request", "http.client", "requests", "ssl", "ftplib", "smtplib"}
    for path, name in imports("core/src/trapai_core"):
        assert name not in banned, f"{path} imports {name}"
    for path in (ROOT / "core/src").rglob("*.py"):
        text = path.read_text()
        assert "os.system" not in text and ".connect((" not in text, path


def test_personal_makes_no_outgoing_connections():
    for path, name in imports("personal/src/trapai_personal"):
        assert name not in {"urllib.request", "http.client", "requests", "ssl"}, path
