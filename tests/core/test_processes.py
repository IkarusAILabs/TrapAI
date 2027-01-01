import os
import subprocess
import sys

import pytest
from trapai_core import processes
from trapai_core.processes.common import base_name, is_interpreter, script_from


@pytest.mark.parametrize(("argv", "expected"), [
    (["py", "C:\\work\\agent.py", "--key=SECRET"], "C:\\work\\agent.py"),
    (["node", "tool.mjs", "SECRET"], "tool.mjs"),
    (["python", "-E", "agent.py"], "agent.py"),
    (["powershell", "-File", "run.ps1"], "run.ps1"),
    (["python", "-m", "aider", "SECRET"], "-m aider"),
    (["python", "-c", "SECRET.py"], ""), (["pwsh", "-Command", "SECRET.ps1"], ""),
    (["node", "-e", "SECRET.js"], ""), (["python", "-"], ""), (["python"], ""),
    (["python", "-m", "a b;SECRET"], ""), (["bash", "SECRET words"], ""),
    (["python", "say \"SECRET\".py"], ""),
])
def test_only_the_script_is_kept_from_a_command_line(argv, expected, monkeypatch):
    monkeypatch.setattr("os.path.isabs", lambda p: False)  # as if the folder is not known
    assert script_from(argv, None) == expected


def test_a_known_folder_needs_a_real_file(tmp_path):
    (tmp_path / "agent.py").write_text("")
    assert script_from(["python", "agent.py"], str(tmp_path)) == str(tmp_path / "agent.py")
    assert script_from(["python", "SECRET.py"], str(tmp_path)) == ""


def test_names_from_any_system():
    assert base_name("C:\\a\\b.exe") == "b.exe" and base_name("/a/b") == "b"
    assert is_interpreter("C:\\Python\\python3.13.exe") and is_interpreter("/usr/bin/node")
    assert not is_interpreter("/usr/bin/pythonesque")


@pytest.mark.skipif(not processes.SUPPORTED, reason="cannot inspect programs here")
def test_inspecting_a_real_program(tmp_path):
    script = tmp_path / "my_agent.py"
    script.write_text("print('ready', flush=True); input()")
    child = subprocess.Popen([sys.executable, script, "--token=SECRET"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert child.stdout.readline().strip() == b"ready"
        ref = processes.inspect(child.pid)
        assert ref.script == str(script) and os.path.samefile(ref.exe, sys.executable)
        assert "SECRET" not in repr(ref) and processes.is_mine(ref)
        assert processes.ancestors(child.pid)[0] == processes.inspect(os.getpid())
        assert child.pid in set(processes.pids())
    finally:
        child.communicate(b"\n")
    assert processes.inspect(child.pid) is None


LOCKS = """\
1: POSIX  ADVISORY  WRITE 50 00:14:7 0 EOF
1: -> POSIX  ADVISORY  WRITE 51 00:14:7 0 EOF
2: LEASE  BREAKING  READ {me} 00:14:7 0 EOF
2: -> LEASE  BREAKER   READ 60 <none>:0 0 EOF
2: -> LEASE  BREAKER   READ 0 <none>:0 0 EOF
3: LEASE  BREAKING  READ 999 00:14:7 0 EOF
3: -> LEASE  BREAKER   READ 61 <none>:0 0 EOF
4: LEASE  BREAKING  READ {me} 00:14:8 0 EOF
4: -> LEASE  BREAKER   READ 62 <none>:0 0 EOF
"""


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux kernel format")
def test_only_programs_waiting_for_our_own_lease_count(monkeypatch):
    from trapai_core.processes import linux

    text = LOCKS.format(me=os.getpid())
    monkeypatch.setattr(linux, "_read", lambda *a: text.encode())
    assert linux.lease_breakers(7) == {60} and linux.lease_breakers(8) == {62}
    assert linux.lease_breakers(9) == set()
    text += text.replace("00:14:7", "00:15:7")  # same inode number on another drive
    assert linux.lease_breakers(7) == set()
