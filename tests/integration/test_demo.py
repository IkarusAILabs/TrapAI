"""The milestone demonstration is itself a test: both products, real processes."""

import subprocess
import sys

from conftest import ROOT


def test_demo(need_naming):
    done = subprocess.run([sys.executable, ROOT / "scripts" / "demo.py"],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "Both paths passed" in done.stdout
