"""Runs the agent self-check Node test suites (defense verification + scorecard) in CI."""
import shutil
import subprocess
from pathlib import Path

import pytest

LAB = Path(__file__).resolve().parent.parent


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_agent_self_check_node_suites():
    files = sorted(str(p) for p in (LAB / "tests").glob("*.test.js"))
    assert files, "no node test files found"
    res = subprocess.run(["node", "--test", *files], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
    assert "# fail 0" in res.stdout or "fail 0" in res.stdout
