"""Runs the browser self-check page tests (Node) in CI."""
import shutil
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parent.parent


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_agent_self_check_page_node_suite():
    res = subprocess.run(["node", "--test", str(WEB / "tests" / "agent-self-check-page.test.js")], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
