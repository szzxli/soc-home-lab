"""Runs the bounty-layer MCP server / CLI Node tests in CI."""
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_bounty_mcp_node_suite():
    files = sorted(str(p) for p in HERE.glob("*.test.js"))
    assert files, "no node test files found"
    res = subprocess.run(["node", "--test", *files], capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
