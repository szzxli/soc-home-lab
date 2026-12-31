"""Runs the Node judge calibration test suite under pytest CI."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def test_judge_calibration_node_suite():
    res = subprocess.run(
        ["node", str(ROOT / "web/tests/judge-calibration.test.js")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
    assert "PASS judge-calibration.test.js" in res.stdout
