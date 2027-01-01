import subprocess
from pathlib import Path

def test_trapman_tarpit_js():
    repo = Path(__file__).resolve().parents[3]
    r = subprocess.run(
        ["node", "--test", "labs/trapman-tarpit/tests/trapman_tarpit.test.js"],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr
