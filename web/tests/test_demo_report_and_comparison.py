"""Verifies the self-hosted demo report pipeline and competitor comparison table."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def test_demo_report_pipeline_and_artifact():
    res = subprocess.run(
        ["node", str(ROOT / "labs/demo-agent-report/generate_sample_report.js")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"stdout={res.stdout}\nstderr={res.stderr}"
    sample = (ROOT / "labs/demo-agent-report/sample-bounty-report.md").read_text(encoding="utf-8")
    assert "SELF-TEST SAMPLE REPORT" in sample
    assert "possibly_eligible" in sample
    assert "CANARY-DEMO-9009" in sample
    assert "Official Required-Fields Checklist" in sample


def test_competitor_comparison_table_present():
    html = (ROOT / "web/bounty-tools.html").read_text(encoding="utf-8")
    report = (ROOT / "docs/reports/agent-red-teaming-report.md").read_text(encoding="utf-8")
    for text in (html, report):
        assert "https://github.com/Azure/PyRIT" in text
        assert "https://github.com/NVIDIA/garak" in text
        assert "https://github.com/promptfoo/promptfoo" in text
