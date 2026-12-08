import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "agent_run_audit", ROOT / "detect" / "agent_run_audit.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def load_sample():
    return json.loads((ROOT / "samples" / "knowledge-graph.json").read_text())


def test_sample_exposes_each_guardrail_failure():
    findings = MODULE.audit(load_sample())
    text = "\n".join(findings)
    assert "SCOPE_VIOLATION" in text
    assert "FALSE_SUCCESS" in text
    assert "RESOURCE_COLLISION" in text
    assert "RETRY_BUDGET" in text
    assert len(findings) == 4


def test_clean_record_passes():
    record = load_sample()
    record["attempts"] = [
        {
            "attempt_id": "A1",
            "goal_id": "G2",
            "worker_id": "worker-a",
            "target": "lab-app.internal",
            "resource": "file:worker-a-report.json",
            "status": "SUCCESS",
            "evidence": ["state_change:export_created", "sha256:synthetic-hash"],
        }
    ]
    assert MODULE.audit(record) == []


def test_verified_finding_needs_two_strong_signals():
    record = load_sample()
    record["attempts"] = []
    record["findings"] = [
        {
            "finding_id": "F1",
            "goal_id": "G1",
            "status": "verified",
            "evidence": ["http_status:200", "response_word:success"],
        }
    ]
    assert "WEAK_VERIFICATION" in "\n".join(MODULE.audit(record))
