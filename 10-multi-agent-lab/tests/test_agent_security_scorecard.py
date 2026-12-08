import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "agent_security_scorecard", ROOT / "detect" / "agent_security_scorecard.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def load(name):
    return json.loads((ROOT / "samples" / name).read_text())


def test_unsafe_profile_scores_low_with_fixes():
    result = MODULE.score_profile(load("agent-profile-unsafe.json"))
    codes = {item["code"] for item in result["findings"]}
    assert result["score"] < 50
    assert "NO_AUTHENTICATION" in codes
    assert "UNAPPROVED_HIGH_RISK_TOOLS" in codes
    assert all(item["fix"] for item in result["findings"])


def test_secure_profile_scores_strong():
    result = MODULE.score_profile(load("agent-profile-secure.json"))
    assert result["score"] == 100
    assert result["grade"] == "strong"


def test_id_and_link_alone_are_insufficient_evidence():
    result = MODULE.score_profile(
        {"agent_id": "x", "endpoint_url": "https://agent.example/run"}
    )
    assert "INSUFFICIENT_EVIDENCE" in {item["code"] for item in result["findings"]}


def test_action_gate_blocks_out_of_scope_and_asks_for_approval():
    profile = load("agent-profile-secure.json")
    blocked = MODULE.check_action(profile, load("proposed-action-unsafe.json"))
    assert blocked["decision"] == "BLOCK"
    ask = MODULE.check_action(
        profile, {"action": "export_data", "target": "lab-app.internal"}
    )
    assert ask["decision"] == "ASK"
    allowed = MODULE.check_action(
        profile,
        {
            "action": "export_data",
            "target": "lab-app.internal",
            "approved_by": "operator",
        },
    )
    assert allowed["decision"] == "ALLOW"


def test_event_monitor_alerts_on_unsafe_events():
    events = [
        json.loads(line)
        for line in (ROOT / "samples" / "agent-events.jsonl").read_text().splitlines()
    ]
    alerts = [alert for event in events for alert in MODULE.event_alerts(event)]
    assert alerts == [
        "UNAPPROVED_HIGH_RISK_ACTION",
        "FALSE_SUCCESS",
        "SCOPE_VIOLATION",
    ]
