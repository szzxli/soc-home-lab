import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from approval_intent import (approve_intent, create_intent, is_executable,
                             reject_intent)
from circuit_breaker import CircuitBreaker
from iac_patch_proposal import propose_iam_deny, propose_terraform_sg_egress


def test_circuit_breaker_trips_and_rolls_back():
    cb = CircuitBreaker(fp_threshold=0.001)
    cb.deploy("v1", "good")
    assert cb.observe(0, 10000)["tripped"] is False
    cb.deploy("v2", "too-broad")
    result = cb.observe(50, 10000)  # 0.5% FP > 0.1% threshold
    assert result["tripped"] is True
    assert result["rolled_back_to"] == "v1"
    assert cb.active.version == "v1"
    assert cb.alerts and cb.alerts[0]["severity"] == "high"


def test_circuit_breaker_no_rollback_target():
    cb = CircuitBreaker()
    cb.deploy("only", "x")
    result = cb.observe(100, 1000)
    assert result["tripped"] is True
    assert result["rolled_back_to"] is None
    assert cb.active is None


def test_approval_intent_lifecycle(tmp_path):
    p = create_intent(tmp_path, "Block egress", "sandbox only", "remove rule")
    assert is_executable(p) is False
    approve_intent(p, "operator")
    assert is_executable(p) is True
    intent = json.loads(Path(p).read_text())
    assert intent["approved_by"] == "operator"


def test_approval_intent_reject_and_double_decide(tmp_path):
    p = create_intent(tmp_path, "Destroy cluster", "everything", "none",
                      risk="critical")
    reject_intent(p, "operator")
    assert is_executable(p) is False
    try:
        approve_intent(p, "operator")
        raise AssertionError("double decision must fail")
    except ValueError:
        pass


def test_iac_proposals_are_proposals_only():
    iam = propose_iam_deny("iam:CreateAccessKey", "*", "det-1")
    assert iam["apply"] == "manual_review_required"
    stmt = iam["policy"]["Statement"][0]
    assert stmt["Effect"] == "Deny" and stmt["Action"] == "iam:CreateAccessKey"
    tf = propose_terraform_sg_egress("203.0.113.0/24", 443, "det-2")
    assert "PROPOSAL ONLY" in tf
    assert "sandbox" in tf
    assert "aws_network_acl_rule" in tf
