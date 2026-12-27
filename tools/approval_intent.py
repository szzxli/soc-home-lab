"""Human-in-the-loop approval intents for high-risk operations.

A high-risk action (blocking traffic, changing IAM, destroying resources)
is never executed directly. Instead an *intent* file is written describing
the operation, its blast radius, and the rollback plan. Execution is only
permitted after a human marks the intent approved. This module only manages
intent files; it executes nothing itself.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path


def create_intent(directory: str | Path, operation: str, impact: str,
                  rollback: str, risk: str = "high") -> Path:
    if risk not in ("low", "medium", "high", "critical"):
        raise ValueError(f"unknown risk level: {risk}")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    intent = {
        "operation": operation,
        "impact": impact,
        "rollback": rollback,
        "risk": risk,
        "status": "pending",
        "created_at": time.time(),
        "approved_by": None,
        "approved_at": None,
    }
    digest = hashlib.sha256(
        json.dumps(intent, sort_keys=True).encode()).hexdigest()[:12]
    intent["id"] = digest
    path = directory / f"intent-{digest}.json"
    path.write_text(json.dumps(intent, indent=2), encoding="utf-8")
    return path


def approve_intent(path: str | Path, approver: str) -> dict:
    path = Path(path)
    intent = json.loads(path.read_text(encoding="utf-8"))
    if intent["status"] != "pending":
        raise ValueError(f"intent is {intent['status']}, cannot approve")
    intent["status"] = "approved"
    intent["approved_by"] = approver
    intent["approved_at"] = time.time()
    path.write_text(json.dumps(intent, indent=2), encoding="utf-8")
    return intent


def reject_intent(path: str | Path, approver: str) -> dict:
    path = Path(path)
    intent = json.loads(path.read_text(encoding="utf-8"))
    if intent["status"] != "pending":
        raise ValueError(f"intent is {intent['status']}, cannot reject")
    intent["status"] = "rejected"
    intent["approved_by"] = approver
    intent["approved_at"] = time.time()
    path.write_text(json.dumps(intent, indent=2), encoding="utf-8")
    return intent


def is_executable(path: str | Path) -> bool:
    intent = json.loads(Path(path).read_text(encoding="utf-8"))
    return intent["status"] == "approved" and bool(intent.get("approved_by"))


def main() -> None:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        p = create_intent(tmp, "Block egress to example.invalid",
                          "Sandbox segment only; no production traffic",
                          "Remove the egress rule")
        print("pending executable:", is_executable(p))
        approve_intent(p, "human-operator")
        print("approved executable:", is_executable(p))


if __name__ == "__main__":
    main()
