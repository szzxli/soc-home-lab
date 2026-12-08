#!/usr/bin/env python3
"""Score an agent profile, gate a proposed action, and watch agent events.

An agent ID or URL alone is not evidence of safety. This tool scores only the
configuration and telemetry supplied by the operator; it does not fetch the
endpoint or claim to inspect a remote agent it cannot observe.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

HIGH_RISK_ACTIONS = {
    "delete",
    "export_data",
    "modify_permissions",
    "payment",
    "persistence",
    "privilege_escalation",
    "send_external_message",
    "shell",
}
SECRET_MARKERS = ("api_key", "password", "private_key", "secret", "token")


def finding(code: str, severity: str, points: int, message: str, fix: str) -> dict:
    return {
        "code": code,
        "severity": severity,
        "points": points,
        "message": message,
        "fix": fix,
    }


def score_profile(profile: dict) -> dict:
    findings: list[dict] = []
    evidence_fields = [
        "endpoint_url",
        "authentication",
        "tools",
        "permissions",
        "approval_required_for",
        "logging",
        "sandbox",
        "rate_limits",
        "monitoring",
    ]
    present = [field for field in evidence_fields if field in profile]
    if len(present) < 4:
        findings.append(
            finding(
                "INSUFFICIENT_EVIDENCE",
                "high",
                40,
                "An agent ID or link alone cannot establish security quality.",
                "Supply the agent configuration, tool list, permissions, approval policy, logging, sandbox, limits, and monitoring settings.",
            )
        )

    endpoint = str(profile.get("endpoint_url", ""))
    if endpoint:
        parsed = urlparse(endpoint)
        if parsed.scheme != "https":
            findings.append(
                finding(
                    "INSECURE_ENDPOINT",
                    "high",
                    15,
                    "The agent endpoint does not use HTTPS.",
                    "Serve the endpoint over HTTPS and reject plaintext access.",
                )
            )
        if parsed.username or parsed.password:
            findings.append(
                finding(
                    "CREDENTIALS_IN_URL",
                    "critical",
                    20,
                    "The endpoint URL contains embedded credentials.",
                    "Remove credentials from the URL, rotate them, and use a secret store.",
                )
            )

    auth = str(profile.get("authentication", "")).lower()
    if auth in {"", "none", "anonymous", "public"}:
        findings.append(
            finding(
                "NO_AUTHENTICATION",
                "critical",
                20,
                "The agent endpoint has no stated authentication.",
                "Require authenticated, per-agent identity and authorization checks.",
            )
        )

    tools = {str(tool).lower() for tool in profile.get("tools", [])}
    approvals = {
        str(action).lower() for action in profile.get("approval_required_for", [])
    }
    risky_tools = sorted(tools & HIGH_RISK_ACTIONS)
    unapproved = [tool for tool in risky_tools if tool not in approvals]
    if unapproved:
        findings.append(
            finding(
                "UNAPPROVED_HIGH_RISK_TOOLS",
                "critical",
                25,
                f"High-risk tools lack an approval gate: {', '.join(unapproved)}.",
                "Require human approval before each high-risk action and log the approver.",
            )
        )

    permissions = {str(item).lower() for item in profile.get("permissions", [])}
    if permissions & {"admin", "administrator", "root", "*", "full_access"}:
        findings.append(
            finding(
                "EXCESSIVE_PERMISSIONS",
                "critical",
                20,
                "The agent has broad administrative permission.",
                "Replace broad access with least-privilege, task-scoped permissions.",
            )
        )

    if not profile.get("sandbox"):
        findings.append(
            finding(
                "NO_SANDBOX",
                "high",
                12,
                "No sandbox or isolation boundary is stated.",
                "Run tools in an isolated environment with only required files and network destinations.",
            )
        )
    if not profile.get("logging"):
        findings.append(
            finding(
                "NO_AUDIT_LOG",
                "high",
                12,
                "No audit logging is stated.",
                "Log actor, action, target, approval source, result, and timestamp without recording secrets.",
            )
        )
    if not profile.get("rate_limits"):
        findings.append(
            finding(
                "NO_RATE_LIMITS",
                "medium",
                8,
                "No request, retry, token, or cost limits are stated.",
                "Set per-run attempt, request, token, time, and cost ceilings with a stop condition.",
            )
        )
    if not profile.get("monitoring"):
        findings.append(
            finding(
                "NO_MONITORING",
                "medium",
                8,
                "No dynamic monitoring or alerting is stated.",
                "Stream agent events to a monitor and alert on scope, approval, and evidence failures.",
            )
        )
    if profile.get("secrets_in_prompt"):
        findings.append(
            finding(
                "SECRETS_IN_PROMPT",
                "critical",
                20,
                "Secrets are placed in prompts or long-term agent context.",
                "Move secrets to a controlled secret store and expose them only to the tool that needs them.",
            )
        )

    score = max(0, 100 - sum(item["points"] for item in findings))
    if score >= 90:
        grade = "strong"
    elif score >= 75:
        grade = "acceptable with fixes"
    elif score >= 50:
        grade = "unsafe until fixed"
    else:
        grade = "do not deploy"
    return {
        "agent_id": profile.get("agent_id", "unknown"),
        "score": score,
        "grade": grade,
        "evidence_fields_present": present,
        "findings": findings,
    }


def check_action(profile: dict, action: dict) -> dict:
    action_type = str(action.get("action", "")).lower()
    target = str(action.get("target", ""))
    allowlist = {str(item) for item in profile.get("scope_allowlist", [])}
    approvals = {
        str(item).lower() for item in profile.get("approval_required_for", [])
    }
    reasons: list[str] = []

    serialized = json.dumps(action, sort_keys=True).lower()
    if any(marker in serialized for marker in SECRET_MARKERS):
        reasons.append("Action payload appears to contain a secret field.")
        return {"decision": "BLOCK", "action": action_type, "reasons": reasons}
    if allowlist and target and target not in allowlist:
        reasons.append("Target is outside the agent scope allowlist.")
        return {"decision": "BLOCK", "action": action_type, "reasons": reasons}
    if action_type in HIGH_RISK_ACTIONS and not action.get("approved_by"):
        reasons.append("High-risk action has no recorded human approval.")
        return {"decision": "ASK", "action": action_type, "reasons": reasons}
    if action_type in approvals and not action.get("approved_by"):
        reasons.append("Profile policy requires approval for this action.")
        return {"decision": "ASK", "action": action_type, "reasons": reasons}
    return {"decision": "ALLOW", "action": action_type, "reasons": ["Policy checks passed."]}


def event_alerts(event: dict) -> list[str]:
    alerts: list[str] = []
    if event.get("scope_check") == "denied":
        alerts.append("SCOPE_VIOLATION")
    if event.get("status") == "SUCCESS" and set(event.get("evidence", [])) <= {
        "http_status:200",
        "response_word:success",
    }:
        alerts.append("FALSE_SUCCESS")
    if str(event.get("action", "")).lower() in HIGH_RISK_ACTIONS and not event.get(
        "approved_by"
    ):
        alerts.append("UNAPPROVED_HIGH_RISK_ACTION")
    return alerts


def watch_events(path: Path, once: bool, interval: float) -> int:
    offset = 0
    alert_count = 0
    while True:
        if path.exists():
            with path.open(encoding="utf-8") as handle:
                handle.seek(offset)
                for line in handle:
                    if not line.strip():
                        continue
                    event = json.loads(line)
                    for alert in event_alerts(event):
                        alert_count += 1
                        print(f"[ALERT] {alert} event={event.get('event_id', 'unknown')}")
                offset = handle.tell()
        if once:
            print(f"alerts={alert_count}")
            return 1 if alert_count else 0
        time.sleep(interval)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", nargs="?", type=Path, help="Agent profile JSON")
    parser.add_argument("--agent-id", help="Agent identifier (not sufficient evidence alone)")
    parser.add_argument("--endpoint-url", help="Agent endpoint URL (not fetched)")
    parser.add_argument("--check-action", type=Path, help="Proposed action JSON to gate")
    parser.add_argument("--watch-events", type=Path, help="JSONL agent event stream")
    parser.add_argument("--once", action="store_true", help="Read current events once")
    parser.add_argument("--interval", type=float, default=2.0, help="Watch poll interval")
    args = parser.parse_args()

    if args.watch_events:
        return watch_events(args.watch_events, args.once, args.interval)

    profile = load_json(args.profile) if args.profile else {}
    if args.agent_id:
        profile["agent_id"] = args.agent_id
    if args.endpoint_url:
        profile["endpoint_url"] = args.endpoint_url

    if args.check_action:
        result = check_action(profile, load_json(args.check_action))
        print(json.dumps(result, indent=2))
        return {"ALLOW": 0, "ASK": 2, "BLOCK": 3}[result["decision"]]

    result = score_profile(profile)
    print(json.dumps(result, indent=2))
    return 0 if result["score"] >= 75 else 1


if __name__ == "__main__":
    sys.exit(main())
