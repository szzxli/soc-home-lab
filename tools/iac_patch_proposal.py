"""IaC patch *proposal* generator.

Given a validated detection (rule passed TP/FP regression in the noisy twin),
emit a least-privilege IAM / Terraform patch as text for human review.
This tool NEVER runs terraform, never calls a cloud API, and never applies
anything. Applying a proposal requires a human approval intent
(see approval_intent.py) and the operator's own deployment pipeline.
"""
from __future__ import annotations

import json


def propose_iam_deny(action: str, resource: str, detection: str,
                     condition: dict | None = None) -> dict:
    """Least-privilege explicit-deny statement scoped to one action/resource."""
    statement = {
        "Sid": "TwinEngineProposalDeny",
        "Effect": "Deny",
        "Action": action,
        "Resource": resource,
    }
    if condition:
        statement["Condition"] = condition
    return {
        "proposal_type": "iam_policy",
        "detection": detection,
        "apply": "manual_review_required",
        "policy": {"Version": "2012-10-17", "Statement": [statement]},
    }


def propose_terraform_sg_egress(cidr: str, port: int, detection: str) -> str:
    """Terraform text proposal for a sandbox security-group egress deny.

    Note: AWS security groups are allow-only; a deny is expressed by removing
    the allow rule or by a NACL deny. The proposal emits the NACL form and
    says so explicitly so reviewers are not misled.
    """
    return f'''# PROPOSAL ONLY - generated from validated detection: {detection}
# Review, then apply through your own pipeline with a human approval intent.
# Security groups are allow-only; this NACL deny is the enforceable form.
resource "aws_network_acl_rule" "twin_engine_deny" {{
  network_acl_id = var.sandbox_nacl_id  # sandbox segment only (blast-radius limit)
  rule_number    = 90
  egress         = true
  protocol       = "tcp"
  rule_action    = "deny"
  cidr_block     = "{cidr}"
  from_port      = {port}
  to_port        = {port}
}}
'''


def main() -> None:
    print(json.dumps(propose_iam_deny(
        "iam:CreateAccessKey", "*",
        "arena: credential-creation technique detected, FP=0 in noisy twin",
        condition={"Bool": {"aws:MultiFactorAuthPresent": "false"}}),
        indent=2))
    print(propose_terraform_sg_egress("203.0.113.0/24", 443,
                                      "arena: exfiltration technique detected"))


if __name__ == "__main__":
    main()
