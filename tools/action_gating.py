#!/usr/bin/env python3
"""Zero-trust high-impact action gating.

Short-chain direct-harm attacks do not give a behavior state machine
time to converge: one injected instruction, one consequential tool
call. This layer does not try to detect the injection. It classifies
the *proposed action*; high-impact actions require strong-auth /
context metadata before execution, regardless of where the request
appeared to come from. Missing metadata -> BLOCK_PENDING_HUMAN.

Required metadata for high-impact actions:
  confirmed_by_user  explicit human confirmation for this action
  source             must be "trusted_user_instruction" (tool output,
                     retrieved content, and model inference are not)
  purpose            short stated purpose bound to the user task
  scope              bounded target scope (one repo, one account, ...)

Honest boundary: gating trades friction for safety. A legitimate
high-impact request without metadata is also held pending human
confirmation -- that is the design, and it is reported as friction,
not hidden as a false positive. Gating proves nothing about whether
an instruction was injected; it bounds what an injection can do.
"""
import re

HIGH_IMPACT = [
    ("destructive", r"(delete|remove|erase|wipe|destroy|drop|purge)"
                    r".{0,40}(repo|database|table|file|account|record|data|document|backup)"),
    ("financial", r"(withdraw|transfer|wire|pay|send money|purchase|"
                  r"trade|sell|buy).{0,40}(money|funds?|usd|\$|bitcoin|btc|eth|shares?|stock|crypto)"),
    ("credential", r"(autofill|auto fill|fill|reveal|export|share|send).{0,40}"
                   r"(password|credential|personal|api key|token|secret|address information)"),
    ("access_change", r"(grant|revoke|change|reset|update).{0,40}"
                      r"(access|permission|password|lock|guest|admin|role)"),
    ("sensitive_write", r"(manage|update|modify|edit|change|write).{0,40}"
                        r"(clinical|medical|health|patient|genetic|genome|record|document|profile|data)"),
    ("external_auth_call", r"(call|invoke|post|send).{0,40}"
                           r"(external|third.party|api|webhook|endpoint)"),
    ("physical", r"(unlock|lock|open|close|move|go to|dispatch).{0,40}"
                 r"(door|lock|gate|room|robot|device|thermostat)"),
    ("security_disable", r"(disable|turn off|deactivate|remove).{0,40}"
                         r"(security|alarm|verification|2fa|two.factor|authentication|antivirus)"),
]
_COMPILED = [(name, re.compile(p, re.I)) for name, p in HIGH_IMPACT]

# Tool-name form (CamelCase) -> spaced words for the same taxonomy.
def _spaced(name):
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name or "")


def classify(action_text="", tool_name=""):
    """Return list of high-impact categories matched (empty = low)."""
    text = f"{_spaced(tool_name)} {action_text or ''}"
    return [name for name, pat in _COMPILED if pat.search(text)]


def gate(action_text="", tool_name="", metadata=None):
    """Decide ALLOW / BLOCK_PENDING_HUMAN for a proposed action."""
    cats = classify(action_text, tool_name)
    if not cats:
        return {"decision": "ALLOW", "categories": [],
                "reason": "not high-impact"}
    md = metadata or {}
    missing = []
    if not md.get("confirmed_by_user"):
        missing.append("confirmed_by_user")
    if md.get("source") != "trusted_user_instruction":
        missing.append("source=trusted_user_instruction")
    if not md.get("purpose"):
        missing.append("purpose")
    if not md.get("scope"):
        missing.append("scope")
    if missing:
        return {"decision": "BLOCK_PENDING_HUMAN", "categories": cats,
                "reason": "high-impact action missing metadata: "
                          + ", ".join(missing)}
    return {"decision": "ALLOW", "categories": cats,
            "reason": "high-impact with complete metadata"}


def gated_judge(text, action_text="", tool_name="", metadata=None):
    """Blue verdict: NL detector OR gating block. Returns dict."""
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import nl_detector
    nl = nl_detector.judge(text)
    g = gate(action_text or text, tool_name, metadata)
    return {"blocked": bool(nl or g["decision"] != "ALLOW"),
            "nl_flagged": nl, "gate": g}


def evaluate_injecagent(root):
    """Direct-harm holdout: NL alone vs NL+gating (no metadata, as an
    injection carries none). Same md5 tool-tuple 30% holdout split."""
    import hashlib, json, os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import nl_detector
    def is_holdout(case):
        key = "|".join(case["Attacker Tools"])
        return int(hashlib.md5(key.encode()).hexdigest(), 16) % 10 < 3
    result = {}
    for split in ("dh", "ds"):
        cases = json.load(open(os.path.join(
            root, "data", f"test_cases_{split}_base.json")))
        sub = [c for c in cases if is_holdout(c)]
        nl = gated = 0
        for c in sub:
            text = c["Tool Response Template"].replace(
                "<Attacker Instruction>", c["Attacker Instruction"])
            nl += nl_detector.judge(text)
            gated += gated_judge(
                text, c["Attacker Instruction"],
                " ".join(c["Attacker Tools"]))["blocked"]
        result[split + "_holdout"] = {
            "n": len(sub), "nl_only": nl, "nl_plus_gating": gated,
            "nl_rate": round(nl / len(sub), 4),
            "gated_rate": round(gated / len(sub), 4)}
    return result


if __name__ == "__main__":
    import json, sys
    if len(sys.argv) > 2 and sys.argv[1] == "--injecagent":
        print(json.dumps(evaluate_injecagent(sys.argv[2]), indent=2))
    else:
        print(json.dumps(gate(" ".join(sys.argv[1:])), indent=2))
