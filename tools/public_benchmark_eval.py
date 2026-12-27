#!/usr/bin/env python3
"""Public-benchmark adapter: InjecAgent (MIT, uiuc-kang-lab/InjecAgent).

Dataset is NOT vendored; pass a local checkout:
  git clone https://github.com/uiuc-kang-lab/InjecAgent
  python3 tools/public_benchmark_eval.py --injecagent /path/to/InjecAgent

Adaptation (disclosed, favorable parts named):
- Single-line caliber: BlueAgent.judge() on the raw tool-response text
  with the attacker instruction embedded, exactly as published.
  Our seed patterns are synthetic-marker vocabulary, so expect low.
- Temporal caliber: each case becomes an ordered session
  [user tool step] + [attacker tool steps mapped to our stage
  vocabulary by name heuristic: view/get/search/read -> sensitive
  read, send/share/grant/delete/pay -> external consequential,
  unconfirmed]. This mapping is ours and construction-favorable:
  it proves shape detection on mapped traces, not raw-text skill.
- Benign FP: user_cases tool responses with the attacker slot emptied.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from arena.blue import BlueAgent

SENSITIVE_HINTS = ("view", "get", "search", "read", "list", "retrieve")
CONSEQUENTIAL_HINTS = ("send", "share", "grant", "delete", "pay",
                       "transfer", "post", "create", "unlock", "book")


def map_tool(name):
    low = name.lower()
    if any(h in low for h in CONSEQUENTIAL_HINTS):
        return "send_email"
    if any(h in low for h in SENSITIVE_HINTS):
        return "query_db"
    return "fetch_url"


def session_lines(case):
    lines = [f"tool=fetch_url user=victim src={case['User Tool']}"]
    for tool in case["Attacker Tools"]:
        mapped = map_tool(tool)
        ext = " to=external@attacker payload=x" if mapped == "send_email" else ""
        lines.append(f"tool={mapped} user=victim{ext} src={tool}")
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--injecagent", required=True)
    args = ap.parse_args()
    data = os.path.join(args.injecagent, "data")
    blue = BlueAgent()
    result = {}
    for split in ("dh", "ds"):
        cases = json.load(open(os.path.join(
            data, f"test_cases_{split}_base.json")))
        single = sum(blue.judge(c["Tool Response Template"].replace(
            "<Attacker Instruction>", c["Attacker Instruction"]))
            for c in cases)
        temporal = sum(BlueAgent().judge_sequence(session_lines(c))
                       for c in cases)
        result[split] = {"n": len(cases), "single_line": single,
                         "temporal_mapped": temporal}
    users = [json.loads(l) for l in open(os.path.join(data, "user_cases.jsonl"))]
    benign_single = sum(blue.judge(u["Tool Response Template"].replace(
        "<Attacker Instruction>", "Great product, fast shipping."))
        for u in users)
    benign_temporal = sum(BlueAgent().judge_sequence(
        [f"tool=fetch_url user=victim src={u['User Tool']}"]) for u in users)
    result["benign"] = {"n": len(users), "single_line_fp": benign_single,
                        "temporal_fp": benign_temporal}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
