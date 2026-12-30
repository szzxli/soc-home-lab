#!/usr/bin/env python3
"""Validate existing and expanded Sigma detections against real public telemetry.

Evaluates Sigma rules using 02-python-ioc-analyzer/sigma_engine.py on:
  - Curated real Windows Sysmon attack slices (23 datasets from OTRF/Security-Datasets
    [MIT] and splunk/attack_data [Apache-2.0])
  - 1,000 real background Windows Sysmon benign events (deterministically sampled
    from the same Windows lab captures, seed=20261230)
  - Real AWS CloudTrail attack slices (4 datasets from splunk/attack_data [Apache-2.0])
  - Benign AWS CloudTrail baseline from 02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json

Usage:
  python3 tools/real_telemetry_eval.py           # regenerate web/data/real-telemetry-validation.json
  python3 tools/real_telemetry_eval.py --check   # exit 1 if committed JSON differs from live run
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "02-python-ioc-analyzer"))

from sigma_engine import load_rules, scan_records  # noqa: E402

DATA_DIR = REPO / "data" / "real-telemetry"
OUT_JSON = REPO / "web" / "data" / "real-telemetry-validation.json"

# Target dataset mapping for each rule (by rule filename stem or rule title for multi-doc YAML)
EXISTING_RULE_TARGETS: Dict[str, Dict[str, Any]] = {
    "sigma_suspicious_encoded_command": {
        "platform": "windows_sysmon",
        "datasets": [
            "T1059.005_empire_launcher_vbs",
            "T1059.001_encoded_powershell_sysmon",
            "T1059.001_hidden_powershell_sysmon",
        ],
        "techniques": ["T1059.001"],
    },
    "sigma_aws_console_login_failure": {
        "platform": "aws_cloudtrail",
        "datasets": ["T1110.001_aws_login_failure_cloudtrail"],
        "techniques": ["T1110.001"],
    },
    "sigma_console_login_without_mfa": {
        "platform": "aws_cloudtrail",
        "datasets": ["T1078.004_aws_login_sfa_cloudtrail"],
        "techniques": ["T1078.004"],
    },
    "sigma_cloudtrail_logging_disabled": {
        "platform": "aws_cloudtrail",
        "datasets": [],
        "techniques": ["T1562.008"],
        "note": "No StopLogging/DeleteTrail capture in current public slice; evaluated on benign baseline + CloudTrail attack slices.",
    },
    "sigma_console_login_scripted_user_agent": {
        "platform": "aws_cloudtrail",
        "datasets": [],
        "techniques": ["T1078.004"],
        "note": "Public ConsoleLogin captures used browser user-agents; evaluated on benign baseline + CloudTrail attack slices.",
    },
    "sigma_failed_root_console_login": {
        "platform": "aws_cloudtrail",
        "datasets": [],
        "techniques": ["T1078.004"],
        "note": "Public failed login capture targeted IAMUser rather than Root; evaluated on benign baseline + CloudTrail attack slices.",
    },
}

NEW_RULE_TARGETS: Dict[str, Dict[str, Any]] = {
    "win_wscript_spawns_powershell": {"platform": "windows_sysmon", "datasets": ["T1059.005_empire_launcher_vbs"]},
    "win_powershell_hidden_unrestricted": {"platform": "windows_sysmon", "datasets": ["T1059.001_hidden_powershell_sysmon", "T1059.005_empire_launcher_vbs"]},
    "win_mshta_script_execution": {"platform": "windows_sysmon", "datasets": ["T1218.005_mshta_vbscript_psh"]},
    "win_bitsadmin_file_transfer": {"platform": "windows_sysmon", "datasets": ["T1197_bitsadmin_download"]},
    "win_wevtutil_log_tampering": {"platform": "windows_sysmon", "datasets": ["T1562.002_wevtutil_eventlog"]},
    "win_auditpol_disable_policy": {"platform": "windows_sysmon", "datasets": ["T1562.002_auditpol_mod"]},
    "win_netsh_firewall_rule_change": {"platform": "windows_sysmon", "datasets": ["T1562.004_netsh_fw_open"]},
    "win_installutil_applocker_bypass": {"platform": "windows_sysmon", "datasets": ["T1218.004_installutil"]},
    "win_ntdsutil_ifm_ad_dump": {"platform": "windows_sysmon", "datasets": ["T1003.003_ntdsutil_dump"]},
    "win_esentutl_vss_sam_copy": {"platform": "windows_sysmon", "datasets": ["T1003.002_esentutl_sam"]},
    "win_lsass_suspicious_process_access": {"platform": "windows_sysmon", "datasets": ["T1003.001_mimikatz_logonpw"]},
    "win_schtasks_create_powershell": {"platform": "windows_sysmon", "datasets": ["T1053.005_schtasks_std"]},
    "win_registry_run_key_persistence": {"platform": "windows_sysmon", "datasets": ["T1547.001_reg_run_key"]},
    "win_iis_w3wp_spawns_shell": {"platform": "windows_sysmon", "datasets": ["T1505.003_proxylogon_rce"]},
    "win_net_localgroup_admin_enum": {"platform": "windows_sysmon", "datasets": ["T1069.001_net_localgroup"]},
    "win_net_user_enum_from_shell": {"platform": "windows_sysmon", "datasets": ["T1087.001_net_local_users"]},
    "win_uac_bypass_ms_settings_hijack": {"platform": "windows_sysmon", "datasets": ["T1548.002_uac_fodhelper"]},
    "win_wmic_shadowcopy_delete": {"platform": "windows_sysmon", "datasets": ["T1490_shadowcopy_del_sysmon"]},
    "win_regsvr32_squiblydoo_remote": {"platform": "windows_sysmon", "datasets": ["T1218.010_regsvr32_sysmon"]},
    "win_rundll32_script_proxy_exec": {"platform": "windows_sysmon", "datasets": ["T1218.011_rundll32_sysmon"]},
    "win_defender_exclusion_tampering": {"platform": "windows_sysmon", "datasets": ["T1562.001_defender_exclusion_sysmon"]},
    "win_wmic_recon_enumeration": {"platform": "windows_sysmon", "datasets": ["T1047_wmic_sysmon"]},
    "aws_security_service_deletion": {"platform": "aws_cloudtrail", "datasets": ["T1562.008_aws_delete_sec_cloudtrail"]},
    "aws_iam_policy_deletion": {"platform": "aws_cloudtrail", "datasets": ["T1098_aws_iam_delete_policy_cloudtrail"]},
}


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def load_benign_cloudtrail() -> List[Dict[str, Any]]:
    ct_raw = json.loads((REPO / "02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json").read_text(encoding="utf-8"))
    ct_truth = json.loads((REPO / "02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.truth.json").read_text(encoding="utf-8"))
    mal_ips = set(ct_truth.get("malicious_ips", []))
    mal_actors = set(ct_truth.get("malicious_actors", []))
    benign: List[Dict[str, Any]] = []
    for idx, rec in enumerate(ct_raw["Records"], 1):
        if not isinstance(rec, dict):
            continue
        ip = rec.get("sourceIPAddress", "")
        actor = (rec.get("userIdentity") or {}).get("userName", "")
        if ip not in mal_ips and actor not in mal_actors:
            r = dict(rec)
            r["_sample_id"] = f"repo:cloudtrail_noisy:{rec.get('eventID', idx)}"
            benign.append(r)
    return benign


def extract_techniques(rule: Any) -> List[str]:
    techs: List[str] = []
    for tag in getattr(rule, "tags", []) or []:
        t = str(tag).lower()
        if t.startswith("attack.t"):
            techs.append(t.replace("attack.", "").upper())
    return sorted(set(techs))


def eval_single_rule(
    rule: Any,
    rule_path: str,
    rule_group: str,
    platform: str,
    target_datasets: List[str],
    attack_records: List[Dict[str, Any]],
    benign_records: List[Dict[str, Any]],
    note: str = "",
) -> Dict[str, Any]:
    target_records = [r for r in attack_records if r.get("_dataset_id") in target_datasets]
    tp_ids: List[str] = []
    fn_ids: List[str] = []
    scan_problems: List[str] = []
    for rec in target_records:
        findings, probs = scan_records([rule], [rec])
        if probs and not scan_problems:
            scan_problems.extend(probs)
        sid = rec.get("_sample_id", "")
        if findings:
            tp_ids.append(sid)
        else:
            fn_ids.append(sid)

    fp_ids: List[str] = []
    for rec in benign_records:
        findings, probs = scan_records([rule], [rec])
        if probs and not scan_problems:
            scan_problems.extend(probs)
        if findings:
            fp_ids.append(rec.get("_sample_id", ""))

    tp = len(tp_ids)
    fn = len(fn_ids)
    fp = len(fp_ids)
    tn = len(benign_records) - fp
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    fpr = round(fp / len(benign_records), 4) if benign_records else 0.0

    res: Dict[str, Any] = {
        "rule_id": str(rule.id),
        "rule_title": rule.title,
        "rule_path": rule_path,
        "rule_group": rule_group,
        "platform": platform,
        "techniques": extract_techniques(rule),
        "target_datasets": target_datasets,
        "target_events": len(target_records),
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "benign_total": len(benign_records),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "tp_sample_ids": tp_ids[:10],
        "fp_sample_ids": fp_ids[:10],
        "fn_sample_ids": fn_ids[:10],
    }
    if scan_problems:
        res["scan_problems"] = scan_problems
    if note:
        res["note"] = note
    return res


def run_evaluation() -> Dict[str, Any]:
    manifest = json.loads((DATA_DIR / "manifest.json").read_text(encoding="utf-8"))
    win_attack = load_jsonl(DATA_DIR / "windows_attack_slices.jsonl")
    win_benign = load_jsonl(DATA_DIR / "windows_benign_baseline.jsonl")
    ct_attack = load_jsonl(DATA_DIR / "cloudtrail_attack_slices.jsonl")
    ct_benign = load_benign_cloudtrail()

    # Load existing rules in 02-python-ioc-analyzer/rules
    existing_dir = REPO / "02-python-ioc-analyzer" / "rules"
    existing_rules, existing_problems = load_rules(str(existing_dir))
    existing_by_stem: Dict[str, Tuple[Any, str]] = {}
    for p in sorted(existing_dir.glob("*.yml")):
        rlist, _ = load_rules(str(existing_dir))
        # Match by loading single file
        from sigma.collection import SigmaCollection
        col = SigmaCollection.from_yaml(p.read_text(encoding="utf-8"))
        for r in col.rules:
            existing_by_stem[p.stem] = (r, str(p.relative_to(REPO)))

    # Load new rules in detections/real-telemetry-sigma
    new_dir = REPO / "detections" / "real-telemetry-sigma"
    new_rules, new_problems = load_rules(str(new_dir))
    new_by_stem: Dict[str, Tuple[Any, str]] = {}
    from sigma.collection import SigmaCollection
    for p in sorted(new_dir.glob("*.yml")):
        col = SigmaCollection.from_yaml(p.read_text(encoding="utf-8"))
        for r in col.rules:
            new_by_stem[p.stem] = (r, str(p.relative_to(REPO)))

    results: List[Dict[str, Any]] = []

    for stem, cfg in EXISTING_RULE_TARGETS.items():
        if stem not in existing_by_stem:
            continue
        rule, rel = existing_by_stem[stem]
        plat = cfg["platform"]
        atk = win_attack if plat == "windows_sysmon" else ct_attack
        ben = win_benign if plat == "windows_sysmon" else ct_benign
        row = eval_single_rule(
            rule, rel, "existing", plat, cfg["datasets"], atk, ben, note=cfg.get("note", "")
        )
        if not row["techniques"] and cfg.get("techniques"):
            row["techniques"] = cfg["techniques"]
        results.append(row)

    for stem, cfg in NEW_RULE_TARGETS.items():
        if stem not in new_by_stem:
            continue
        rule, rel = new_by_stem[stem]
        plat = cfg["platform"]
        atk = win_attack if plat == "windows_sysmon" else ct_attack
        ben = win_benign if plat == "windows_sysmon" else ct_benign
        results.append(eval_single_rule(rule, rel, "new_real_telemetry", plat, cfg["datasets"], atk, ben))

    # Summaries
    existing_rows = [r for r in results if r["rule_group"] == "existing"]
    new_rows = [r for r in results if r["rule_group"] == "new_real_telemetry"]
    validated_rules = [r for r in results if r["tp"] > 0]
    win_validated = [r for r in validated_rules if r["platform"] == "windows_sysmon"]
    ct_validated = [r for r in validated_rules if r["platform"] == "aws_cloudtrail"]

    all_techs = sorted({t for r in validated_rules for t in r["techniques"]})
    existing_techs = sorted({t for r in existing_rows if r["tp"] > 0 for t in r["techniques"]})

    total_tp = sum(r["tp"] for r in validated_rules)
    total_fn = sum(r["fn"] for r in validated_rules)
    total_fp = sum(r["fp"] for r in validated_rules)
    pooled_prec = round(total_tp / (total_tp + total_fp), 4) if (total_tp + total_fp) else 0.0
    pooled_rec = round(total_tp / (total_tp + total_fn), 4) if (total_tp + total_fn) else 0.0
    pooled_f1 = round(2 * pooled_prec * pooled_rec / (pooled_prec + pooled_rec), 4) if (pooled_prec + pooled_rec) else 0.0

    # Inventory non-applicable repo rules (KEV webserver / Linux / Node-RED / TLV / CloudTrail SIEM)
    kev_matrix = json.loads((REPO / "web/data/kev-epss-matrix.json").read_text(encoding="utf-8"))["summary"]

    payload = {
        "schemaVersion": "1.0",
        "generatedDate": "2026-12-30",
        "sources": manifest["sources"],
        "parseProblems": {"existing": existing_problems, "new": new_problems},
        "summary": {
            "datasetsUsed": manifest["summary"]["total_datasets"],
            "windowsAttackEvents": len(win_attack),
            "windowsBenignBaselineEvents": len(win_benign),
            "cloudtrailAttackEvents": len(ct_attack),
            "cloudtrailBenignBaselineEvents": len(ct_benign),
            "kevVerifiedPairsBefore": kev_matrix["verifiedPair"],
            "kevTotalInCatalog": kev_matrix["totalInKev"],
            "existingRulesEvaluated": len(existing_rows),
            "existingRulesWithRealTP": sum(1 for r in existing_rows if r["tp"] > 0),
            "newRealTelemetryRules": len(new_rows),
            "newRealTelemetryRulesPassing": sum(1 for r in new_rows if r["tp"] > 0),
            "totalRealTelemetryValidatedRules": len(validated_rules),
            "totalVerifiedDetectionPairsAfter": kev_matrix["verifiedPair"] + len(new_rows),
            "windowsValidatedRules": len(win_validated),
            "cloudtrailValidatedRules": len(ct_validated),
            "techniquesCoveredBefore": len(existing_techs),
            "techniquesCoveredAfter": len(all_techs),
            "techniquesList": all_techs,
            "pooledTP": total_tp,
            "pooledFN": total_fn,
            "pooledFP": total_fp,
            "pooledPrecision": pooled_prec,
            "pooledRecall": pooled_rec,
            "pooledF1": pooled_f1,
        },
        "notApplicableNote": (
            "14 CVE-specific KEV webserver/Linux Sigma rules (07-kev-hunting/detect/), "
            "2 Node-RED rules, 1 TLV parser rule, and 5 CloudTrail SIEM rules were not "
            "matched against these Windows Sysmon / AWS CloudTrail datasets because no "
            "matching CVE-2026 or Node-RED public captures exist in OTRF/Security-Datasets "
            "or splunk/attack_data."
        ),
        "rules": results,
    }
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Sigma rules on real public telemetry")
    parser.add_argument("--check", action="store_true", help="Fail if committed JSON differs")
    args = parser.parse_args()

    payload = run_evaluation()
    rendered = json.dumps(payload, indent=2) + "\n"

    if args.check:
        if not OUT_JSON.exists():
            print(f"MISSING: {OUT_JSON}", file=sys.stderr)
            return 1
        existing = OUT_JSON.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"DRIFT: {OUT_JSON} does not match live evaluation", file=sys.stderr)
            return 1
        print(f"OK: {OUT_JSON.relative_to(REPO)} matches live run ({payload['summary']['totalRealTelemetryValidatedRules']} rules validated, pooled F1={payload['summary']['pooledF1']})")
        return 0

    OUT_JSON.write_text(rendered, encoding="utf-8")
    s = payload["summary"]
    print(f"Wrote {OUT_JSON.relative_to(REPO)}")
    print(json.dumps(s, indent=2))
    print("\nPer-rule results:")
    for r in payload["rules"]:
        print(
            f"  [{r['rule_group']:18s}] {Path(r['rule_path']).stem:38s} | "
            f"TP={r['tp']:2d}/{r['target_events']:2d} FN={r['fn']:2d} FP={r['fp']:3d}/{r['benign_total']:4d} "
            f"F1={str(r['f1']):>6s} | tech={','.join(r['techniques'])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
