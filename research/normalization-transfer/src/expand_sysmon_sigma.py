#!/usr/bin/env python3
"""Expand Sysmon corpus further from OTRF/Security-Datasets (handling Sysmon EID 1/10/13
and Security EID 4688 mapped to standard Sigma fields) and pull BLIND-selected SigmaHQ
community rules (strictly by ATT&CK technique metadata, never by test-set matching)."""
import io, json, random, re, subprocess, urllib.request, zipfile
from collections import Counter
from pathlib import Path
import yaml

REPO = Path("/workspace/paper-audit-clone")
OUT = Path("/workspace/paper-v3-work/data/sysmon")
RULES_OUT = Path("/workspace/paper-v3-work/data/sigmahq_blind")
OUT.mkdir(parents=True, exist_ok=True)
RULES_OUT.mkdir(parents=True, exist_ok=True)

cur_pos = [json.loads(l) for l in (OUT / "sysmon_attacks.jsonl").open() if l.strip()]
cur_neg = [json.loads(l) for l in (OUT / "sysmon_benign.jsonl").open() if l.strip()]
used_files = {x.get("_source_file","") for x in cur_pos} | {x.get("_source_file","") for x in cur_neg}

otrf_sha = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
tree = json.loads(subprocess.check_output(
    ["gh", "api", f"repos/OTRF/Security-Datasets/git/trees/{otrf_sha}?recursive=1"]
).decode())["tree"]
zips = [t["path"] for t in tree if t["path"].startswith("datasets/atomic/windows/") and t["path"].endswith(".zip") and t["path"] not in used_files]

rng = random.Random(20261231)
rng.shuffle(zips)
chosen = zips[:75]

ATTACK_HINT = re.compile(
    r"(?:powershell|pwsh|cmd\.exe|rundll32|regsvr32|mshta|schtasks|wmic|certutil|bitsadmin|"
    r"vssadmin|bcdedit|wbadmin|whoami|nltest|net\.exe|net1\.exe|reg\.exe|sc\.exe|"
    r"cscript|wscript|msiexec|installutil|mimikatz|rubeus|bloodhound|sharp|empire|covenant|"
    r"psexec|procdump|lsass|sam\\|ntds|encodedcommand|-enc\b|downloadstring|iex\b|invoke-|"
    r"bypass|hidden|wevtutil|icacls|takeown|taskkill|netsh|at\.exe|odbcconf|forfiles|pcalua|mavinject|cmstp)",
    re.I
)
BENIGN_PROC = re.compile(
    r"(?:svchost\.exe|searchindexer\.exe|backgroundtaskhost\.exe|runtimebroker\.exe|"
    r"taskhostw\.exe|tiworker\.exe|trustedinstaller\.exe|wuauclt\.exe|compattelrunner\.exe|"
    r"conhost\.exe|dllhost\.exe|audiodg\.exe|spoolsv\.exe|msmpeng\.exe|msiexec\.exe)$",
    re.I
)

# Infer ATT&CK technique ID from OTRF filename when available, else tactic
TACTIC_TECH = {
    "execution": "T1059", "persistence": "T1547", "defense_evasion": "T1218",
    "credential_access": "T1003", "discovery": "T1087", "lateral_movement": "T1021",
    "privilege_escalation": "T1548", "collection": "T1005", "command_and_control": "T1105",
    "exfiltration": "T1041", "impact": "T1490",
}

seen_pos = {(x.get("EventID"), (x.get("CommandLine") or "").strip().lower(), (x.get("TargetObject") or "").strip().lower()) for x in cur_pos}
seen_neg = {(x.get("EventID"), (x.get("CommandLine") or "").strip().lower(), (x.get("Image") or "").strip().lower()) for x in cur_neg}

new_pos, new_neg = [], []
for zpath in chosen:
    url = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{otrf_sha}/{zpath}"
    tactic = zpath.split("/")[3] if len(zpath.split("/")) > 3 else "other"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "soc-home-lab-research"})
        with urllib.request.urlopen(req, timeout=18) as resp:
            data = resp.read()
        zf = zipfile.ZipFile(io.BytesIO(data))
        p_cnt = n_cnt = 0
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            with zf.open(name) as jf:
                for raw in jf:
                    try:
                        rec = json.loads(raw.decode("utf8", errors="replace"))
                    except Exception:
                        continue
                    eid = rec.get("EventID")
                    if eid == 4688 and rec.get("CommandLine"):
                        # Map Security 4688 to process_creation schema cleanly
                        rec["Image"] = rec.get("NewProcessName") or rec.get("Image") or ""
                        rec["ParentImage"] = rec.get("ParentProcessName") or rec.get("ParentImage") or ""
                        rec["EventID"] = 1
                        rec["_orig_event_id"] = 4688
                        eid = 1
                    if eid not in (1, 10, 13):
                        continue
                    cmd = rec.get("CommandLine") or ""
                    img = rec.get("Image") or ""
                    tgt = rec.get("TargetObject") or ""
                    if eid == 1 and not cmd:
                        continue
                    text_check = f"{cmd} {img} {tgt}"
                    if eid == 1 and ATTACK_HINT.search(text_check) and not BENIGN_PROC.search(img):
                        sig = (eid, cmd.strip().lower(), tgt.strip().lower())
                        if sig not in seen_pos and p_cnt < 6:
                            seen_pos.add(sig)
                            rec["_source_repo"] = "OTRF/Security-Datasets"
                            rec["_source_commit"] = otrf_sha
                            rec["_source_file"] = zpath
                            rec["_tactic"] = tactic
                            rec["_technique"] = rec.get("_technique") or TACTIC_TECH.get(tactic, "T1059")
                            rec["_label"] = 1
                            new_pos.append(rec)
                            p_cnt += 1
                    elif not ATTACK_HINT.search(text_check):
                        sig = (eid, cmd.strip().lower(), img.strip().lower())
                        if sig not in seen_neg and n_cnt < 80:
                            seen_neg.add(sig)
                            rec["_source_repo"] = "OTRF/Security-Datasets"
                            rec["_source_commit"] = otrf_sha
                            rec["_source_file"] = zpath
                            rec["_label"] = 0
                            new_neg.append(rec)
                            n_cnt += 1
    except Exception:
        pass

all_pos = cur_pos + new_pos
rng.shuffle(new_neg)
all_neg = cur_neg + new_neg[:1800]
tech_counts = Counter(x.get("_technique") or TACTIC_TECH.get(x.get("_tactic",""), "T1059") for x in all_pos)
print(f"Final expanded Sysmon: {len(all_pos)} attacks (+{len(new_pos)}), {len(all_neg)} benign (+{min(1800,len(new_neg))})")
print(f"ATT&CK techniques ({len(tech_counts)}):", tech_counts.most_common(15))

with (OUT / "sysmon_attacks.jsonl").open("w", encoding="utf8") as f:
    for r in all_pos: f.write(json.dumps(r, ensure_ascii=False) + "\n")
with (OUT / "sysmon_benign.jsonl").open("w", encoding="utf8") as f:
    for r in all_neg: f.write(json.dumps(r, ensure_ascii=False) + "\n")

# BLIND selection of SigmaHQ community rules (no test-set matching!)
# Criteria fixed a priori: pinned commit a75d8c6, rules/windows/process_creation/*.yml,
# deterministic sample of 60 rules with status in {stable, test} and level in {high, critical}
# whose ATT&CK tags overlap our corpus techniques (or parent techniques).
sigma_sha = "a75d8c60219e454740c88a104b2526ad94bb03ba"
stree = json.loads(subprocess.check_output(
    ["gh", "api", f"repos/SigmaHQ/sigma/git/trees/{sigma_sha}?recursive=1"]
).decode())["tree"]
pc_rules = sorted(t["path"] for t in stree if t["path"].startswith("rules/windows/process_creation/") and t["path"].endswith(".yml"))

corpus_tech_tags = set()
for t in tech_counts:
    corpus_tech_tags.add("attack." + t.lower())
    corpus_tech_tags.add("attack." + t.split(".")[0].lower())

# Deterministically inspect 140 candidate process_creation rules by filename hash (blind to test set!)
rng2 = random.Random(20261231)
cands = list(pc_rules)
rng2.shuffle(cands)
kept = []
for rpath in cands[:160]:
    if len(kept) >= 60:
        break
    url = f"https://raw.githubusercontent.com/SigmaHQ/sigma/{sigma_sha}/{rpath}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "soc-home-lab-research"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            txt = resp.read().decode("utf8", errors="replace")
        doc = yaml.safe_load(txt)
        if not isinstance(doc, dict): continue
        if doc.get("level") not in ("high", "critical"): continue
        if doc.get("status") not in ("stable", "test"): continue
        tags = {str(x).lower() for x in (doc.get("tags") or [])}
        if not (tags & corpus_tech_tags): continue
        fname = Path(rpath).name
        (RULES_OUT / fname).write_text(txt, encoding="utf8")
        kept.append(rpath)
    except Exception:
        pass

print(f"Blind-selected SigmaHQ community rules: {len(kept)} rules saved to {RULES_OUT}")
(RULES_OUT / "blind_manifest.json").write_text(json.dumps({
    "repo": "SigmaHQ/sigma",
    "commit": sigma_sha,
    "license": "Detection Rule License 1.1",
    "selection_criterion": "Blind metadata-only selection: rules/windows/process_creation/*.yml, level in {high, critical}, status in {stable, test}, ATT&CK tag overlapping corpus techniques; zero inspection of test-set matches.",
    "rules": kept,
}, indent=2))
