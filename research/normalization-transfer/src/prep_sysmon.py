#!/usr/bin/env python3
"""Expand Windows Sysmon corpus from pinned OTRF/Security-Datasets (MIT, d9d40ef)
and select SigmaHQ community rules BLIND to test-set matches (pinned a75d8c6, DRL 1.1)."""
import io, json, random, re, subprocess, urllib.request, zipfile
from collections import Counter
from pathlib import Path

REPO = Path("/workspace/paper-audit-clone")
OUT = Path("/workspace/paper-v3-work/data/sysmon")
OUT.mkdir(parents=True, exist_ok=True)

# Load existing 62 attack events + 1,000 benign events
orig_pos = [json.loads(l) for l in (REPO / "data/real-telemetry/windows_attack_slices.jsonl").open() if l.strip()]
orig_neg = [json.loads(l) for l in (REPO / "data/real-telemetry/windows_benign_baseline.jsonl").open() if l.strip()]
print(f"Original Sysmon: {len(orig_pos)} attacks, {len(orig_neg)} benign")

# Query OTRF tree for atomic Windows datasets
otrf_sha = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
tree_json = subprocess.check_output(
    ["gh", "api", f"repos/OTRF/Security-Datasets/git/trees/{otrf_sha}?recursive=1"]
).decode()
tree = json.loads(tree_json)["tree"]
zips = [t["path"] for t in tree if t["path"].startswith("datasets/atomic/windows/") and t["path"].endswith(".zip")]
print(f"Available OTRF atomic Windows zips: {len(zips)}")

# Pick up to 45 diverse OTRF atomic Windows zips across tactics (execution, persistence, defense_evasion,
# credential_access, discovery, lateral_movement, privilege_escalation, collection, command_and_control)
existing_files = {x.get("_source_file","") for x in orig_pos}
rng = random.Random(20261231)
by_tactic = {}
for z in zips:
    parts = z.split("/")
    tactic = parts[3] if len(parts) > 3 else "other"
    if z not in existing_files:
        by_tactic.setdefault(tactic, []).append(z)

chosen = []
for tac in sorted(by_tactic):
    cands = sorted(by_tactic[tac])
    rng.shuffle(cands)
    chosen.extend(cands[:6])
chosen = chosen[:42]
print(f"Downloading {len(chosen)} additional OTRF datasets across {len(by_tactic)} tactics...")

# Suspicious attack-indicator patterns ONLY to separate the injected atomic attack command
# from OS background noise (svchost/WmiPrvSE/SearchIndexer) inside each atomic lab capture.
# NOTE: These are NOT Sigma rules; they identify the ground-truth red-team tool execution
# recorded in each OTRF atomic test (e.g. powershell, cmd, rundll32, regsvr32, mshta, schtasks,
# wmic, certutil, bitsadmin, net, whoami, nltest, reg, sc, vssadmin, bcdedit, mimikatz, empire,
# covenant, bloodhound, sharp*, rubeus, psexec, cscript, wscript, msiexec, installutil, icacls, takeown).
ATTACK_HINT = re.compile(
    r"(?:powershell|pwsh|cmd\.exe|rundll32|regsvr32|mshta|schtasks|wmic|certutil|bitsadmin|"
    r"vssadmin|bcdedit|wbadmin|whoami|nltest|net\.exe|net1\.exe|reg\.exe|sc\.exe|"
    r"cscript|wscript|msiexec|installutil|mimikatz|rubeus|bloodhound|sharp|empire|covenant|"
    r"psexec|procdump|lsass|sam\\|ntds|encodedcommand|-enc\b|downloadstring|iex\b|invoke-|bypass|hidden)",
    re.I
)
BENIGN_PROC = re.compile(
    r"(?:svchost\.exe|searchindexer\.exe|backgroundtaskhost\.exe|runtimebroker\.exe|"
    r"taskhostw\.exe|tiworker\.exe|trustedinstaller\.exe|wuauclt\.exe|compattelrunner\.exe|"
    r"conhost\.exe|dllhost\.exe|audiodg\.exe|spoolsv\.exe|msmpeng\.exe)$",
    re.I
)

# Map OTRF tactic folder to representative ATT&CK tactic label when technique isn't in filename
new_pos = []
new_neg = []
seen_cmd_pos = { (x.get("EventID"), (x.get("CommandLine") or "").strip().lower(), (x.get("TargetObject") or "").strip().lower()) for x in orig_pos }
seen_cmd_neg = { (x.get("EventID"), (x.get("CommandLine") or "").strip().lower(), (x.get("Image") or "").strip().lower()) for x in orig_neg }

for zpath in chosen:
    url = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{otrf_sha}/{zpath}"
    tactic = zpath.split("/")[3]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "soc-home-lab-research"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = resp.read()
        zf = zipfile.ZipFile(io.BytesIO(data))
        pos_from_zip = 0
        neg_from_zip = 0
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
                    if eid not in (1, 10, 13):
                        continue
                    # Normalize Sysmon field names
                    cmd = rec.get("CommandLine") or ""
                    img = rec.get("Image") or ""
                    tgt = rec.get("TargetObject") or ""
                    if eid == 1 and not cmd:
                        continue
                    text_check = f"{cmd} {img} {tgt}"
                    if eid == 1 and ATTACK_HINT.search(text_check) and not BENIGN_PROC.search(img):
                        sig = (eid, cmd.strip().lower(), tgt.strip().lower())
                        if sig not in seen_cmd_pos and pos_from_zip < 8:
                            seen_cmd_pos.add(sig)
                            rec["_source_repo"] = "OTRF/Security-Datasets"
                            rec["_source_commit"] = otrf_sha
                            rec["_source_file"] = zpath
                            rec["_tactic"] = tactic
                            rec["_label"] = 1
                            new_pos.append(rec)
                            pos_from_zip += 1
                    elif not ATTACK_HINT.search(text_check):
                        sig = (eid, cmd.strip().lower(), img.strip().lower())
                        if sig not in seen_cmd_neg and neg_from_zip < 80:
                            seen_cmd_neg.add(sig)
                            rec["_source_repo"] = "OTRF/Security-Datasets"
                            rec["_source_commit"] = otrf_sha
                            rec["_source_file"] = zpath
                            rec["_label"] = 0
                            new_neg.append(rec)
                            neg_from_zip += 1
    except Exception as e:
        print(f"  skip {zpath}: {e}")

all_pos = orig_pos + new_pos
# Cap benign at 3,500 total (1,000 original + 2,500 new deterministic sample)
rng.shuffle(new_neg)
all_neg = orig_neg + new_neg[:2500]
print(f"Expanded Sysmon: {len(all_pos)} attacks (+{len(new_pos)}), {len(all_neg)} benign (+{min(2500, len(new_neg))})")

with (OUT / "sysmon_attacks.jsonl").open("w", encoding="utf8") as f:
    for r in all_pos: f.write(json.dumps(r, ensure_ascii=False) + "\n")
with (OUT / "sysmon_benign.jsonl").open("w", encoding="utf8") as f:
    for r in all_neg: f.write(json.dumps(r, ensure_ascii=False) + "\n")
