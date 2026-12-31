#!/usr/bin/env python3
"""Harvest >= 100,000 REAL verbatim benign Windows events across ~20 diverse OTRF captures
(capped at 8,000 events/capture so no single host dominates). Zero synthetic mixing."""
import io, json, re, subprocess, time, urllib.request, zipfile
from pathlib import Path

OUT = Path("/workspace/paper-v3-work/data/sysmon_100k_benign")
OUT.mkdir(parents=True, exist_ok=True)
OTRF_SHA = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"

t0 = time.time()
tree = json.loads(subprocess.check_output(
    ["gh", "api", f"repos/OTRF/Security-Datasets/git/trees/{OTRF_SHA}?recursive=1"]
).decode())["tree"]
zips = sorted(
    [(t.get("size", 0), t["path"]) for t in tree if "windows" in t["path"].lower() and t["path"].endswith(".zip")],
    reverse=True,
)
ATTACK_EXCLUDE = re.compile(
    r"(?:mimikatz|rubeus|bloodhound|sharp|empire|covenant|psexec|procdump|cobalt|"
    r"encodedcommand|-enc\b|downloadstring|invoke-|iex\b|vssadmin|bcdedit|wbadmin|"
    r"wevtutil|mshta|regsvr32|installutil|bitsadmin|certutil|atomic|whoami|nltest|"
    r"schtasks|rundll32|wmic|cmstp|odbcconf|mavinject|pcalua|forfiles)",
    re.I
)

TARGET = 110000
PER_CAP = 8000
all_path = OUT / "otrf_real_benign_100k.jsonl"
pc_path = OUT / "otrf_real_benign_sysmon_1_10_13.jsonl"
manifest = {"source": "OTRF/Security-Datasets", "commit": OTRF_SHA, "license": "MIT", "per_capture_cap": PER_CAP, "archives": []}
total_all = total_pc = 0

with all_path.open("w", encoding="utf8") as fall, pc_path.open("w", encoding="utf8") as fpc:
    for size, zpath in zips:
        if total_all >= TARGET:
            break
        url = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{OTRF_SHA}/{zpath}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "soc-home-lab-research"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                data = resp.read()
            zf = zipfile.ZipFile(io.BytesIO(data))
            c_all = c_pc = 0
            for name in zf.namelist():
                if not name.endswith(".json"): continue
                with zf.open(name) as jf:
                    for raw in jf:
                        if c_all >= PER_CAP or total_all >= TARGET: break
                        try:
                            rec = json.loads(raw.decode("utf8", errors="replace"))
                        except Exception:
                            continue
                        eid = rec.get("EventID")
                        if eid is None: continue
                        cmd = rec.get("CommandLine") or ""
                        img = rec.get("Image") or rec.get("NewProcessName") or ""
                        tgt = rec.get("TargetObject") or ""
                        if ATTACK_EXCLUDE.search(f"{cmd} {img} {tgt}"): continue
                        slim = {
                            "EventID": 1 if eid == 4688 else eid, "_orig_eid": eid,
                            "Channel": rec.get("Channel", ""), "Image": img, "CommandLine": cmd,
                            "ParentImage": rec.get("ParentImage") or rec.get("ParentProcessName") or "",
                            "TargetObject": tgt, "TargetImage": rec.get("TargetImage") or "",
                            "Details": rec.get("Details") or "", "OriginalFileName": rec.get("OriginalFileName") or "",
                        }
                        line_out = json.dumps(slim, ensure_ascii=False) + "\n"
                        fall.write(line_out); total_all += 1; c_all += 1
                        if slim["EventID"] in (1, 10, 13) and (cmd or img or tgt):
                            fpc.write(line_out); total_pc += 1; c_pc += 1
            if c_all > 0:
                manifest["archives"].append({"path": zpath, "benign_all": c_all, "benign_sysmon_1_10_13": c_pc})
        except Exception:
            pass

manifest["total_real_benign_all"] = total_all
manifest["total_real_benign_sysmon_1_10_13"] = total_pc
manifest["num_captures"] = len(manifest["archives"])
manifest["elapsed_seconds"] = round(time.time() - t0, 1)
(OUT / "manifest.json").write_text(json.dumps(manifest, indent=2))
print(f"Task D diverse harvest DONE in {manifest['elapsed_seconds']}s: {total_all} real benign events ({total_pc} Sysmon EID 1/10/13) across {len(manifest['archives'])} captures", flush=True)
