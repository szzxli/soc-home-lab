"""Tests for real public telemetry normalizer and Sigma validation suite."""

from __future__ import annotations

import json
import sys

import pytest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "02-python-ioc-analyzer"))

from real_telemetry_eval import OUT_JSON, run_evaluation
from sigma_engine import load_rules
from telemetry_normalizer import (
    normalize_otrf_event,
    parse_cloudtrail_json,
    parse_splunk_sysmon_xml,
)


def test_normalizer_otrf_event():
    raw = {
        "EventID": 1,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "SourceName": "Microsoft-Windows-Sysmon",
        "Hostname": "WORKSTATION5",
        "Image": r"C:\Windows\System32\mshta.exe",
        "CommandLine": "mshta vbscript:Execute(1)",
        "ParentImage": r"C:\Windows\System32\cmd.exe",
    }
    norm = normalize_otrf_event(
        raw,
        sample_id="otrf:test:L1",
        source_file="test.zip",
        source_commit="abc123",
        technique="T1218.005",
        label="attack",
    )
    assert norm is not None
    assert norm["EventID"] == 1
    assert norm["Image"].endswith("mshta.exe")
    assert norm["_source_repo"] == "OTRF/Security-Datasets"
    assert norm["_technique"] == "T1218.005"


def test_normalizer_splunk_xml(tmp_path):
    xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>HOST1</Computer></System>"
        "<EventData><Data Name='Image'>C:\\Windows\\System32\\Wbem\\WMIC.exe</Data>"
        "<Data Name='CommandLine'>wmic shadowcopy delete</Data></EventData></Event>"
    )
    f = tmp_path / "sysmon.log"
    f.write_text(xml, encoding="utf-8")
    recs = list(
        parse_splunk_sysmon_xml(
            f,
            source_file="test.log",
            source_commit="def456",
            technique="T1490",
            label="attack",
        )
    )
    assert len(recs) == 1
    assert recs[0]["EventID"] == 1
    assert "shadowcopy delete" in recs[0]["CommandLine"]


def test_normalizer_cloudtrail_json(tmp_path):
    f = tmp_path / "ct.json"
    f.write_text(json.dumps({"eventName": "DeleteDetector", "eventSource": "guardduty.amazonaws.com"}), encoding="utf-8")
    recs = parse_cloudtrail_json(
        f, source_file="ct.json", source_commit="def456", technique="T1562.008", label="attack"
    )
    assert len(recs) == 1
    assert recs[0]["eventName"] == "DeleteDetector"


def test_all_new_real_telemetry_rules_parse_cleanly():
    pytest.importorskip("sigma")
    rules_dir = REPO / "detections" / "real-telemetry-sigma"
    rules, problems = load_rules(str(rules_dir))
    assert problems == [], f"Sigma parse problems: {problems}"
    assert len(rules) == 24
    for r in rules:
        tags = [str(t).lower() for t in (r.tags or [])]
        assert any(t.startswith("attack.t") for t in tags), f"Rule missing ATT&CK tag: {r.title}"


def test_real_telemetry_validation_matches_committed_json():
    pytest.importorskip("sigma")
    assert OUT_JSON.exists(), "web/data/real-telemetry-validation.json missing"
    committed = json.loads(OUT_JSON.read_text(encoding="utf-8"))
    live = run_evaluation()
    assert committed == live, "Committed real-telemetry-validation.json drifted from live evaluation"
    s = live["summary"]
    assert s["datasetsUsed"] >= 27
    assert s["windowsBenignBaselineEvents"] == 1000
    assert s["newRealTelemetryRulesPassing"] == 24
    assert s["totalRealTelemetryValidatedRules"] == 27
    assert s["techniquesCoveredAfter"] >= 25
