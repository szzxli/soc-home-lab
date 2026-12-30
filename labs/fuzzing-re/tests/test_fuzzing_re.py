"""Regression and detection tests for labs/fuzzing-re."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

LAB_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = LAB_DIR / "src"
CORPUS_DIR = LAB_DIR / "corpus"
REPRO_DIR = LAB_DIR / "reproducers"
RESULTS_DIR = LAB_DIR / "results"
RE_DIR = LAB_DIR / "re"
SIGMA_PATH = LAB_DIR / "detections" / "tlv_parser_exploit_attempt.yml"


def _ensure_fixed_cli(tmp_path: Path) -> Path:
    """Compile the patched CLI binary with clang/gcc + ASan if available."""
    out_bin = tmp_path / "tlv_cli_fixed"
    cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
    assert cc is not None, "No C compiler available to build tlv_cli_fixed"
    cmd = [cc, "-Wall", "-Wextra", f"-I{SRC_DIR}", "-g", "-O1"]
    if "clang" in Path(cc).name:
        cmd.append("-fsanitize=address,undefined")
    cmd += [str(SRC_DIR / "tlv_parser.c"), str(SRC_DIR / "tlv_parse_cli.c"), "-o", str(out_bin)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"Compile failed: {res.stderr}"
    return out_bin


def _match_sigma_rule(rule: dict, event: dict) -> bool:
    det = rule["detection"]
    for sel_name in ("selection_parser_rejection", "selection_process_crash"):
        sel = det[sel_name]
        matched = True
        for k, expected in sel.items():
            val = event.get(k)
            if isinstance(expected, list):
                if val not in expected:
                    matched = False
                    break
            else:
                if val != expected:
                    matched = False
                    break
        if matched:
            return True
    return False


def test_benign_seeds_parse_cleanly(tmp_path):
    cli = _ensure_fixed_cli(tmp_path)
    seeds = sorted(CORPUS_DIR.glob("*.tlog"))
    assert len(seeds) >= 5
    for seed in seeds:
        res = subprocess.run([str(cli), str(seed)], capture_output=True, text=True)
        assert res.returncode == 0, f"Seed {seed.name} failed: {res.stdout} {res.stderr}"
        evt = json.loads(res.stdout.strip())
        assert evt["event_type"] == "parser_ok"
        assert evt["status_code"] == 0


@pytest.mark.parametrize(
    "repro_name,expected_code,expected_reason",
    [
        ("repro_cwe122_hostname_heap_overflow.tlog", -5, "hostname_overflow_attempt"),
        ("repro_cwe125_kv_oob_read.tlog", -6, "kv_oob_length"),
        ("repro_cwe190_tag_int_overflow.tlog", -7, "tag_count_overflow"),
    ],
)
def test_reproducers_rejected_without_crash(tmp_path, repro_name, expected_code, expected_reason):
    cli = _ensure_fixed_cli(tmp_path)
    repro = REPRO_DIR / repro_name
    assert repro.exists(), f"Missing reproducer {repro}"
    res = subprocess.run([str(cli), str(repro)], capture_output=True, text=True)
    assert res.returncode == 1, f"Expected clean error exit 1, got {res.returncode}: {res.stderr}"
    assert "ERROR: AddressSanitizer" not in res.stderr
    assert "runtime error:" not in res.stderr
    evt = json.loads(res.stdout.strip())
    assert evt["event_type"] == "parser_error"
    assert evt["status_code"] == expected_code
    assert evt["reason"] == expected_reason


def test_sigma_detection_rule_tp_and_zero_fp(tmp_path):
    rule = yaml.safe_load(SIGMA_PATH.read_text(encoding="utf-8"))
    assert rule["title"]
    assert rule["detection"]["condition"] == "selection_parser_rejection or selection_process_crash"

    cli = _ensure_fixed_cli(tmp_path)
    # True positives: all 3 crash reproducers produce alertable parser_error telemetry
    for repro in sorted(REPRO_DIR.glob("repro_*.tlog")):
        res = subprocess.run([str(cli), str(repro)], capture_output=True, text=True)
        evt = json.loads(res.stdout.strip())
        assert _match_sigma_rule(rule, evt), f"Sigma rule missed {repro.name}: {evt}"

    # True positive: unpatched process crash signal telemetry
    crash_evt = {"service": "tlv_log_parser", "event_type": "process_crash", "signal": "SIGSEGV"}
    assert _match_sigma_rule(rule, crash_evt)

    # Zero false positives: all benign seeds and benign truncated/bad_magic errors must not fire
    for seed in sorted(CORPUS_DIR.glob("*.tlog")):
        res = subprocess.run([str(cli), str(seed)], capture_output=True, text=True)
        evt = json.loads(res.stdout.strip())
        assert not _match_sigma_rule(rule, evt), f"False positive on {seed.name}: {evt}"

    benign_err = {"service": "tlv_log_parser", "event_type": "parser_error", "reason": "bad_magic"}
    assert not _match_sigma_rule(rule, benign_err)


def test_re_and_campaign_artifacts_present():
    summary = json.loads((RESULTS_DIR / "campaign_results.json").read_text(encoding="utf-8"))
    assert summary["vulnerable_campaign"]["unique_bugs_discovered"] == 3
    assert summary["patched_campaign"]["crashes"] == 0
    assert (RE_DIR / "ghidra_decompiled.c").exists()
    funcs = json.loads((RE_DIR / "ghidra_functions.json").read_text(encoding="utf-8"))
    assert len(funcs) >= 5
