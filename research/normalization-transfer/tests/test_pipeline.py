"""Unit and integration tests for the normalization-transfer experiment pipeline."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.detectors import BigramLMDetector, IsolationForestDetector, PCADetector, SigmaDetector
from src.normalizer import ALL_VIEWS, NO_VIEWS, drain_mask_bgl, normalize_sysmon_record, normalize_text
from src.perturbations import ALL_OPERATORS, perturb_sysmon_record, perturb_text


def test_normalizer_restores_in_design_syntactic_perturbations():
    s = "ciod: failed to read message prefix on /bgl/apps/run.elf"
    for op in ["case_change", "encoding", "path_obfuscation", "whitespace_split"]:
        pert, applied = perturb_text(s, op, budget=1.0, seed=7, domain="bgl")
        assert applied
        assert normalize_text(pert, ALL_VIEWS, path_sep="/") == normalize_text(s, ALL_VIEWS, path_sep="/")


def test_heldout_caret_quote_not_stripped_by_normalizer():
    s = "C:\\Windows\\System32\\powershell.exe -ExecutionPolicy Unrestricted"
    pert, applied = perturb_text(s, "heldout_caret_quote", budget=1.0, seed=3, domain="sysmon")
    assert applied
    assert "^" in pert or '""' in pert
    norm_pert = normalize_text(pert, ALL_VIEWS, path_sep="\\")
    norm_clean = normalize_text(s, ALL_VIEWS, path_sep="\\")
    # Normalizer must NOT erase the held-out caret/quote tokens
    assert norm_pert != norm_clean


def test_negative_control_is_noop():
    s = "generating core.1234"
    pert, applied = perturb_text(s, "neg_control_noop", budget=1.0, seed=1, domain="bgl")
    assert not applied
    assert pert == s


def test_sysmon_path_canonicalization_preserves_windows_backslash():
    rec = {"Image": "C:\\Windows\\System32/./powershell.exe", "CommandLine": "powershell.exe  -w   hidden"}
    norm = normalize_sysmon_record(rec, ALL_VIEWS)
    assert norm["Image"] == "c:\\windows\\system32\\powershell.exe"
    assert norm["CommandLine"] == "powershell.exe -w hidden"


def test_unsupervised_detectors_fit_and_predict():
    normals = [f"generating core.{i} on node R00-M0-N0-C:J01-U01" for i in range(40)]
    anoms = ["kernel panic fatal machine check exception uncorrectable"] * 5
    for det in [
        IsolationForestDetector(drain_mask_bgl, seed=1),
        PCADetector(drain_mask_bgl, n_components=4, seed=1),
        BigramLMDetector(drain_mask_bgl),
    ]:
        det.fit(normals)
        pa = det.predict(anoms)
        pn = det.predict(normals[:10])
        assert pa.shape == (5,)
        assert pn.shape == (10,)
        assert set(pa.tolist()).issubset({0, 1})


def test_sigma_detector_loads_windows_rules():
    repo_root = ROOT.parents[1]
    sigma = SigmaDetector(repo_root / "detections" / "real-telemetry-sigma", prefix="win_")
    assert len(sigma.rules) >= 20
