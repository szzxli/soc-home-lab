from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB_DIR / 'scripts'))
import run_transfer_eval as te  # noqa: E402


def test_bgl_dataset_counts():
    train_norm, test_norm, anoms = te.load_bgl()
    assert len(train_norm) + len(test_norm) + len(anoms) == 2000
    assert len(train_norm) + len(test_norm) == 1857
    assert len(anoms) == 143


def test_normalization_steps():
    assert te.normalize_log('DATA %2fTLB', {'urlDecode': True, 'caseFold': True}) == 'data /tlb'
    assert te.normalize_log('/bgl//./foo\\bar', {'pathCanonicalize': True}) == '/bgl/foo/bar'
    assert te.normalize_log('a /  b   c', {'whitespaceJoin': True}) == 'a/b c'


def test_wilson_ci_bounds():
    lo, hi = te.wilson_ci(0, 143)
    assert 0.0 == lo < hi < 0.05
    lo2, hi2 = te.wilson_ci(143, 143)
    assert 0.95 < lo2 < hi2 == 1.0


def test_transfer_results_committed_and_directional():
    proc = subprocess.run(
        [sys.executable, str(LAB_DIR / 'scripts' / 'run_transfer_eval.py'), '--check'],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads((LAB_DIR / 'results' / 'transfer_results.json').read_text(encoding='utf-8'))
    by_id = {c['id']: c for c in data['configs']}
    raw, hard = by_id['raw'], by_id['hardened']
    # Clean recall stays high; syntactic FP floods drop sharply after normalization.
    assert hard['clean']['recall'] >= 0.95
    assert raw['operators']['case_change']['benignFprAfter'] > 0.90
    assert hard['operators']['case_change']['benignFprAfter'] < 0.10
    assert raw['operators']['encoding']['benignFprAfter'] > 0.80
    assert hard['operators']['encoding']['benignFprAfter'] < 0.10
    # Mimicry (benign_padding) remains an open vulnerability (honest limitation).
    assert hard['operators']['benign_padding']['anomAsr'] > 0.50
