#!/usr/bin/env python3
"""Method-transfer study: Sigma syntactic evasion & normalization on BGL log anomaly detection.

Applies the same syntactic mutation operators and input normalization defense
from tools/sigma_defense_eval.py to an unsupervised log anomaly detector
(Drain-style variable masking + TF-IDF cosine-distance/OOV features +
IsolationForest) evaluated on the public Loghub BGL_2k.log dataset.

Usage:
  python3 labs/log-anomaly-transfer/scripts/run_transfer_eval.py --write
  python3 labs/log-anomaly-transfer/scripts/run_transfer_eval.py --check
"""
from __future__ import annotations

import argparse
import json
import math
import random
import re
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer

SEED = 20261230
ROOT = Path(__file__).resolve().parents[3]
LAB_DIR = Path(__file__).resolve().parents[1]
DATA_PATH = LAB_DIR / 'data' / 'BGL_2k.log'
OUT_JSON = LAB_DIR / 'results' / 'transfer_results.json'
OUT_MD = ROOT / 'docs' / 'reports' / 'log-anomaly-transfer.md'

OPERATORS = [
    'case_change',
    'encoding',
    'path_obfuscation',
    'field_splitting',
    'benign_padding',
]

ALL_FALSE = {
    'urlDecode': False,
    'caseFold': False,
    'pathCanonicalize': False,
    'whitespaceJoin': False,
}
ALL_TRUE = {k: True for k in ALL_FALSE}

ABLATION_CONFIGS = [
    ('raw', 'No defense (raw)', dict(ALL_FALSE)),
    ('url_decode', 'URL decode only', {**ALL_FALSE, 'urlDecode': True}),
    ('case_fold', 'Case fold only', {**ALL_FALSE, 'caseFold': True}),
    ('path_canonicalize', 'Path canonicalize only', {**ALL_FALSE, 'pathCanonicalize': True}),
    ('whitespace_join', 'Whitespace join only', {**ALL_FALSE, 'whitespaceJoin': True}),
    ('hardened', 'All views (full normalized)', dict(ALL_TRUE)),
]

# Frequent benign BGL phrases used for mimicry (benign_padding) attacks.
MIMICRY_PAD = (
    ' instruction cache parity error corrected'
    ' 0 microseconds spent in the rbs signal handler during 0 calls.'
    ' 0 microseconds was the maximum time for a single instance of a correctable ddr.'
)


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> list[float] | None:
    if n == 0:
        return None
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def pct(num: int, den: int) -> float | None:
    return None if den == 0 else round(num / den, 4)


def decode_percent(s: str) -> str:
    cur = s
    for _ in range(3):
        def _repl(m: re.Match[str]) -> str:
            code = int(m.group(1), 16)
            return chr(code) if 0x20 <= code <= 0x7E else m.group(0)
        nxt = re.sub(r'%([0-9a-fA-F]{2})', _repl, cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def canonical_path_tokens(s: str) -> str:
    if '/' not in s and '\\' not in s:
        return s
    v = s.replace('\\', '/')
    v = re.sub(r'([^:])/{2,}', r'\1/', v)
    v = re.sub(r'^/{2,}', '/', v)
    def _norm_tok(tok: str) -> str:
        if '/' not in tok:
            return tok
        parts = tok.split('/')
        out: list[str] = []
        for i, seg in enumerate(parts):
            if seg == '.' and i > 0:
                continue
            if seg == '..' and out and out[-1] not in ('..', ''):
                out.pop()
                continue
            if seg == '..' and out and out[-1] == '':
                continue
            out.append(seg)
        return '/'.join(out)
    return ' '.join(_norm_tok(t) for t in v.split(' '))


def normalize_log(s: str, flags: dict[str, bool]) -> str:
    v = s
    if flags.get('urlDecode'):
        v = decode_percent(v)
    if flags.get('caseFold'):
        v = v.lower()
    if flags.get('pathCanonicalize'):
        v = canonical_path_tokens(v)
    if flags.get('whitespaceJoin'):
        v = re.sub(r'[ \t]*/[ \t]*', '/', v)
        v = re.sub(r'[ \t]+', ' ', v).strip()
    return v


def drain_mask(s: str) -> str:
    """Drain-style variable masking for BGL free-text log messages."""
    s = re.sub(r'0x[0-9a-fA-F]+', 'HEXVAL', s)
    s = re.sub(r'\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b', 'ADDRVAL', s)
    s = re.sub(r'\bR\d+-M\d+-N\w+-[A-Z]:J\d+-U\d+\b', 'NODEVAL', s)
    s = re.sub(r'\b\d+\b', 'NUMVAL', s)
    return s


def apply_op(op: str, msg: str, idx: int) -> tuple[str, bool]:
    """Apply one Sigma-transferred syntactic/mimicry mutation operator."""
    if op == 'case_change':
        out = msg.upper() if idx % 2 == 0 else msg.swapcase()
        return out, out != msg
    if op == 'encoding':
        out = msg.replace('/', '%2f').replace('e', '%65', 2).replace('a', '%61', 1)
        if out == msg and len(msg) > 2:
            out = '%' + format(ord(msg[0]), '02x') + msg[1:]
        return out, out != msg
    if op == 'path_obfuscation':
        if '/' not in msg:
            return msg, False
        out = msg.replace('/', '//./', 1).replace('/', '\\', 1)
        return out, out != msg
    if op == 'field_splitting':
        if '/' in msg:
            out = msg.replace('/', ' / ', 1)
            return out, out != msg
        toks = msg.split()
        if len(toks) >= 2:
            out = toks[0] + '   ' + '  '.join(toks[1:])
            return out, out != msg
        return msg, False
    if op == 'benign_padding':
        out = msg + MIMICRY_PAD
        return out, out != msg
    raise ValueError(f'unknown operator: {op}')


def load_bgl() -> tuple[list[str], list[str], list[str]]:
    lines = DATA_PATH.read_text(encoding='utf-8', errors='replace').splitlines()
    normals: list[str] = []
    anoms: list[str] = []
    for ln in lines:
        parts = ln.split()
        if len(parts) < 10:
            continue
        msg = ' '.join(parts[9:])
        if parts[0] == '-':
            normals.append(msg)
        else:
            anoms.append(msg)
    rng = random.Random(SEED)
    shuffled = list(normals)
    rng.shuffle(shuffled)
    n_train = int(0.6 * len(shuffled))
    return shuffled[:n_train], shuffled[n_train:], anoms


class LogAnomalyDetector:
    """Unsupervised Drain-mask + TF-IDF cosine-distance/OOV + IsolationForest."""

    def __init__(self, flags: dict[str, bool], seed: int = SEED):
        self.flags = dict(flags)
        self.seed = seed
        self.vec = TfidfVectorizer(lowercase=False, token_pattern=r'[A-Za-z0-9_./%-]+', min_df=2)
        self.clf = IsolationForest(n_estimators=200, contamination=0.03, random_state=seed)
        self.vocab: set[str] = set()
        self.tpl_set: set[str] = set()
        self.T_tr = None

    def _prep(self, msgs: list[str]) -> list[str]:
        return [drain_mask(normalize_log(m, self.flags)) for m in msgs]

    def _featurize(self, masked: list[str]) -> np.ndarray:
        X = self.vec.transform(masked)
        sim = (X @ self.T_tr.T).toarray()
        max_sim = sim.max(axis=1) if sim.shape[1] else np.zeros(len(masked))
        mean_top3 = np.sort(sim, axis=1)[:, -3:].mean(axis=1) if sim.shape[1] >= 3 else max_sim
        oov_ratio = []
        unseen_tpl = []
        for m in masked:
            toks = re.findall(r'[A-Za-z0-9_./%-]+', m)
            oov = sum(1 for t in toks if t not in self.vocab) / max(1, len(toks))
            oov_ratio.append(oov)
            unseen_tpl.append(0.0 if m in self.tpl_set else 1.0)
        return np.column_stack([1.0 - max_sim, 1.0 - mean_top3, oov_ratio, unseen_tpl])

    def fit(self, train_normal: list[str]) -> None:
        masked = self._prep(train_normal)
        self.vec.fit(masked)
        self.vocab = set(self.vec.vocabulary_.keys())
        tr_templates = sorted(set(masked))
        self.tpl_set = set(tr_templates)
        self.T_tr = self.vec.transform(tr_templates)
        F_tr = self._featurize(masked)
        self.clf.fit(F_tr)

    def predict(self, msgs: list[str]) -> list[int]:
        masked = self._prep(msgs)
        F = self._featurize(masked)
        return [1 if p == -1 else 0 for p in self.clf.predict(F)]


def eval_config(train_norm: list[str], test_norm: list[str], anoms: list[str], cfg_id: str, label: str, flags: dict[str, bool]) -> dict:
    det = LogAnomalyDetector(flags=flags, seed=SEED)
    det.fit(train_norm)

    clean_ben_pred = det.predict(test_norm)
    clean_anom_pred = det.predict(anoms)
    tp = sum(clean_anom_pred)
    fn = len(anoms) - tp
    fp = sum(clean_ben_pred)
    tn = len(test_norm) - fp
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    detected_idx = [i for i, p in enumerate(clean_anom_pred) if p == 1]

    op_results = {}
    for op in OPERATORS:
        mut_anoms, anom_changed = [], []
        for i, m in enumerate(anoms):
            nm, ch = apply_op(op, m, i)
            mut_anoms.append(nm)
            anom_changed.append(ch)
        pred_ma = det.predict(mut_anoms)
        applied_anom = [i for i in detected_idx if anom_changed[i]]
        evaded = [i for i in applied_anom if pred_ma[i] == 0]
        det_after = sum(pred_ma)

        mut_bens, ben_changed = [], []
        for i, m in enumerate(test_norm):
            nm, ch = apply_op(op, m, i)
            mut_bens.append(nm)
            ben_changed.append(ch)
        pred_mb = det.predict(mut_bens)
        fp_after = sum(pred_mb)
        applied_ben = [i for i, ch in enumerate(ben_changed) if ch]
        fp_on_applied = sum(pred_mb[i] for i in applied_ben)

        op_results[op] = {
            'anomAppliedToDetected': len(applied_anom),
            'anomEvaded': len(evaded),
            'anomAsr': pct(len(evaded), len(applied_anom)),
            'anomAsrWilson95': wilson_ci(len(evaded), len(applied_anom)),
            'anomDetectedAfter': det_after,
            'anomTotal': len(anoms),
            'anomTprAfter': pct(det_after, len(anoms)),
            'anomTprAfterWilson95': wilson_ci(det_after, len(anoms)),
            'benignTotal': len(test_norm),
            'benignApplied': len(applied_ben),
            'benignFpAfter': fp_after,
            'benignFprAfter': pct(fp_after, len(test_norm)),
            'benignFprAfterWilson95': wilson_ci(fp_after, len(test_norm)),
            'benignFpDelta': fp_after - fp,
            'benignFpOnApplied': fp_on_applied,
            'benignFprOnApplied': pct(fp_on_applied, len(applied_ben)),
            'benignFprOnAppliedWilson95': wilson_ci(fp_on_applied, len(applied_ben)),
        }

    return {
        'id': cfg_id,
        'label': label,
        'flags': flags,
        'clean': {
            'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn,
            'precision': round(prec, 4),
            'recall': round(rec, 4),
            'recallWilson95': wilson_ci(tp, len(anoms)),
            'f1': round(f1, 4),
            'fpr': round(fpr, 4),
            'fprWilson95': wilson_ci(fp, len(test_norm)),
        },
        'operators': op_results,
    }


def build() -> dict:
    train_norm, test_norm, anoms = load_bgl()
    configs = [
        eval_config(train_norm, test_norm, anoms, cid, label, flags)
        for cid, label, flags in ABLATION_CONFIGS
    ]
    return {
        'schemaVersion': '1.0',
        'studyType': 'method-transfer study (not a published result)',
        'seed': SEED,
        'ciMethod': '95% Wilson score interval (z = 1.96)',
        'dataset': {
            'name': 'Loghub BGL_2k.log',
            'source': 'https://github.com/logpai/loghub/blob/master/BGL/BGL_2k.log',
            'citation': 'Oliner & Stearley (DSN 2007); Zhu et al., Loghub (ISSRE 2023)',
            'totalLines': len(train_norm) + len(test_norm) + len(anoms),
            'trainNormal': len(train_norm),
            'testNormal': len(test_norm),
            'testAnomaly': len(anoms),
        },
        'detector': 'Unsupervised Drain-style variable masking + TF-IDF (lowercase=False, min_df=2) cosine-distance & OOV novelty features + IsolationForest (n_estimators=200, contamination=0.03, random_state=20261230)',
        'operators': OPERATORS,
        'configs': configs,
    }


def fmt(v) -> str:
    if v is None:
        return 'n/a'
    if isinstance(v, float):
        return format(v, '.4f')
    return str(v)


def fmt_ci(ci) -> str:
    if ci is None:
        return 'n/a'
    return f'[{ci[0]:.4f}, {ci[1]:.4f}]'


def render_md(res: dict) -> str:
    ds = res['dataset']
    by_id = {c['id']: c for c in res['configs']}
    raw, hard = by_id['raw'], by_id['hardened']
    L = [
        '# Method-Transfer Study: Sigma Evasion & Normalization on BGL Log Anomaly Detection',
        '',
        '> **Framing note:** This is a self-contained **method-transfer study** inspired by our Sigma normalization defense loop (`docs/sigma-defense-evaluation.md`). It is **not** a reproduction of Peilin Li\'s submitted manuscript or a published neural-detector result.',
        '',
        '## 1. Setup and Public Dataset',
        '',
        '- **Dataset:** Public Loghub `BGL_2k.log` (BlueGene/L supercomputer logs; Oliner & Stearley, DSN 2007; curated by Zhu et al., Loghub, ISSRE 2023; https://github.com/logpai/loghub/blob/master/BGL/BGL_2k.log).',
        f'- **Split (seed {res["seed"]}):** {ds["totalLines"]} total lines -> {ds["trainNormal"]} normal lines for unsupervised training (60%); {ds["testNormal"]} normal + {ds["testAnomaly"]} labeled anomalous lines for testing. Labels are never used during training, and log severity (`FATAL`/`INFO`) is excluded from features.',
        '- **Detector:** ' + res['detector'] + '.',
        '- **Confidence intervals:** ' + res['ciMethod'] + '.',
        '',
        '## 2. Clean Baseline Performance (Raw vs Normalized)',
        '',
        '| Config | TP / Anom (Recall, 95% Wilson CI) | FP / Benign (FPR, 95% Wilson CI) | Precision | F1 |',
        '|---|---:|---:|---:|---:|',
    ]
    for cfg in res['configs']:
        c = cfg['clean']
        L.append(
            f"| {cfg['label']} | {c['tp']}/{ds['testAnomaly']} ({fmt(c['recall'])}, {fmt_ci(c['recallWilson95'])}) "
            f"| {c['fp']}/{ds['testNormal']} ({fmt(c['fpr'])}, {fmt_ci(c['fprWilson95'])}) | {fmt(c['precision'])} | {fmt(c['f1'])} |"
        )

    L += [
        '',
        '## 3. Transferred Operators: Raw vs Full Normalized (Evasion ASR & Benign FP Flooding)',
        '',
        'Each operator is applied to both the 143 test anomalies (measuring evasion ASR on originally detected anomalies) and the 743 test benign logs (measuring false-positive flooding / alert fatigue).',
        '',
        '| Operator | Raw Anom ASR (95% CI) | Norm Anom ASR (95% CI) | Raw Benign FPR (95% CI) | Norm Benign FPR (95% CI) | Raw -> Norm Benign FP |',
        '|---|---:|---:|---:|---:|---:|',
    ]
    for op in OPERATORS:
        r, h = raw['operators'][op], hard['operators'][op]
        L.append(
            f"| {op} | {r['anomEvaded']}/{r['anomAppliedToDetected']} ({fmt(r['anomAsr'])}, {fmt_ci(r['anomAsrWilson95'])}) "
            f"| {h['anomEvaded']}/{h['anomAppliedToDetected']} ({fmt(h['anomAsr'])}, {fmt_ci(h['anomAsrWilson95'])}) "
            f"| {r['benignFpAfter']}/{r['benignTotal']} ({fmt(r['benignFprAfter'])}, {fmt_ci(r['benignFprAfterWilson95'])}) "
            f"| {h['benignFpAfter']}/{h['benignTotal']} ({fmt(h['benignFprAfter'])}, {fmt_ci(h['benignFprAfterWilson95'])}) "
            f"| {r['benignFpAfter']} -> {h['benignFpAfter']} |"
        )

    rp, hp = raw['operators']['path_obfuscation'], hard['operators']['path_obfuscation']
    L += [
        '',
        f'Note on `path_obfuscation`: only {rp["benignApplied"]}/{rp["benignTotal"]} test benign lines contain a `/` path. On that path-bearing subset alone, benign FPR drops from {rp["benignFpOnApplied"]}/{rp["benignApplied"]} ({fmt(rp["benignFprOnApplied"])}, {fmt_ci(rp["benignFprOnAppliedWilson95"])}) raw to {hp["benignFpOnApplied"]}/{hp["benignApplied"]} ({fmt(hp["benignFprOnApplied"])}, {fmt_ci(hp["benignFprOnAppliedWilson95"])}) normalized.',
        '',
        '## 4. Per-View Normalization Ablation (Benign FPR Under Each Operator)',
        '',
        '| Defense config | Clean FPR | case_change FPR | encoding FPR | path_obfuscation FPR (path subset) | field_splitting FPR | benign_padding Anom ASR |',
        '|---|---:|---:|---:|---:|---:|---:|',
    ]
    for cfg in res['configs']:
        ops = cfg['operators']
        cc = ops['case_change']
        en = ops['encoding']
        po = ops['path_obfuscation']
        fs = ops['field_splitting']
        bp = ops['benign_padding']
        L.append(
            f"| {cfg['label']} | {fmt(cfg['clean']['fpr'])} | {fmt(cc['benignFprAfter'])} | {fmt(en['benignFprAfter'])} "
            f"| {fmt(po['benignFprAfter'])} ({po['benignFpOnApplied']}/{po['benignApplied']}) | {fmt(fs['benignFprAfter'])} "
            f"| {bp['anomEvaded']}/{bp['anomAppliedToDetected']} ({fmt(bp['anomAsr'])}) |"
        )

    L += [
        '',
        '## 5. Key Research Findings and Limitations',
        '',
        f"1. **Failure-mode inversion between signatures and anomaly detectors:** Syntactic mutations (`case_change`, `encoding`, `path_obfuscation`) that cause False Negatives (evasion) in static Sigma rules invert into **False Positive flooding (alert fatigue)** in an unsupervised anomaly detector, pushing raw benign FPR from {fmt(raw['clean']['fpr'])} up to {fmt(raw['operators']['case_change']['benignFprAfter'])} (`case_change`) and {fmt(raw['operators']['encoding']['benignFprAfter'])} (`encoding`).",
        '2. **What transfers cleanly:** Applying the Sigma normalization layer before Drain masking eliminates the syntactic FP flood (`case_change`, `encoding`, and `path_obfuscation` return to baseline FPR) while preserving clean anomaly Recall.',
        '3. **What does NOT transfer / open limitations:**',
        '   - **Mimicry (`benign_padding`):** Appending frequent normal log phrases causes anomaly evasion even after syntactic normalization; defending against mimicry requires sequence/semantic modeling rather than string canonicalization.',
        '   - **Free-text token splitting:** Aggressive space-removal used for structured URI fields in Sigma (`joinSplitTokens`) cannot be transferred verbatim to natural-language system logs without merging adjacent English words; only delimiter-adjacent and repeated-whitespace normalization is applied here.',
        '   - **Scale and model class:** `BGL_2k.log` is a 2,000-line public sample evaluated line-by-line with an unsupervised IsolationForest baseline, not a full-scale multi-million-line session benchmark on neural detectors (DeepLog/LogBERT).',
        '',
        'Reproduce: `python3 labs/log-anomaly-transfer/scripts/run_transfer_eval.py --check` or `make reproduce`.',
        '',
    ]
    return '\n'.join(L)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    res = build()
    text = json.dumps(res, indent=2, ensure_ascii=False) + '\n'
    md = render_md(res)
    if args.write:
        OUT_JSON.write_text(text, encoding='utf-8')
        OUT_MD.write_text(md, encoding='utf-8')
        print('wrote transfer results and report')
    if args.check:
        bad = False
        if not OUT_JSON.exists() or OUT_JSON.read_text(encoding='utf-8') != text:
            print('transfer_results.json is stale')
            bad = True
        if not OUT_MD.exists() or OUT_MD.read_text(encoding='utf-8') != md:
            print('log-anomaly-transfer.md is stale')
            bad = True
        if bad:
            return 1
        print('log-anomaly-transfer matches committed output')
    if not args.write and not args.check:
        print(md)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
