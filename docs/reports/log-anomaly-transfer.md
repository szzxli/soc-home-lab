# Method-Transfer Study: Sigma Evasion & Normalization on BGL Log Anomaly Detection

> **Framing note:** This is a self-contained **method-transfer study** inspired by our Sigma normalization defense loop (`docs/sigma-defense-evaluation.md`). It is **not** a reproduction of Peilin Li's submitted manuscript or a published neural-detector result.

## 1. Setup and Public Dataset

- **Dataset:** Public Loghub `BGL_2k.log` (BlueGene/L supercomputer logs; Oliner & Stearley, DSN 2007; curated by Zhu et al., Loghub, ISSRE 2023; https://github.com/logpai/loghub/blob/master/BGL/BGL_2k.log).
- **Split (seed 20261230):** 2000 total lines -> 1114 normal lines for unsupervised training (60%); 743 normal + 143 labeled anomalous lines for testing. Labels are never used during training, and log severity (`FATAL`/`INFO`) is excluded from features.
- **Detector:** Unsupervised Drain-style variable masking + TF-IDF (lowercase=False, min_df=2) cosine-distance & OOV novelty features + IsolationForest (n_estimators=200, contamination=0.03, random_state=20261230).
- **Confidence intervals:** 95% Wilson score interval (z = 1.96).

## 2. Clean Baseline Performance (Raw vs Normalized)

| Config | TP / Anom (Recall, 95% Wilson CI) | FP / Benign (FPR, 95% Wilson CI) | Precision | F1 |
|---|---:|---:|---:|---:|
| No defense (raw) | 143/143 (1.0000, [0.9738, 1.0000]) | 48/743 (0.0646, [0.0491, 0.0846]) | 0.7487 | 0.8563 |
| URL decode only | 143/143 (1.0000, [0.9738, 1.0000]) | 48/743 (0.0646, [0.0491, 0.0846]) | 0.7487 | 0.8563 |
| Case fold only | 143/143 (1.0000, [0.9738, 1.0000]) | 47/743 (0.0633, [0.0479, 0.0831]) | 0.7526 | 0.8589 |
| Path canonicalize only | 143/143 (1.0000, [0.9738, 1.0000]) | 48/743 (0.0646, [0.0491, 0.0846]) | 0.7487 | 0.8563 |
| Whitespace join only | 143/143 (1.0000, [0.9738, 1.0000]) | 45/743 (0.0606, [0.0456, 0.0801]) | 0.7606 | 0.8640 |
| All views (full normalized) | 143/143 (1.0000, [0.9738, 1.0000]) | 48/743 (0.0646, [0.0491, 0.0846]) | 0.7487 | 0.8563 |

## 3. Transferred Operators: Raw vs Full Normalized (Evasion ASR & Benign FP Flooding)

Each operator is applied to both the 143 test anomalies (measuring evasion ASR on originally detected anomalies) and the 743 test benign logs (measuring false-positive flooding / alert fatigue).

| Operator | Raw Anom ASR (95% CI) | Norm Anom ASR (95% CI) | Raw Benign FPR (95% CI) | Norm Benign FPR (95% CI) | Raw -> Norm Benign FP |
|---|---:|---:|---:|---:|---:|
| case_change | 0/143 (0.0000, [0.0000, 0.0262]) | 0/143 (0.0000, [0.0000, 0.0262]) | 743/743 (1.0000, [0.9949, 1.0000]) | 48/743 (0.0646, [0.0491, 0.0846]) | 743 -> 48 |
| encoding | 0/143 (0.0000, [0.0000, 0.0262]) | 0/143 (0.0000, [0.0000, 0.0262]) | 653/743 (0.8789, [0.8534, 0.9004]) | 48/743 (0.0646, [0.0491, 0.0846]) | 653 -> 48 |
| path_obfuscation | 0/11 (0.0000, [0.0000, 0.2588]) | 0/11 (0.0000, [0.0000, 0.2588]) | 51/743 (0.0686, [0.0526, 0.0891]) | 48/743 (0.0646, [0.0491, 0.0846]) | 51 -> 48 |
| field_splitting | 0/143 (0.0000, [0.0000, 0.0262]) | 0/143 (0.0000, [0.0000, 0.0262]) | 48/743 (0.0646, [0.0491, 0.0846]) | 48/743 (0.0646, [0.0491, 0.0846]) | 48 -> 48 |
| benign_padding | 111/143 (0.7762, [0.7012, 0.8368]) | 109/143 (0.7622, [0.6862, 0.8246]) | 3/743 (0.0040, [0.0014, 0.0118]) | 3/743 (0.0040, [0.0014, 0.0118]) | 3 -> 3 |

Note on `path_obfuscation`: only 51/743 test benign lines contain a `/` path. On that path-bearing subset alone, benign FPR drops from 18/51 (0.3529, [0.2363, 0.4901]) raw to 15/51 (0.2941, [0.1871, 0.4300]) normalized.

## 4. Per-View Normalization Ablation (Benign FPR Under Each Operator)

| Defense config | Clean FPR | case_change FPR | encoding FPR | path_obfuscation FPR (path subset) | field_splitting FPR | benign_padding Anom ASR |
|---|---:|---:|---:|---:|---:|---:|
| No defense (raw) | 0.0646 | 1.0000 | 0.8789 | 0.0686 (18/51) | 0.0646 | 111/143 (0.7762) |
| URL decode only | 0.0646 | 1.0000 | 0.0646 | 0.0686 (18/51) | 0.0646 | 111/143 (0.7762) |
| Case fold only | 0.0633 | 0.0633 | 0.9044 | 0.0673 (18/51) | 0.0633 | 109/143 (0.7622) |
| Path canonicalize only | 0.0646 | 1.0000 | 0.8789 | 0.0646 (15/51) | 0.0646 | 111/143 (0.7762) |
| Whitespace join only | 0.0606 | 1.0000 | 0.8762 | 0.0754 (26/51) | 0.0606 | 111/143 (0.7762) |
| All views (full normalized) | 0.0646 | 0.0646 | 0.0646 | 0.0646 (15/51) | 0.0646 | 109/143 (0.7622) |

## 5. Key Research Findings and Limitations

1. **Failure-mode inversion between signatures and anomaly detectors:** Syntactic mutations (`case_change`, `encoding`, `path_obfuscation`) that cause False Negatives (evasion) in static Sigma rules invert into **False Positive flooding (alert fatigue)** in an unsupervised anomaly detector, pushing raw benign FPR from 0.0646 up to 1.0000 (`case_change`) and 0.8789 (`encoding`).
2. **What transfers cleanly:** Applying the Sigma normalization layer before Drain masking eliminates the syntactic FP flood (`case_change`, `encoding`, and `path_obfuscation` return to baseline FPR) while preserving clean anomaly Recall.
3. **What does NOT transfer / open limitations:**
   - **Mimicry (`benign_padding`):** Appending frequent normal log phrases causes anomaly evasion even after syntactic normalization; defending against mimicry requires sequence/semantic modeling rather than string canonicalization.
   - **Free-text token splitting:** Aggressive space-removal used for structured URI fields in Sigma (`joinSplitTokens`) cannot be transferred verbatim to natural-language system logs without merging adjacent English words; only delimiter-adjacent and repeated-whitespace normalization is applied here.
   - **Scale and model class:** `BGL_2k.log` is a 2,000-line public sample evaluated line-by-line with an unsupervised IsolationForest baseline, not a full-scale multi-million-line session benchmark on neural detectors (DeepLog/LogBERT).

Reproduce: `python3 labs/log-anomaly-transfer/scripts/run_transfer_eval.py --check` or `make reproduce`.
