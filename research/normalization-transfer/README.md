# Normalization Transfer: Cross-Paradigm Syntactic Evasion & False-Positive Flooding

Reproducible controlled experiment and IEEEtran workshop short-paper draft studying how syntactic obfuscations transfer between signature detection (Sigma) and unsupervised log anomaly detection (IsolationForest, PCA, BigramLM).

## Public Benchmarks
- **Benchmark A (Windows Sysmon + Sigma):** 62 verbatim attack events + 1,000 verbatim benign events from [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT, commit `d9d40ef`) and [splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0, commit `5950536`), evaluated against 22 Windows Sigma YAML rules in `detections/real-telemetry-sigma/`.
- **Benchmark B (Loghub BGL):** `BGL_2k.log` (1,857 normal, 143 anomalous) from [logpai/loghub](https://github.com/logpai/loghub) (MIT; Oliner & Stearley, DSN 2007; Zhu et al., ISSRE 2023).

## One-Command Reproduction
```bash
cd research/normalization-transfer
./reproduce.sh
```
Runs unit tests (`tests/test_pipeline.py`), executes the 10-seed evaluation, perturbation-budget sweep, per-view ablation, held-out caret/quote family, mimicry, and negative controls on CPU (~90s), and writes `results/experiment_results.json` and `figures/*.pdf`.

## Paper Source
See `paper/paper.tex`, `paper/refs.bib`, `paper/citation-check.md` (22/22 verified references), and `paper/paper.pdf`. Build with `tectonic paper.tex`.
