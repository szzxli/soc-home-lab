# Normalization Transfer: Cross-Paradigm Syntactic Evasion & False-Positive Flooding

Reproducible controlled experiment and IEEEtran workshop short-paper draft studying how syntactic obfuscations affect Sigma signature detection and unsupervised log anomaly detection (IsolationForest, PCA, LogCluster-style clustering, and a small LSTM).

## Public Benchmarks
- **Benchmark A (Windows Sysmon + Sigma):** 62 verbatim attack events + 1,000 verbatim benign events from [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT, commit `d9d40ef`) and [splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0, commit `5950536`), evaluated against 22 default Windows Sigma YAML rules in `detections/real-telemetry-sigma/`.
- **Benchmark B (Loghub BGL):** `BGL_2k.log` (1,857 normal, 143 anomalous) from [logpai/loghub](https://github.com/logpai/loghub) (Oliner & Stearley, DSN 2007; Zhu et al., ISSRE 2023).
- **Benchmark C (Loghub HDFS v1):** 1,200 normal and 150 anomalous labeled blocks sampled from the first 100,000 structured lines distributed by [logpai/loglizer](https://github.com/logpai/loglizer), commit `ac67f9727acb660687a77b9c8042553aaa185cd3`. File hashes are in `data/sources.json`.

Loghub BGL and HDFS are freely available for research or academic work with attribution, not under an MIT license. See `data/LICENSE_LOGHUB.txt`.
Unmodified community rules in `community_rules/` and `obfuscation_rules/` come from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), commit `a75d8c60219e454740c88a104b2526ad94bb03ba`, under the Detection Rule License 1.1.

## One-Command Reproduction
```bash
cd research/normalization-transfer
python3 -m pip install -r requirements-v2.txt --extra-index-url https://download.pytorch.org/whl/cpu
./reproduce.sh
```
Runs unit tests, executes the revised 10-seed evaluation (about 150 seconds on eight CPU cores), and regenerates `results/v2_results.json`, `results/v2_metrics.csv`, and `paper/paper.tex`. All experiments use CPU only. The CSV contains 95% bootstrap intervals and cross-seed standard deviations for every metric, plus Wilson intervals for proportions on seed 101.

`./reproduce_legacy.sh` runs the original two-dataset experiment with `requirements.txt`; its results remain in `results/experiment_results.json`. In CI without PyTorch, the revised detector test checks the three classical anomaly detectors only.

## Paper Source
See `paper/paper.tex` (generated from `paper/paper_v2_template.tex` by `src/build_v2_paper.py`), `paper/refs.bib`, `paper/citation-check.md` (registry check of all 33 entries with `paper/check_refs.py`; see that file for the correction of earlier verification claims), and `paper/paper.pdf`. After editing the template, run `python3 src/build_v2_paper.py`, then run `tectonic paper.tex` in `paper/`.

## v4 corrections
See [V4_CORRECTIONS.md](V4_CORRECTIONS.md) for the attribution controls and applicable-event denominators.

## Verification logs

Fresh unit-test logs, GitHub Actions logs for PRs #152–#157, and environment and dataset hashes are in [logs/tests](logs/tests/), [logs/ci](logs/ci/CI_INDEX.md), and [logs/environment](logs/environment/). An index of the complete review package is in [logs/README_PACKAGE.md](logs/README_PACKAGE.md); paths in that index refer to the extracted package.
