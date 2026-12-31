# Independent Rigor Audit — Normalization-Transfer Paper (v2, commit 761fb17)

Audited artifacts:
- Paper: `/workspace/paper-normalization-transfer/paper.tex` (7 pages, IEEEtran conference), `refs.bib`, `citation-check.md`
- Code: fresh clone of `github.com/szzxli/soc-home-lab` at `761fb17`, `research/normalization-transfer/`

---

## Summary of Findings by Severity

- **Critical:** 7
- **Major:** 7
- **Minor:** 4

---

## Critical Findings

### C1. Clean-environment reproduction fails out of the box (2 hard failures)
- **Evidence:** Running `pip install -r requirements-v2.txt` in a fresh Python 3.13 venv fails with `ERROR: No matching distribution found for torch==2.16.0+cpu` because `requirements-v2.txt` omits `--extra-index-url https://download.pytorch.org/whl/cpu`. Next, running `./reproduce.sh` fails immediately on line 5 with `reproduce.sh: line 5: PYTHON: unbound variable` due to `set -euo pipefail` combined with unguarded `"$PYTHON"` instead of `"${PYTHON:-}"`.
- **Reproducibility after workaround:** Once both bugs are worked around (`--extra-index-url` and `PYTHON=python3`), all 16 unit tests pass and `diff -u` against committed `results/v2_metrics.csv` yields 0 differing lines across all 10,830 rows (150s on 8 cores). `paper.tex` matches repo `paper/paper.tex` byte-for-byte.
- **Fix:** Add `--extra-index-url https://download.pytorch.org/whl/cpu` (or standard CPU-compatible torch pin) in requirements, guard `PYTHON="${PYTHON:-python3}"` in `reproduce.sh`, and verify a zero-workaround clean-venv run.

### C2. Strawman / unfaithful baselines (DeepLog LSTM and Xu et al. PCA)
- **Evidence:**
  1. `LSTMDetector` (`src/v2_detectors.py:39-99`) cites Du et al. (DeepLog, CCS 2017) but does NOT parse log templates/keys (Drain) and does NOT use DeepLog's architecture or training regime. It operates on raw whitespace-split words with a 16-dim embedding, 24 hidden units, 1,500-word vocab, and 6 epochs. On clean Sysmon it achieves **0.000 recall**; on clean HDFS it achieves only **0.287 recall** (published DeepLog on HDFS achieves >0.90 F1).
  2. `PCA` (`src/v2_detectors.py:130-143`) cites Xu et al. (SOSP 2009) but computes `err + 0.5*oov` on TF-IDF word vectors via TruncatedSVD. When encoding perturbation makes all tokens out-of-vocabulary, `X` becomes the zero vector, `err = 0`, and `score = 0.5`, which falls *below* the 95th-percentile threshold on Sysmon and BGL — causing both recall and FPR to drop to **0.000**. The paper reports this as a substantive detector behavior ("PCA instead loses anomaly recall") when it is actually a mathematical artifact of the custom `err + 0.5*oov` formula on zero TF-IDF rows!
- **Fix:** Implement faithful **Drain** log-key parsing + proper **DeepLog** (template-sequence LSTM, 2 layers, 64 hidden units, validation-tuned top-$g$ and window size) and **LogAnomaly**-style (template-count + sequential/semantic) baselines, plus faithful **Xu et al. PCA** on session/window template-count vectors (with separate explicit analysis of raw-token vs. template-parsed pipelines, so we measure how Drain itself breaks under syntactic obfuscation!).

### C3. Unrealistic / non-executable Windows perturbations
- **Evidence:** `src/v2_transforms.py` applies percent-encoding (`%XX`) and Cyrillic homoglyphs directly to Windows Sysmon `CommandLine`, `Image`, `ParentImage`, etc. In Windows `cmd.exe` and PowerShell, `%2e` is NOT percent-decoded (it is an environment variable delimiter), and Cyrillic homoglyphs in `Image` paths do not execute `C:\Windows\System32\powershell.exe`. Furthermore, mutating OS-recorded fields like `Image` and `ParentImage` assumes kernel/collector tampering rather than attacker command-line control.
- **Fix:** Ground Windows evasion families in real **Invoke-Obfuscation** / **Invoke-DOSfuscation** techniques that preserve Windows execution semantics on `CommandLine` (and separate `CommandLine`-only realistic attacker control from multi-field stress tests):
  1. `cmd.exe` caret insertion (`p^o^w^e^r^s^h^e^l^l`) and empty-quote insertion (`p""o""w""e""r""s""h""e""l""l`)
  2. Case randomization + switch/dash variation (`-enc` / `/eNc` / `-EncodedCommand`)
  3. Windows path canonicalization evasions (`C:\Windows\System32\.\..\System32\cmd.exe`, redundant backslashes/forward slashes)
  4. PowerShell tick/backtick insertion (`i`e`x`), whitespace/tab padding, and Base64 `-EncodedCommand` / string concatenation (`'po'+'wer'+'shell'`)
  5. Keep percent-encoding and Unicode NFKC/homoglyphs explicitly scoped to URL/argument/web-log contexts (or clearly labeled as collector/URL-argument stress tests), and explicitly state execution-semantics preservation per family.

### C4. Severe circularity in the "selective change flag" mitigation
- **Evidence:** `surprise_delta()` (`src/run_v2.py:134-142`) hardcodes regexes that directly mirror `obfuscation_only()` (`src/v2_transforms.py:135-156`), including `\s[/\\]tmp[/\\]` (matching `/tmp/../tmp` injected by `obfuscation_only`), `TRANS` from `v2_transforms`, and `\w(?:""|'')\w`. Unsurprisingly, this achieves 1.000 recall on the synthetic obfuscation-only set.
- **Fix:** Replace the hardcoded regex flag with a principled, general **edit-distance / token-change-ratio** or **structural-change feature** (e.g., normalized Levenshtein distance or per-step canonicalization delta calibrated on held-out benign validation data, tested against *unseen* obfuscation-only types as well) and report honest ROC/PR trade-offs rather than a circular 1.000.

### C5. Data scale too small for a main-track conference paper
- **Evidence:** Sysmon has only **62 attacks** (and 1,000 benign events); BGL uses the **2,000-line** toy sample (`BGL_2k.log`, 143 anomalies); HDFS uses only **1,350 sampled blocks** from `HDFS_100k`. With $n=62$ attacks, Wilson CIs span $\pm 0.12$–$0.20$.
- **Fix:** Scale to:
  1. **Full Loghub HDFS v1** (or largest CPU-feasible standard block-level split from the full 575,061-block dataset — e.g., 50,000–100,000 blocks with chronological/standard train-val-test split and official `anomaly_label.csv`).
  2. **Large Loghub BGL split** (e.g., 100,000–500,000 lines from full `BGL.log` with chronological fixed-window sessionization, not 2,000 lines).
  3. **Expanded Windows Sysmon corpus** from OTRF Security-Datasets and Splunk `attack_data` covering substantially more attack events and ATT&CK techniques, with event-level and technique-level breakdown.

### C6. Selection leakage in SigmaCommunity rules
- **Evidence:** `paper.tex` admits: *"Community rules were selected partly by their matches on the same clean attacks, which biases their absolute recall upward."* Selecting rules based on test-set matches leaks test labels into the detector definition.
- **Fix:** Select SigmaHQ community rules **blind to test-set matches** (e.g., by ATT&CK technique tag or Windows process-creation/registry logsource category from a pinned SigmaHQ commit, before evaluating on the test corpus), and report both overall and matched-technique recall honestly.

### C7. BGL/HDFS security relevance not properly justified
- **Evidence:** Applying Windows/URL syntactic perturbations (percent-encoding, quotes, Unicode homoglyphs) to supercomputer hardware logs (BGL) and Hadoop DataNode logs (HDFS) without explaining a realistic threat model (e.g., log injection / untrusted client-controlled filenames, paths, or user fields in distributed storage/cluster logs) invites immediate desk-reject or strong-reject from security PC reviewers.
- **Fix:** Frame BGL and HDFS explicitly as **controlled cross-domain generalizability benchmarks** testing how standard log-AD pipelines (Drain + DeepLog/LogAnomaly/PCA/IF) react to syntactic drift and untrusted-field injection in system logs, AND restrict/document realistic injection vectors (e.g., client-supplied HDFS file paths/block metadata vs. full-line stress test) while anchoring the realistic security threat model in Windows Sysmon + Sigma.

---

## Major Findings

### M1. Bootstrap resample count too small ($B=300$) and train/test threshold leakage check
- **Evidence:** `aggregate()` uses `nboot=300`, which gives noisy 2.5th/97.5th percentile tails. Also, AD thresholds are set on the *training* set (`np.quantile(scores(train), 0.95)`) rather than a held-out **validation** split; for overfit models (e.g., LSTM), training-set 95th percentile underestimates benign test scores and distorts clean FPR.
- **Fix:** Use a proper **train / validation / test** split for benign data (tune hyperparameters and set operating thresholds on validation; evaluate on test), use **$B \ge 1,000$** stratified bootstrap resamples (over sessions/blocks for HDFS/BGL and events for Sysmon), and include threshold sensitivity curves (ROC-AUC / PR-AUC + threshold sweep).

### M2. No runtime / throughput overhead measurement
- **Evidence:** A SOC ingestion normalizer sits on the hot path of every log event, yet the paper never measures events/sec throughput or per-event latency overhead of normalization vs. detection.
- **Fix:** Benchmark single-core and multi-core normalization throughput (events/sec, $\mu$s/event) across all three datasets and break down cost per normalization step.

### M3. Missing perturbation-budget curves and per-technique / per-detector error analysis
- **Evidence:** Only two budgets ($b \in \{0.25, 1.0\}$) are tested, and no concrete case studies of events that fail or succeed are shown.
- **Fix:** Sweep perturbation budgets $b \in \{0.0, 0.1, 0.25, 0.5, 0.75, 1.0\}$, add per-ATT&CK-technique breakdown, concrete event case studies (raw vs. perturbed vs. normalized + Drain template + Sigma/AD outputs), and publication-quality figures (budget curves, ablation heatmap, CI forest/comparison plots, threshold sensitivity).

### M4. Outdated arXiv preprints and inaccurate BibTeX types in `refs.bib`
- **Evidence:**
  - `boucher2022bad` cites 2021 arXiv preprint instead of **IEEE S&P 2022** (`10.1109/SP46214.2022.9833641`).
  - `arp2022dos` cites 2020 arXiv preprint instead of **USENIX Security 2022**.
  - `oliner2007supercomputers` and `guo2021logbert` use `@article` instead of `@inproceedings`.
- **Fix:** Update all entries to published conference proceedings with verified DOIs and correct BibTeX types.

### M5. Inaccurate citation claim for `christodorescu2005norm`
- **Evidence:** `paper.tex` cites Christodorescu et al. (IEEE S&P 2005) as *"used semantic transformations to detect obfuscated malware"*, implying text/syntactic normalization. That paper actually performs instruction-level semantic template matching via def-use chains on x86 binaries.
- **Fix:** Accurately describe Christodorescu et al. (2005) as binary semantic template matching, and add the foundational **Handley, Paxson, and Kreibich (USENIX Security 2001)** traffic-normalization paper and **Ptacek & Newsham (1998)** IDS evasion paper, plus **Bohannon (2018) Invoke-DOSfuscation**, **Meng et al. (IJCAI 2019) LogAnomaly**, and **Le & Zhang (ASE 2021) NeuralLog**.

### M6. Incomplete novel-claim / related-work positioning
- **Evidence:** Related work is only 2 short paragraphs. It does not systematically compare against AMIDES (Uetz et al., USENIX Security 2024), Invoke-Deobfuscation (Chai et al., DSN 2022), Drain/LogRobust/LogAnomaly/LogBERT, or network traffic normalization (Handley et al. 2001). Our 2023–2026 literature search found no prior paper measuring the simultaneous dual failure (Sigma FN + unsupervised log-AD FP flooding) under the same syntactic perturbations, so the novelty claim holds when properly scoped, but needs a structured comparison table.
- **Fix:** Write a full, rigorous Related Work section with a comparison table contrasting prior work across detection paradigm, evasion level, dual-failure measurement, and normalization side-effect analysis.

### M7. Paper length, structure, and prose style
- **Evidence:** At 7 pages, the paper lacks depth for a main-track venue (no concrete case studies, minimal error analysis, no deployment guidance, no threshold/budget curves, and some templated summary phrasing).
- **Fix:** Expand to a full main-track paper targeting **DIMVA 2027 Cycle 2** (Springer LNCS, up to 18 pages main body, deadline Feb 18, 2027) or **IEEE two-column** (wait — let's verify LNCS vs IEEEtran availability and pick the strongest fit), with full substance and a dedicated paragraph-by-paragraph de-AI editing pass.

---

## Minor Findings

### m1. TruncatedSVD RuntimeWarning in unit tests
- **Evidence:** `pytest` emits `RuntimeWarning: invalid value encountered in divide` in `sklearn/decomposition/_truncated_svd.py:271`.
- **Fix:** Guard zero-variance matrices cleanly.

### m2. `BGL_2k.log` line count discrepancy in `wc -l`
- **Evidence:** `wc -l` reports 1,999 lines (missing trailing newline on line 2,000), while Python reads 2,000 records (1,857 normal + 143 anomalous). Not a bug in counts, but worth noting cleanly.

### m3. Multiple-comparisons note is brief
- **Evidence:** Hundreds of CIs are reported without noting family-wise error / Holm-Bonferroni adjustment for headline pairwise claims.
- **Fix:** Report paired bootstrap differences (or McNemar / Wilcoxon tests with Holm-Bonferroni correction) for the headline raw-vs-normalized comparisons.

### m4. Hardware/environment reproducibility metadata
- **Evidence:** `v2_results.json` does not record Python/PyTorch/sklearn versions or CPU model.
- **Fix:** Log exact environment metadata in the results JSON.
