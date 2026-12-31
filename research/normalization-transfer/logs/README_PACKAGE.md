# Normalization-transfer study: complete v4 package

This package contains all 52 files of `final-submission-v4.zip`, unchanged and at their original paths, plus test logs, CI logs, environment records, dataset hashes, and the earlier study code and results.

The added repository files come from https://github.com/szzxli/soc-home-lab at commit `ad0b27bd887ecd07f2c4b5e67bae55fcef4db347` (merge of PR #157). Below, `S` stands for `repository/research/normalization-transfer/`.

## Folders

| Path | Contents |
|---|---|
| `paper_v4/` | Current v4 paper (PDF and LaTeX), bibliography, and four figures. Compilation log: `logs/tectonic_v4.log`. |
| `V4_CORRECTIONS.md` | Description of the final v4 corrections and the commands to rebuild them. |
| `code/` | v4 experiment, correction, table, figure, and paper-building scripts, as delivered originally. |
| `results/` | v4 results, CSV and Excel summaries, prediction arrays, and `v3_results.json`, which supplies the locked baseline. |
| `tables_v4/` | Standalone LaTeX versions of the ten v4 tables. File-name numbers do not always match the numbers printed in the paper; use the mapping below. |
| `data/` | Manifest of the 110,000 real OTRF background events, plus the 36-rule and 77-rule blind SigmaHQ selections. |
| `logs/run_v4_*.log`, `logs/tectonic_v4.log` | Original v4 experiment logs and LaTeX compilation log. |
| `logs/run_v3_all_domains.log`, `logs/run_v3_sysmon_10seed.log` | Original v3 run logs. The second log retains the multiprocessing traceback from its first start attempt, followed by the successful rerun. |
| `logs/environment_and_hashes.log` | Original v3 environment and dataset-hash record. |
| `logs/tests/` | Fresh run on 2026-12-31 in a new clone and clean virtual environment. Each line has a Pacific Time timestamp. |
| `logs/ci/` | GitHub Actions logs for PRs #152–#157 and their merge commits. Start with `logs/ci/CI_INDEX.md`; study-specific test counts are at the end and in `logs/ci/CI_TEST_COUNTS.csv`. |
| `logs/environment/` | `pip_freeze.txt`, `system_info.txt` (Python, OS, CPU, memory), SHA-256 hashes, and source commits. |
| `repository/` | Full tracked study at ad0b27b, preserving the repository layout. Also includes default Sigma rules (`repository/detections/real-telemetry-sigma/`), the Windows telemetry data and manifest, the shared `02-python-ioc-analyzer/sigma_engine.py`, the historical BGL 2k sample, and CI workflow definitions. |
| `S/src/`, `S/tests/` | All code and five test files, including v3: `src/run_v3.py`, `src/v3_detectors.py`, `src/v3_drain.py`, `src/v3_transforms.py`, `tests/test_v3.py`. |
| `S/results/` | v3 summaries (`summary.csv`, `summary.xlsx`, `summary.md`, `case_studies.json`, `v3_results.json`), historical v1/v2 results, and v4 results. |
| `S/figures/`, `S/paper/` | Historical v3 figures, paper-related documents, rigor audit, and citation check. `S/paper/` itself contains the current v4 paper. |
| `S/requirements.txt`, `S/requirements-v2.txt` | Dependencies for the original and current pipelines. Use `requirements-v2.txt` for v3/v4. |
| `S/reproduce.sh`, `S/reproduce_legacy.sh` | Existing one-command scripts. They run the study tests and then the **v2** or **v1** experiment respectively; they do not rerun v3 or v4. See below. |
| `supplementary_work_scripts/rerun_sysmon_cases.py` | Saved local script that produced the v3 10-seed Sysmon rerun; it was not tracked in the repository. |
| `pre_correction_v4/` | v4 results before the final corrections, from commit `ba87851`, needed to reapply `code/apply_v4_corrections_data.py`. Superseded values; do not cite. |
| `run_unit_tests.sh` | Convenience script that runs the study tests verbosely from the extracted package. |
| `MANIFEST_SHA256.txt` | SHA-256 of every other file in this package. |

## Fresh unit tests and CI

- `logs/tests/venv_setup.log`: new virtual environment installed from `requirements-v2.txt`.
- `logs/tests/pytest_normalization_transfer.log`: `pytest -v` on `research/normalization-transfer/tests`; **25 passed, 0 failed**, 1 warning (scikit-learn RuntimeWarning in `test_pipeline.py::test_unsupervised_detectors_fit_and_predict`). JUnit output: `pytest_normalization_transfer.xml`.
- `logs/tests/pytest_related_telemetry.log`: separate related tests, **5 passed** for `tools/tests/test_real_telemetry.py` and **4 passed** for `labs/log-anomaly-transfer/tests`. Every test file inside the study itself was included in the main run; no other test file in the repository imports this study.
- CI: 31 runs, including 26 successful, 4 failed, and 1 cancelled. The final PR #157 and its merge commit passed: 25 study tests and 401 tests across the whole repository. Failed historical runs are kept.

## Which logs back each table and figure

Table and figure numbers are those printed in `paper_v4/paper.pdf`. When a later correction exists, the corrected result files take precedence over the earlier log.

| Paper item | Standalone file | Run logs | Result data | Data type |
|---|---|---|---|---|
| Table 1: main cross-paradigm results | `tables_v4/tab1_main.tex` | `logs/run_v3_all_domains.log`, `logs/run_v3_sysmon_10seed.log`, `logs/run_v4_community_applicable.log` | `results/v3_results.json`, `results/v4_community_applicable.json` | Real public logs; clean columns are unmodified, perturbed columns use synthetic transformations |
| Table 2: adaptive attacker boundary | `tables_v4/tab2_adaptive.tex` | `logs/run_v4_sysmon_tasks.log`, `logs/run_v4_patch.log`, `logs/run_v4_community_applicable.log` | `results/v4_sysmon_tasks.json` → `task_a_adaptive` | Synthetic adaptive transformations of real Sysmon attacks |
| Figure 1: adaptive boundary | `paper_v4/figures/fig_v4_adaptive_boundary.pdf` | Same as Table 2 | Same as Table 2 | Synthetic adaptive transformations of real Sysmon attacks |
| Table 3: parser and retraining | `tables_v4/tab3_attribution.tex` | `logs/run_v4_task_b.log` | `results/v4_task_b_attribution.json` | Real Loghub HDFS/BGL; perturbed conditions are synthetic |
| Figure 2: DeepLog retraining | `paper_v4/figures/fig_v4_parser_retrain.pdf` | `logs/run_v4_task_b.log` | `results/v4_task_b_attribution.json` | Real Loghub HDFS/BGL; perturbed conditions are synthetic |
| Table 4: attribution controls | `tables_v4/tab8_attribution_controls.tex` | `logs/run_v4_attribution_hdfs.log`, `logs/run_v4_attribution_bgl.log` | `results/v4_attribution_controls_{hdfs,bgl}.json` and `.npz` | Real Loghub HDFS/BGL; perturbed conditions are synthetic |
| Table 5: parser-free controls | `tables_v4/tab9_parser_free.tex` | `logs/run_v4_attribution_hdfs.log`, `logs/run_v4_attribution_bgl.log` | `results/v4_attribution_controls_{hdfs,bgl}.json` | Real Loghub HDFS/BGL; perturbed conditions are synthetic |
| Table 6: three normalization tiers | `tables_v4/tab4_tiers.tex` | `logs/run_v4_sysmon_tasks.log`, `logs/run_v4_patch.log`, `logs/run_v4_community_applicable.log` | `results/v4_sysmon_tasks.json` → `task_c_tiers` | Real Sysmon for clean benign FPR; synthetic perturbations for evasion; synthetic obfuscation-only cases for signal loss |
| Figure 3: tier trade-off | `paper_v4/figures/fig_v4_tier_tradeoff.pdf` | Same as Table 6 | Same as Table 6 | Same as Table 6 |
| Figure 4: cumulative ablation | `paper_v4/figures/fig_v4_cumulative_ablation.pdf` | `logs/run_v4_sysmon_tasks.log`, `logs/run_v4_community_applicable.log` (these logs do not print each ablation step) | `results/v4_sysmon_tasks.json` → `task_c_tiers.cumulative` | Real Sysmon attacks with synthetic perturbations |
| Table 7: benign background, Sigma | `tables_v4/tab5_taskd_110k.tex` | `logs/run_v4_task_d_harvest.log`, `logs/run_v4_task_d_applicable.log` | `results/v4_task_d_applicable.json`, `results/v4_results.json` → `task_d_100k_benign` | Real OTRF benign background only |
| Table 8: benign background, anomaly detection | `tables_v4/tab10_taskd_ad.tex` | Same as Table 7 | Same as Table 7 | Real OTRF benign background only |
| Table 9: rule-failure taxonomy | `tables_v4/tab6_taxonomy.tex` | `logs/run_v4_sysmon_tasks.log` (marks the start of Task E but prints no per-rule values) | `results/v4_sysmon_tasks.json` → `task_e_rule_taxonomy` | Real Sysmon attacks with synthetic perturbations |
| Table 10: performance and DoS guards | `tables_v4/tab7_perf_dos.tex` | `logs/run_v4_sysmon_tasks.log` (prints DoS timings; normal-workload timings are in the result file) | `results/v4_sysmon_tasks.json` → `task_f_perf_dos` | Normal workloads: real log samples. Four DoS payloads: synthetic. Reported separately. |
| Historical v3 summaries and figures | `S/results/summary.*`, `S/figures/` | `logs/run_v3_all_domains.log`, `logs/run_v3_sysmon_10seed.log` | `S/results/v3_results.json`, `S/results/case_studies.json` | Same real/synthetic distinction as above |

`logs/run_v4_sysmon_tasks.log` also contains the initial Task D rates, which used all 110,000 events as the denominator. Those rates are superseded by `logs/run_v4_task_d_applicable.log`.

## Real and synthetic data

- **Real:** Windows Sysmon events from OTRF/Security-Datasets and splunk/attack_data (162 attacks, 1,410 benign events); 110,000 benign background events from OTRF captures; Loghub HDFS v1 (50,000 blocks) and BGL (12,500 windows). The Windows events were recorded in public laboratory attack captures.
- **Synthetic transformations:** caret/backtick, quote/case, path, switch/whitespace, encoding, Unicode, held-out transformations, and adaptive rewrites applied to copies of real records. These are combined conditions: real base records with synthetic changes.
- **Synthetic cases:** obfuscation-only side-effect cases, where the obfuscation itself is the detection signal, and the four adversarial DoS payloads.
- **Rules:** Sigma rules and unit-test inputs are neither real telemetry nor experimental samples.
- `results/v4_summary.csv` and `results/v4_summary.xlsx` have a `source` column naming the source of each row. `synth_op` or "synthetic" means a synthetic transformation.
- The v3 summaries (`S/results/summary.csv`, `summary.xlsx`, `summary.md`) have no source column. In those files, `raw|clean` and `full|clean` are unmodified real records (the latter passed through normalization); other conditions are synthetic. `Side_Effect` rows (`obf_only|...`) are obfuscation-only synthetic cases. `Runtime_Throughput` measures processing time.
- In hash records, `raw_datasets_sha256.txt` covers the two archives downloaded as-is (`loghub/BGL.zip`, `loghub/HDFS_v1.zip`). The Windows `.jsonl` files are extracts of real events; they are listed with the other extracted and derived files in `derived_and_extracted_sha256.txt`. `all_data_sha256.txt` covers all 245 files under the original data directory, and `dataset_hashes.json` labels each file's category.

## Reproducing

From the extracted package root:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r repository/research/normalization-transfer/requirements-v2.txt
cd repository/research/normalization-transfer
python -m pytest -v tests/
cd ../../..

# Verify package contents
sha256sum -c MANIFEST_SHA256.txt

# Legacy experiments (v2 and v1)
cd repository/research/normalization-transfer
./reproduce.sh
./reproduce_legacy.sh
cd ../../..
```

To verify downloaded data, run `sha256sum -c /path/to/logs/environment/all_data_sha256.txt` inside the directory containing `loghub/`, `sysmon/`, `processed/`, etc.

The v3 and v4 scripts use fixed paths: `/workspace/paper-audit-clone` for the repository and `/workspace/paper-v3-work` for the working directory. On a fresh machine:

1. Clone the full repository to `/workspace/paper-audit-clone` and check out `ad0b27bd887ecd07f2c4b5e67bae55fcef4db347`. A full clone is needed for importing `02-python-ioc-analyzer`.
2. Create `/workspace/paper-v3-work` with `code/`, `data/`, `results/`, `tables_v4/`, `figures/`, `figures_v4/`, and `paper_v4/`. Copy `S/src/*` to `code/`, copy `supplementary_work_scripts/rerun_sysmon_cases.py` to `code/`, copy `data/sigmahq_blind*` to `data/`, and copy existing results and paper files into the corresponding folders if regenerating only later stages.
3. Obtain the datasets listed in `logs/environment/SOURCE_COMMITS.md`. Put `BGL.zip` and `HDFS_v1.zip` in `data/loghub/` and extract them there, producing `BGL.log`, `HDFS.log`, and `preprocessed/anomaly_label.csv`.
4. Prepare data: `python3 code/prep_loghub.py`, `python3 code/prep_sysmon.py`, `python3 code/expand_sysmon_sigma.py`, `python3 code/prep_task_d_diverse.py`. Paths below are relative to `/workspace/paper-v3-work`.
5. Run v3: `python3 code/run_v3.py`, then `python3 code/rerun_sysmon_cases.py`, then `python3 code/generate_artifacts.py`.
6. Run v4: `python3 code/run_v4_sysmon_tasks.py`, `python3 code/run_v4_task_b.py`, `python3 code/generate_v4_artifacts.py`. `code/patch_v4_signal_loss.py` is an earlier incremental patch and is already reflected in the delivered results.
7. Follow `V4_CORRECTIONS.md` for the final corrections and paper compilation. Copy the contents of `pre_correction_v4/` into `/workspace/paper-v3-work/backup_v4_before_corrections/` to rebuild the delivered corrected results.

Steps 4–7 are documentation derived from the scripts; the full experiments were not rerun for this package. Some scripts, including `code/build_v4_paper.py`, refer to additional paths on the original machine. The paper can be compiled directly with `tectonic paper.tex` inside `paper_v4/`.

## Missing or incomplete records

- CI run [53004303259](https://github.com/szzxli/soc-home-lab/actions/runs/53004303259), a cancelled GitHub Pages deployment after merging PR #153 (KEV sync): `gh run view --log` returned "log not found". Only the build job's log could be downloaded separately; the deploy and report-build-status job logs returned HTTP 404.
- The original download URL and revision of the full Loghub archives were not recorded. The public mirror listed in `logs/environment/SOURCE_COMMITS.md` was found afterward; all five local Loghub files have identical SHA-256 hashes to that mirror.
- No separate console logs were saved for data preparation (except `logs/run_v4_task_d_harvest.log`), for `generate_artifacts.py`, or for generating the v4 tables and figures. Some existing logs print only part of the experiment, as noted in the mapping table. The corresponding result files are included.
- No console logs for the earlier v1 and v2 experiments are included; their result files are in `S/results/`.
- Large datasets are not included. Their hashes and source commits are in `logs/environment/`.
- CI logs of the later pull request that added these verification logs to the repository are not included in this archive, because that pull request ran after the logs here were collected.
