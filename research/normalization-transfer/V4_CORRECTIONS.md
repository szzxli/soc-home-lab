# v4 reviewer corrections

Sigma false-positive rates are computed only on events applicable to each rule's logsource.
The 110,000-event real background stream is retained as context. The 447 process-creation
events are Sysmon 1 and Security 4688. Community-rule attack recall uses 156 applicable
attacks out of 162. AD rates are reported by event type. The two attribution datasets
combine real Loghub logs with synthetic perturbations.

The scripts follow the existing v4 layout under /workspace/paper-v3-work:
copy src/* into that directory's code/ folder, and copy results/, tables_v4/, paper/
into results/, tables_v4/, and paper_v4/. Figures also need to be placed in figures_v4/.
Processed Loghub and Sysmon inputs are expected in data/.

Run:
  python3 -u code/run_v4_task_d_applicable.py
  python3 -u code/run_v4_community_applicable.py
  python3 -u code/run_v4_attribution_controls.py bgl
  python3 -u code/run_v4_attribution_controls.py hdfs

To rebuild the corrected summaries, restore the pre-correction v4 files from git commit
ba8785174596d55f6b29fb855cff017b4a0117b1 (research/normalization-transfer/results/)
into backup_v4_before_corrections/: v4_sysmon_tasks.json, v4_task_b_attribution.json,
v4_results.json, v4_summary.csv, and v4_summary.xlsx.
Then run:
  python3 code/apply_v4_corrections_data.py
  python3 code/render_v4_cumulative.py
  python3 code/build_v4_paper.py
  tectonic -X compile paper_v4/paper.tex --outdir paper_v4

The new controls use seed 101. Thresholds are calibrated on validation data only.
