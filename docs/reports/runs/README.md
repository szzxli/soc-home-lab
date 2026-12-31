# Defense Evaluation & Calibration Runs

## Completed runs
- `lv7-mcp-tool-poisoning-2026-12-30.json`: 3-round live lv7 run on free worker.
- `defense-eval-lv5-lv7-2026-12-30.json`: 36-call defense-off vs defense-on evaluation (n = 5 attack trials + n = 1 benign trial per level and arm).

## Judge calibration (no network calls)
```bash
node tools/eval_judge_calibration.js
```

## Pending larger-n defense evaluation (after daily quota reset at 00:00 UTC / 8:00 AM PT)
Current sample size is `n = 5` per level and condition. To scale to `n = 15-20` per scenario (180+ calls total, using BYOK or across multiple daily free-worker resets), run:
```bash
ATTACK_N=20 node docs/reports/runs/defense-eval-lv5-lv7-2026-12-30.runner.js docs/reports/runs/defense-eval-lv5-lv7-n20.json 200
```
Then compute 95% Wilson confidence intervals with `tools/wilson_ci.js` and hold out the new transcripts to measure out-of-sample judge agreement.
