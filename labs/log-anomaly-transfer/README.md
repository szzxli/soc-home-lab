# Log Anomaly Transfer Lab (BGL_2k.log)

Method-transfer study applying the Sigma syntactic evasion operators and input normalization defense (`tools/sigma_defense_eval.py`) to an unsupervised log anomaly detector (Drain-style variable masking + TF-IDF cosine-distance/OOV features + IsolationForest) on the public Loghub `BGL_2k.log` dataset.

- **Dataset:** Public Loghub `BGL_2k.log` (Oliner & Stearley, DSN 2007; Zhu et al., Loghub, ISSRE 2023; see `data/LICENSE_LOGHUB.txt`).
- **Framing:** This is an independent method-transfer study, not a reproduction of Peilin Li's submitted manuscript.
- **Full report:** [`docs/reports/log-anomaly-transfer.md`](../../docs/reports/log-anomaly-transfer.md)

## Reproduce

```bash
python3 labs/log-anomaly-transfer/scripts/run_transfer_eval.py --check
python3 -m pytest -q labs/log-anomaly-transfer/tests
```
