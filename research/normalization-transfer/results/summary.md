# Experiment Summary

- **Sysmon:** 162 attacks (29 ATT&CK techniques), 1,410 benign events, 10 seeds, 1,000 bootstrap resamples.
- **BGL:** 250,000 contiguous lines -> 12,500 chronological 20-line windows (5,588 train, 1,396 val, 3,611 test normal, 1,389 test anomalous), 5 seeds.
- **HDFS v1:** 50,000 complete blocks (20,000 train, 5,000 val, 24,268 test normal, 732 test anomalous = 2.93%), 5 seeds.
- **Exported rows:** 9102 across 7 sheets in summary.xlsx and summary.csv.

| Dataset | Detector | Metric | Clean (Raw/Norm) | 6-Fam Raw | 6-Fam Norm | Held-out (Raw/Norm) |
|---|---|---|---:|---:|---:|---:|
| sysmon | SigmaDefault | recall | 0.457/0.414 | 0.229 | 0.414 | 0.284/0.210 |
| sysmon | SigmaCommunity | recall | 0.179/0.173 | 0.133 | 0.173 | 0.167/0.161 |
| sysmon | SigmaHardened | recall | 0.469/0.463 | 0.239 | 0.457 | 0.290/0.284 |
| sysmon | XuPCA | fpr | 0.056/0.062 | 0.144 | 0.063 | 0.061/0.068 |
| sysmon | IsolationForest | fpr | 0.052/0.049 | 0.086 | 0.049 | 0.057/0.056 |
| sysmon | LogCluster | fpr | 0.071/0.060 | 0.118 | 0.064 | 0.073/0.064 |
| sysmon | DeepLog | fpr | 0.052/0.047 | 0.068 | 0.047 | 0.052/0.048 |
| sysmon | LogAnomaly | fpr | 0.054/0.054 | 0.091 | 0.055 | 0.057/0.057 |
| bgl | XuPCA | fpr | 0.071/0.071 | 0.031 | 0.071 | 0.068/0.068 |
| bgl | IsolationForest | fpr | 0.086/0.086 | 0.033 | 0.086 | 0.051/0.051 |
| bgl | LogCluster | fpr | 0.080/0.080 | 0.687 | 0.080 | 0.955/0.955 |
| bgl | DeepLog | fpr | 0.061/0.061 | 0.681 | 0.061 | 0.956/0.956 |
| bgl | LogAnomaly | fpr | 0.085/0.085 | 0.687 | 0.085 | 0.948/0.948 |
| hdfs | XuPCA | fpr | 0.047/0.047 | 0.682 | 0.047 | 1.000/1.000 |
| hdfs | IsolationForest | fpr | 0.048/0.048 | 0.683 | 0.048 | 1.000/1.000 |
| hdfs | LogCluster | fpr | 0.049/0.049 | 0.683 | 0.049 | 1.000/1.000 |
| hdfs | DeepLog | fpr | 0.027/0.027 | 0.676 | 0.027 | 1.000/1.000 |
| hdfs | LogAnomaly | fpr | 0.048/0.048 | 0.682 | 0.047 | 1.000/1.000 |
