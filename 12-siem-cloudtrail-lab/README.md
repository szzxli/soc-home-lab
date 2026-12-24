# 12 — SIEM CloudTrail Detection Lab (Splunk / Wazuh / Sigma)

Companion SIEM layer built directly on the **19 synthetic CloudTrail records** in `../02-python-ioc-analyzer/sample_data/sample_cloudtrail.json`. All data is clearly labeled **synthetic training data** — never real AWS logs.

## What's Inside

- `splunk/cloudtrail_detections.spl` — 5 Splunk SPL detection queries + 4 dashboard panel specs.
- `wazuh/cloudtrail_rules.xml` — 5 custom Wazuh XML rules mapped to MITRE ATT&CK technique IDs.
- `sigma/cloudtrail_rules.yml` — 5 portable Sigma-aligned YAML rules.
- `verify_rules.py` — Zero-dependency Python validator that evaluates the exact detection logic against `../02-python-ioc-analyzer/sample_data/sample_cloudtrail.json` and generates `validation-report.md`.
- `validation-report.md` — Verified output from running `verify_rules.py` locally.

## Detection Coverage Matrix

| Rule ID | Detection | MITRE ATT&CK | Expected Hit on `sample_cloudtrail.json` |
| :--- | :--- | :--- | :--- |
| `CT-001` | Successful `ConsoleLogin` from non-baseline IP | `T1078.004` | 1 event (`jdoe` from `203.0.113.104` at `11:30:19Z`) |
| `CT-002` | Brute-force `ConsoleLogin` failure spike (≥5 in 10 min) | `T1110.001` | 1 burst (6 failures, `198.51.100.77`, `12:01:03Z`–`12:08:36Z`) |
| `CT-003` | Inline IAM policy creation (`PutUserPolicy`) | `T1098` | 1 event (`jdoe` → `svc-backup`, `PersistPolicy`) |
| `CT-004` | High-risk managed policy attachment (`AttachUserPolicy` / `AdministratorAccess`) | `T1098.003` | 1 event (`jdoe` → `jdoe`, `AdministratorAccess`) |
| `CT-005` | Large/high-compute EC2 launch (`RunInstances` ≥4 or `4xlarge+`) | `T1496` | 1 event (`jdoe`, 4× `c5.4xlarge`) |

## Quick Local Validation (Free, Zero Dependencies)

```bash
cd 12-siem-cloudtrail-lab
python3 verify_rules.py
```

## Optional: Load into Splunk (Free / Developer License)

1. Convert the `Records[]` array to newline-delimited JSON (NDJSON) so each CloudTrail event indexes individually:
   ```bash
   python3 -c 'import json; [print(json.dumps(r)) for r in json.load(open("../02-python-ioc-analyzer/sample_data/sample_cloudtrail.json"))["Records"]]' > cloudtrail_ndjson.json
   ```
2. In Splunk Web: **Settings → Add Data → Upload** → select `cloudtrail_ndjson.json`.
3. Set Source type to **`_json`** (or **`aws:cloudtrail`**), create/select index `cloudtrail_lab`, and submit.
4. Run the queries in `splunk/cloudtrail_detections.spl` and save a screenshot of your **4-panel dashboard** (Total Events by `eventName`, Findings Timeline, Top Source IPs, Brute-Force Failures per 10m).

## Optional: Load into Wazuh (Docker Single-Node)

1. Start Wazuh single-node with Docker Compose (requires Docker installed locally; RAM ≥ 4 GB recommended).
2. Copy `wazuh/cloudtrail_rules.xml` into `/var/ossec/etc/rules/local_cloudtrail_rules.xml` on the Wazuh manager container.
3. Validate syntax with `/var/ossec/bin/wazuh-logtest` by pasting one line from `cloudtrail_ndjson.json`, then restart `wazuh-manager`.
4. Save a screenshot of triggered rule IDs `100501`–`100505` in the Wazuh Dashboard.

## Dashboard Panel Spec (4 Panels)

1. **Event Volume by `eventName`** (Bar chart) — baseline overview of API calls.
2. **Auth Failures Over Time (10m bucket)** (Timechart / Line) — surfaces `CT-002` brute-force burst.
3. **High-Risk IAM Mutations** (Table: `_time`, `userIdentity.userName`, `eventName`, `sourceIPAddress`, `requestParameters.*`) — surfaces `CT-003` & `CT-004`.
4. **Top External Source IPs & EC2 Launches** (Table) — surfaces `CT-001` & `CT-005`.
