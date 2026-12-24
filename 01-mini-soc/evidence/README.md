# 01-mini-soc — Live Run Evidence Pack

> **Current status:** Pending live AWS run. On the local workstation checked on 2026-12-24, `terraform`, `aws`, and `stratus` were not installed, so **no live AWS deployment or fabricated screenshots are committed here**. Complete the steps below in your own sandbox AWS account to populate real, verifiable evidence.

## 1. Prerequisites

- Dedicated sandbox AWS account (never production or employer accounts) with MFA and a **$10–$20 AWS Budget alert** configured.
- Local CLI tools installed: `terraform`, `aws` CLI (configured via SSO or temporary credentials), and `stratus` (Stratus Red Team).

## 2. Exact Run & Collection Sequence

```bash
cd 01-mini-soc/terraform

# 1) Validate and deploy
terraform init
terraform validate
terraform plan -out=tfplan
terraform apply tfplan

# 2) Run one or more scenarios from ../attack-runbook.md (check technique IDs first)
# Example pattern:
#   stratus warmup <technique-id>
#   stratus detonate <technique-id>
# Wait ~10–15 minutes for GuardDuty / SecurityHub finding propagation.

# 3) Save CLI output snapshots (redact before committing!)
mkdir -p ../evidence
aws guardduty list-detectors --output json > ../evidence/guardduty-detectors.raw.json
# Replace <DETECTOR_ID> with the returned detector ID:
aws guardduty list-findings --detector-id <DETECTOR_ID> --output json > ../evidence/guardduty-finding-ids.raw.json
aws securityhub get-findings --max-items 10 --output json > ../evidence/securityhub-findings.raw.json

# 4) Tear down everything immediately after capturing screenshots
# stratus cleanup --all
terraform destroy
```

## 3. Recommended Evidence Files to Commit

Place **redacted** artifacts in this folder using consistent names:

| File | What to Capture |
| :--- | :--- |
| `01-guardduty-findings.png` | GuardDuty Findings list showing the Stratus-triggered finding ID, severity, and timestamp |
| `02-securityhub-summary.png` | Security Hub summary or finding detail showing the GuardDuty finding ingested |
| `03-cloudtrail-s3-delivery.png` | CloudTrail trail status (`Logging: ON`) or S3 bucket prefix containing delivered `.json.gz` logs |
| `04-terraform-destroy.png` | Terminal output confirming `Destroy complete! Resources: N destroyed.` |
| `incident-report-YYYY-MM-DD.md` | Filled-in copy of `../incident-reports/report-template.md` referencing the real lab finding IDs |

## 4. Mandatory Redaction Checklist (Before `git commit`)

- [ ] Replace AWS 12-digit **Account ID** with `000000000000` (or blur in screenshots).
- [ ] Mask all **IAM Access Key IDs**, session tokens, and SSO URLs.
- [ ] Blur or replace personal **public IP addresses** and email addresses.
- [ ] Confirm no `*.raw.json`, `terraform.tfstate`, or `tfplan` files are staged (`git status`).
- [ ] Label every artifact clearly as a **sandbox lab exercise**, never a production incident.
