# soc-home-lab

[![Tests](https://github.com/szzxli/soc-home-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/szzxli/soc-home-lab/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)


> **👉 New here? Read [START_HERE.md](./START_HERE.md) first.** It explains what this repo is, gives you a path to follow (new to SOC / practicing detection / prepping for interviews), and has one table of every case with its CVE/KEV status, skills, contents, and the command to verify its detection.

📊 **Detection benchmark (core evidence):** [visual benchmark page](https://szzxli.github.io/soc-home-lab/web/benchmark.html) — InjecAgent holdout 100% (238 unseen), NotInject benign FP 9.7%, 6,324 obfuscation variants 99.4% blocked, evolution curve and four-layer stack; full method in [BENCHMARK_AND_VERIFICATION.md](./BENCHMARK_AND_VERIFICATION.md). Holdout/transfer sets are never tuned on, and the weak numbers are published next to the strong ones.

Hands-on cybersecurity lab projects: a mini-SOC on AWS, a Python IOC analyzer, a phishing analysis lab, binary triage, agent skills, a VS Code supply-chain defense lab, KEV-driven threat-hunting packs, a Node-RED misconfiguration flow-audit lab, a packet-forensics lab, and a multi-agent guardrail lab. Built to demonstrate verifiable, practical security skills.


## Project components

This repository has four components.

1. **SOC Home Lab** — the detection labs, KEV hunting packs, and Sigma benchmarks in this repository. Live site: [szzxli.github.io/soc-home-lab](https://szzxli.github.io/soc-home-lab/web/).
2. **AI Agent Red-Teaming Platform** — the agent security checkup and dynamic red-team, live at [bounty.ucplan.org](https://bounty.ucplan.org). Browser code: `web/bounty-tools.html`, `web/js/bounty-*.js`, and `web/js/dynamic-redteam.js`.

3. **Fuzzing & Reverse Engineering Lab** (`labs/fuzzing-re/`) — C TLV binary log parser fuzzed with `libFuzzer` + ASan/UBSan, stripped `-O2` binary reverse-engineered headless with Ghidra 12.2, patched, regression-tested, and paired with a Sigma detection rule.
4. **Containerized Traffic Lab** (`labs/traffic-lab/`) — Docker Compose + Zeek 9.0.2 traffic lab comparing Sigma-style rules against unsupervised `IsolationForest` across 4 synthetic attack classes.
5. **AI Agent Defense Labs** — **[Trapman Tarpit + Attacker-Type](labs/trapman-tarpit/)** (parse local [Trapman](https://github.com/colombo-77/Trapman) Apache-2.0 honeypot maze logs for verdict, product ID, BFS depth, and token-waste proxy; includes simulator-generated sample), **[Attacker-Type Classifier](labs/attacker-type/)** (product-level agent ID + browser-stealth behavioral features with Wilson CIs and honest blind spots), and **[AI Agent Security Self-Check](labs/agent-self-check/)** (seven-check scorecard in CLI, browser, and MCP, including blocking untrusted `AGENTS.md`/`CLAUDE.md`/`.cursorrules` files).

See both labs on the live site: **[Hands-on Labs](https://szzxli.github.io/soc-home-lab/web/labs.html)**.

Reproduce the benchmarks and tests with `make reproduce` (or `bash scripts/reproduce.sh`). Reports: [detection engineering](docs/reports/detection-engineering-report.md), [agent red-teaming](docs/reports/agent-red-teaming-report.md), [Sigma evasion robustness](docs/sigma-evasion-benchmark.md), [Sigma defense evaluation](docs/sigma-defense-evaluation.md), [fuzzing & RE case study](docs/reports/fuzzing-re-case-study.md), [containerized traffic lab](docs/reports/traffic-lab-report.md).

## Contributors

- **David Lee** — maintainer
- **Peilin "Howie" Li** ([@DoHowie](https://github.com/DoHowie)) — co-developer, SOC Home Lab; lead developer, AI Agent Red-Teaming Platform
- **Nire Li** — co-developer

Commits under the [@szzxli](https://github.com/szzxli) account were authored by Peilin "Howie" Li and Nire Li working from a shared account, with AI-assisted development tooling.

## Why this repo exists

Most home labs show screenshots. This one is built to be checked: analyses ship with their sample data, scripts you can re-run, false-positive reasoning, and stated limitations. The point is not to replace a commercial SIEM or to save money — it is to turn one-off security analysis into a verifiable, low-hallucination workflow asset with honest boundaries.

- **For job seekers and junior blue-teamers:** evidence an interviewer can verify quickly — what you can detect, and where you honestly cannot.
- **For working SOC analysts:** narrow triage actions packaged as skills with explicit input/output contracts, so an LLM assistant stays auditable instead of inventing indicators.
- **For detection engineers:** a lightweight local sandbox to validate single-event detection logic against true- and false-positive cases before it goes anywhere near production.

In short: credibility for people, controllability for AI.

🔗 **https://github.com/szzxli/soc-home-lab**

[![KEV labs](web/img/kev-labs.svg)](https://szzxli.github.io/soc-home-lab/web/kev-this-week.html?ref=gh-badge)

## Where to start

No AWS account needed to start. Pick the path that matches you — each is a short sequence, not the whole repo.

**Path 1 — Start here, no AWS needed (browser only):**

1. **[▶ Try the live demo](https://szzxli.github.io/soc-home-lab/web/demo.html?ref=gh-shl)** — the CloudTrail IOC analyzer in your browser: a detection report on a sample log in about 10 seconds, nothing to install, nothing leaves the page.
2. **[▶ Try the Sigma playground](https://szzxli.github.io/soc-home-lab/web/sigma.html?ref=sigma-play)** — run the shipped Sigma rules on synthetic samples in your browser and copy a link that restores the same run.
3. **[Lab 03: phishing email triage](./03-phishing-analysis-lab/)** — work through a reconstructed training phish: header forensics, SPF/DKIM/DMARC, URL analysis. No setup.
4. Then run [lab 02 itself](./02-python-ioc-analyzer/) with Python (Path 2 below).

**Path 2 — Practicing detection (Python, local only):**

```bash
git clone https://github.com/szzxli/soc-home-lab.git
cd soc-home-lab/02-python-ioc-analyzer
pip install -r requirements.txt
python ioc_analyzer.py --input sample_data/sample_cloudtrail.json --output report.md
```

Then pick a [noisy KEV pack](./07-kev-hunting/) and write your own detection before comparing with the reference script.

**Path 3 — AWS mini-SOC (optional):**

[Lab 01: mini-soc](./01-mini-soc/) is the only lab that needs your own AWS account, and it costs money — see [Cost & cleanup](#cost--cleanup). Optional: do it after Paths 1–2, or skip it.

Browse the full lab site: [Project site](https://szzxli.github.io/soc-home-lab/web/?ref=gh-shl)

ATT&CK Navigator layer: [Open the cited-technique layer](https://szzxli.github.io/soc-home-lab/web/attack-layer.html?ref=attck-nav) — lab coverage only, built only from technique IDs already cited in shipped artifacts.

📊 Skills quantified: these projects are graded against a public rubric and mapped to the NIST NICE framework in the companion repo **[szzxli/soc-skills](https://github.com/szzxli/soc-skills)** — including a one-page HR-readable skill profile.

> All datasets, log samples, and email artifacts in this repo are **synthetic training samples** — clearly labeled as such. No real incidents, real logs, or real phishing emails are presented here.

**What this is / isn't:** beginner-to-intermediate SOC practice on synthetic data (clean samples plus [noisy variants](./NOISY_DATA.md) with honest TP/FP numbers). It isn't proof of job readiness and isn't real SOC volume.

**What's different here:** KEV-driven, with every CVE / KEV claim re-verified weekly against the official CISA feed ([`tools/verify_kev.py`](./tools/verify_kev.py), [workflow](./.github/workflows/kev-verify.yml)) · the demo [runs in your browser](https://szzxli.github.io/soc-home-lab/web/demo.html?ref=gh-shl) · pairs with the [soc-skills gap analysis](https://szzxli.github.io/soc-skills/web/?ref=home-lab).

## Projects

### 01 — [mini-soc](./01-mini-soc/)
**Problem:** SOC analysts need to know how cloud detections actually fire — not just theory.
**What it is:** A minimal AWS detection stack (VPC → CloudTrail → S3 → GuardDuty → SecurityHub), three adversary-emulation scenarios using [Stratus Red Team](https://stratus-red-team.cloud/) (verified technique IDs), a triage guide, and blank incident report templates.
**Skills:** CloudTrail analysis, GuardDuty triage, incident response workflow, Terraform IaC.

### 02 — [python-ioc-analyzer](./02-python-ioc-analyzer/)
**Problem:** Tier-1 analysts drown in raw CloudTrail logs; simple heuristics catch the obvious badness fast.
**What it is:** A working CLI tool that parses CloudTrail JSON, flags anomalous logins / failed-login spikes / risky IAM changes, enriches IPs via AbuseIPDB, and emits a Markdown report. Ships with synthetic sample data and passing pytest suite.
**Skills:** Python scripting, log analysis, IOC enrichment, detection heuristics.

### 03 — [phishing-analysis-lab](./03-phishing-analysis-lab/)
**Problem:** Phishing triage is daily Tier-1 SOC work — header forensics, auth-result interpretation, URL deobfuscation.
**What it is:** A full walkthrough of a reconstructed training-sample phish, a header-analysis cheatsheet, a blank analysis report template, and a self-test guide using GoPhish (own mailbox only).
**Skills:** Email header forensics, SPF/DKIM/DMARC, URL analysis, phishing triage.

### 04 — [rea-triage](./04-rea-triage/)
**Problem:** Agent-facing reverse-engineering CLIs expose dozens of granular subcommands and machine-oriented JSON — powerful, but not human-friendly for quick triage.
**What it is:** A one-command ELF binary triage CLI (`triage.py <binary>`): section-entropy packing heuristics, W^X detection, suspicious-import watchlist, string IOC extraction, score-based verdict (benign/suspicious/malicious), and a one-page analyst report. Optional third-party `inspect-binary-layout` enrichment when a provider is configured; degrades honestly without it.
**Skills:** Static binary analysis, ELF internals, malware triage heuristics, detection engineering.

### 05 — [soc-skills](./05-soc-skills/)
**Problem:** General-purpose agent skill packs don't cover SOC work.
**What it is:** Nine agent skills for the Tier-1 analyst loop, distilled from working SOC practice in this repo: `alert-triage`, `incident-report`, `cloudtrail-ioc`, `phishing-analysis`, `binary-triage`, `detection-engineering`, `yaral-detection`, `sigma-rule-pack`, `intent-drift-ledger`. Each skill declares its trigger, workflow, output contract, and honesty boundaries. MIT licensed, copy-paste installable into any agent's skills directory. `intent-drift-ledger` (log-only trial, 2026-11-23) scores a recorded agent session against the user's original request, one ledger row per call, and shows where the session started drifting — per-call blocking cannot see that trend, and no existing tool records it.
**Skills:** Detection triage, incident documentation, knowledge distillation into agent skills.

### 06 — [ghostaction-supply-chain](./06-ghostaction-supply-chain/)
**Problem:** Supply-chain attacks now target the developer's own workbench — a malicious `.vscode/tasks.json` can execute code the moment a project folder is opened, and a cron-based backdoor survives deleting the repo files.
**What it is:** A safe, hands-on supply-chain defense lab built around the GhostAction technique (October 2026): inert training samples that demonstrate the mechanism with zero malicious behavior, a hunt checklist for the two persistence points (workspace tasks + cron), four exercises, and a blank incident report template.
**Skills:** Supply-chain threat modeling, static review of editor configs, persistence hunting (cron/systemd), incident documentation.

### 07 — [kev-hunting](./07-kev-hunting/)
**Problem:** CISA KEV entries come with a federal deadline, but your network doesn't patch itself — the gap between "KEV published" and "patch deployed" is the hunting window.
**What it is:** Threat-hunting packs built from the October 2026 CISA KEV additions and same-week in-the-wild cases. Every pack starts with its KEV status, a **Sources** line (CISA KEV, NVD, vendor advisory where one is cited) and the date it was last checked; KEV status last verified 2027-01-02 (catalog version 2026.12.31), re-checked weekly. Each pack has a hunt checklist; detector packs also ship a synthetic log and a reference detection script — fifteen in this repo under [`07-kev-hunting/detect/`](./07-kev-hunting/detect/) (with tests in [`07-kev-hunting/tests/`](./07-kev-hunting/tests/)), the rest in the companion repo [soc-skills](https://github.com/szzxli/soc-skills/tree/main/labs). Per-case details and verify commands are in [START_HERE.md](./START_HERE.md).

- **Hunt packs (checklist + synthetic log + reference detection in soc-skills):** Plex2Shell CVE-2026-96652/96654/96655/96656 · Bricksforge CVE-2026-85097 · Ivanti Connect Secure CVE-2026-104935 · Siemens Software Center CVE-2026-110936 · Redis CVE-2026-25243 · AI agent tool endpoints without auth (CVE-2026-77936 / 75128 / 77932 / 109442 / 109437) · M365 app-identity persistence (ConnectWise incident, no CVE)
- **Hunt packs (checklist + synthetic log + reference detection in [`07-kev-hunting/detect/`](./07-kev-hunting/detect/)):** Atlassian CVE-2026-21589 · Nextcloud CVE-2026-110447 · BeyondTrust Remote Support CVE-2026-102764 (noisy log + exercises in the 07 README) · WordPress Core CVE-2026-119977 · OpenSSH CVE-2026-123158 · Synology DSM CVE-2024-10441 · PingIDM CVE-2026-80325 / CVE-2026-80326 · Cisco Secure Email Gateway CVE-2026-131530 · ARTEX agentic attack framework traffic (no CVE). TP/FP on the noisy logs: [NOISY_DATA.md](./NOISY_DATA.md)
- **Intel only, with the reason recorded in the [07 README](./07-kev-hunting/README.md):** SiteGuard CVE-2026-106931 · PAN-OS CVE-2026-0322 · Microsoft Windows Command Injection Vulnerability (CVE-2026-96951) · Cisco SEG path traversal CVE-2026-76519 · Ahsay CVE-2026-105133 / CVE-2026-105134 · Fortinet CVE-2025-61624 · Exchange Server CVE-2026-145693 · Azure API Management CVE-2026-139934 · Acronis Backup CVE-2026-87887 · Linux kernel CVE-2026-52910 · WhatsApp CVE-2026-23871 · F5 BIG-IP APM CVE-2026-145717 · F5 AI Guardrails CVE-2026-144435 · .NET Framework CVE-2026-142748

**This week:** 9 new KEV entries; 6 covered by 4 hunt packs; 3 intel-only with reasons recorded. Next weekly update: 2027-01-04. [KEV this week](https://szzxli.github.io/soc-home-lab/web/kev-this-week.html?ref=kev-week) lists the newest catalog entries and which ones already have a hunt pack here.

**Skills:** Threat-intel consumption, IOC extraction, log hunting, detection engineering, incident documentation.

### 08 — [nodered-flow-audit](./08-nodered-flow-audit/)
**Problem:** Node-RED's admin API deploys flows that can run operating-system commands. With `adminAuth` left off, that API is unauthenticated. CVE-2026-58115 is that missing-auth condition as published for Siemens SIMATIC IoT2050 (SSA-834709). It is not in CISA KEV.
**What it is:** A detection-only lab, separate from the KEV packs. Start the official Node-RED image with `adminAuth` off, deploy a benign inject→exec marker flow (`id` and `echo` into `/tmp` and `/dev/shm`), then hunt with a flows.json audit, a proxy `POST /flows` log, and Sigma- and Suricata-style rules. Siemens hardware is not required. VulnCheck's own KEV lists CVE-2026-58115; that catalog is not CISA KEV. Re-checked against the CISA feed on 2026-11-09 (catalog version 2026.11.09).
**Skills:** Misconfiguration hunting, flow review, web-log detection, Sigma / Suricata.

### 09 — [pcap-forensics](./09-pcap-forensics/)
**Problem:** SOC analysts are handed packet captures and expected to find the attack in them, but most labs start with "open Wireshark and look around" — which teaches clicking, not reading packets.
**What it is:** A from-scratch packet parser and hunt script (stdlib Python only, 233 lines), two synthetic pcaps (malicious + benign, generated deterministically), and a pytest suite pinning the exact finding set: SYN scan, long-label DNS queries, scripted-UA HTTP request, regular-interval beacon. Validated TP=6 FP=0 on the synthetic data.
**Skills:** Packet parsing, protocol decoding, detection engineering, evidence handling (packet numbers as citations).

### 10 — [multi-agent-lab](./10-multi-agent-lab/)
**Problem:** Parallel agents can leave scope, overwrite each other's work, loop on errors, or call HTTP 200 a successful exploit.
**What it is:** A synthetic goal/planner/worker/reporter exercise with shared knowledge-graph state, prompt templates, hard scope and approval gates, and a deterministic auditor that flags scope violations, false success, resource collisions, retry-budget breaches, and weak verification.
**Skills:** Agent governance, evidence handling, false-positive triage, parallel-work coordination, detection engineering.

### 11 — [mcp-config-scan](./11-mcp-config-scan/)
**Problem:** An MCP client config is executable trust — a careless `mcpServers` entry runs third-party code on every client start, and a careless remote endpoint exposes tools to the network.
**What it is:** A pre-adoption audit exercise for MCP server configurations and package manifests: launcher pinning, integrity checks, and endpoint authentication review before any server is launched.
**Skills:** AI-agent supply-chain review, configuration auditing, CWE-494/306/829 triage.

### 12 — [siem-cloudtrail-lab](./12-siem-cloudtrail-lab/)
**Problem:** AWS-native detections alone do not cover the SIEM query skills SOC job postings screen for (Splunk SPL, Wazuh rules, Sigma).
**What it is:** The 19 synthetic CloudTrail records from lab 02 turned into five detections (valid-account abuse, password guessing, persistence, privilege escalation, resource hijacking) written three ways — Splunk SPL, Wazuh XML rules, portable Sigma YAML — plus NDJSON import files and a zero-dependency validator that replays the sample and reports 5/5 hits with 0 false positives.
**Skills:** SIEM detection engineering, SPL, Wazuh rule authoring, Sigma, MITRE ATT&CK mapping.

## Go deeper (free, complementary)

This kit is small on purpose. For real attack telemetry, bigger datasets and graded challenges:
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) ·
[Splunk Boss of the SOC](https://bots.splunk.com/) ·
[CyberDefenders](https://cyberdefenders.org/blueteam-ctf-challenges/) ·
[LetsDefend](https://letsdefend.io/) ·
[Blue Team Labs Online](https://blueteamlabs.online/).

## Resume bullets (copy-ready)

- Built a mini-SOC on AWS (CloudTrail, GuardDuty, SecurityHub via Terraform); emulated adversary techniques with Stratus Red Team and authored triage runbooks for GuardDuty findings.
- Developed a Python CLI tool that parses CloudTrail logs, applies detection heuristics (impossible-travel logins, brute-force spikes, risky IAM changes), and enriches IOCs via AbuseIPDB — with synthetic test data and a passing pytest suite.
- Performed structured phishing email analysis (header forensics, SPF/DKIM/DMARC interpretation, URL deobfuscation, IOC extraction) on reconstructed training samples; documented Tier-1 response procedures.
- Built a one-command ELF binary triage tool: static heuristics (section entropy, W^X, suspicious imports, string IOCs), score-based verdict, analyst-ready report; optional REA provider enrichment.
- Authored nine MIT-licensed agent skills for SOC analysts (alert triage, incident reporting, CloudTrail IOC analysis, phishing analysis, binary triage, detection engineering, selection-only Sigma rules for auth logs, intent-drift ledger for agent sessions), distilled from working home-lab projects.
- Built a supply-chain defense lab around the GhostAction technique (malicious VS Code workspace tasks + cron persistence): wrote a static detector for dangerous `tasks.json` patterns and a persistence-hunt runbook covering cron/systemd/autostart.
- Authored incident report templates and detection triage guides following SOC documentation standards.
- Built a detection-only Node-RED flow-audit lab for CVE-2026-58115 (not in CISA KEV): loopback container with `adminAuth` off, a benign inject-to-exec marker flow, and rules for `POST /flows`, exec nodes, http-in wired to exec, and writes under `/tmp` or `/dev/shm`.

## Skills matrix

| SOC Analyst JD keyword | Covered in |
|---|---|
| SIEM / log analysis | 01 (CloudTrail, GuardDuty), 02 (log parsing) |
| Incident response & triage | 01 (triage guide, IR templates), 06 + 07 (IR report templates) |
| Threat detection / IOCs | 02 (heuristics, AbuseIPDB enrichment), 03 (IOC extraction), 07 (hunt checklists + detection scripts), 08 (Node-RED flow audit), 09 (packet hunt) |
| AI agent security | 07 (agent-framework traffic hunt), 10 (scope, evidence, collision, and retry guardrails) |
| Phishing analysis | 03 (full walkthrough + cheatsheet) |
| Cloud security (AWS) | 01 (VPC, IAM, S3, GuardDuty, SecurityHub) |
| Scripting / automation (Python) | 02 (CLI tool + tests) |
| IaC (Terraform) | 01 (`terraform/main.tf`) |
| Documentation & reporting | 01 + 03 (templates, write-ups) |

## Recursive roadmap

This lab improves in a check-fix-recheck loop: every update runs its own
verification gates, and red results get fixed and re-verified before release.
Status below reflects what is actually running today, not aspirations.

### Phase 1 — Background noise and false-positive baselines (in progress)
- [x] Noisy synthetic logs with benign background traffic in KEV hunt packs
- [x] True/false-positive counts reported per detection pack
- [x] Configurable noise generator (`tools/noise_generator.py`): seeded benign CloudTrail/Sysmon/generic traffic mixed into any lab log, with a truth sidecar so false-positive rate is measured exactly

### Phase 2 — AI incident-report reviewer (in progress)
- [x] Blind-review prompt template and rubric (`07-kev-hunting/report-reviewer.md`): timeline, root cause, scope, containment, secondary risk, tuning, and stated limits, usable with any LLM or a local model
- [ ] Worked before/after examples from real lab reports

### Phase 3 — CISA KEV ingestion pipeline (running)
- [x] Automated KEV catalog monitoring and verification in CI
- [x] New exploited vulnerabilities triaged into hunt packs or intel-only notes with reasons
- [ ] Faster pack scaffolding from a new KEV entry

### Phase 4 — Evidence integrity and CI checks (in progress)
- [x] Test suite and KEV verification run on every push
- [x] Self-attested lab completion records (not certificates)
- [x] SHA-256 evidence bundles tying script output to a specific run (`tools/evidence_pack.py`, local hash chain — not a TEE attestation)
- [x] Deterministic rule auto-tuning loop (`tools/rule_tuner.py`): iterates exclusions/widening against generated noise until recall and false-positive targets are met; output is a proposal, never auto-deployed
- Architecture and honest limits: `docs/autonomous-flywheel.md` (99% automated, 1% human gate on any interception)
- Dual-caliber blind benchmark (single-line 30.8% vs sequence-context 100% on holdout techniques), interleaved-noise sequences, and deterministic replay verification: [BENCHMARK_AND_VERIFICATION.md](BENCHMARK_AND_VERIFICATION.md); daily generalization curve in `docs/benchmark-history.jsonl`

## Cost & cleanup

- Project 01 needs your own AWS account; estimated **$5–15/month** at minimal config. **Run `terraform destroy` when done** — do not leave detectors running unattended.
- Projects 02–10 are free (local only; 02 can use an optional AbuseIPDB free API key). 08 needs Docker and keeps Node-RED on `127.0.0.1`.

## Privacy

Privacy: we count anonymous page views with [GoatCounter](https://www.goatcounter.com) — no cookies, no personal data, no consent banner needed. Your content never goes to the counter: anything you type, paste or upload stays in your browser (except requests you start yourself, such as an AI-grading or lookup call to a provider you choose). Exactly what is sent is documented at the top of the site's `analytics.js`.
