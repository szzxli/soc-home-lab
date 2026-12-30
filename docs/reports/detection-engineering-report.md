# Detection engineering report

SOC Home Lab detection work, written for a reviewer who wants the method and the weak numbers, not only the strong ones.

## Threat model

The defender sees labeled synthetic telemetry: web access logs, request headers, request bodies, message bodies, directory logs, and Sysmon-for-Linux process events. The attacker is an external actor exploiting a vulnerability already listed in the CISA Known Exploited Vulnerabilities catalog. The question is whether a shipped rule, paired with a test, detects the published observable, and whether small syntactic changes to that telemetry make the rule miss.

Out of scope: production log volume, vendor-specific parsers, and proof that a mutated request still exploits the bug.

## KEV x EPSS method

Coverage is computed by `tools/kev_epss_matrix.py` from the repository's KEV manifest.

- `verified_pair`: the CVE ID appears in a shipped detector and in a test.
- `detector_only`: a detector cites the CVE, but no test does.
- `checklist_only`: a hunt checklist cites the CVE, but no detector does.
- `gap`: neither a detector nor a checklist cites the CVE.

Priority score (0-100) = EPSS x 70 + recency points + coverage-gap points.

- EPSS contributes up to 70 points. If FIRST.org has no score, the method uses a neutral 35 and marks the score unknown.
- Recency: 20 points if the KEV date is within 60 days, 10 if within 180 days, otherwise 4.
- Coverage gap: gap 10, checklist only 6, detector only 3, verified pair 0.
- Tier is critical if EPSS >= 0.70 or score >= 75; high if EPSS >= 0.30 or score >= 50; otherwise medium.

Current matrix, catalog 2026.12.30:

| Measure | Value |
|---|---:|
| KEV entries tracked in the matrix | 103 |
| EPSS scored | 102 |
| verified_pair | 20 |
| detector_only | 5 |
| checklist_only | 61 |
| gap | 17 |
| critical and not a verified pair | 4 |

So verified detection+test coverage is 20 of 103.

Latency is the date the verified pair first appeared on main, from git history, minus the CISA KEV dateAdded. Current latency board: 20 verified pairs, median latency 14 days, minimum -2 days, maximum 229 days. A negative value means the pair predates the KEV listing.

## Benchmark design

Each verified Sigma pair has a Sigma rule and labeled synthetic telemetry with malicious records and benign look-alikes. The browser matcher in `web/js/sigma-benchmark.js` scores TP, FP, FN, precision, recall, and F1. The same matcher is used by `07-kev-hunting/tests/test_kev_gap_pairs.py`.

The evasion benchmark (`tools/sigma_evasion_benchmark.py`) applies seeded mutation operators under a fixed edit budget of 2. One operator application is one edit. Operators: case change, encoding, path obfuscation (`%2e`, `%5c`, double slashes), argument reordering, field splitting / whitespace, alternate binaries where a shell or download tool is present, and benign padding. Seed: 20261230.

Attack success rate = originally detected malicious records that miss after mutations within the budget, divided by originally detected malicious records.

Scope limit: 14 Sigma rules are scored. Five verified CVEs are covered by Python log detectors rather than Sigma rules, so they are not in the evasion table. The 20 verified CVEs are not 20 Sigma rules.

## Results

Baseline scores of the 14 verified Sigma pair packs:

| Pack | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| pair-php2shell | 3 | 1 | 0 | 0.75 | 1.00 | 0.8571 |
| pair-zyxel-2022-0342 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-nemesiis-2026-142748 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-nextjs-2025-29927 | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-grafana-2025-4123 | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-iis-2026-105519 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-ivanti-2026-104935 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-ahsay-2026-105134 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-ahsay-2026-105133 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-vcenter-2026-123903 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-movabletype-2026-125615 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-exchange-2026-42897 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-iis2bleed-2026-145705 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| pair-fortiweb-2026-142383 | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |

The php2shell pack has 1 false positive by design: a legitimate application shell-out from a PHP worker.

Evasion results, budget 2, seed 20261230:

| Operator | Applied to detected attacks | Evaded | Attack success rate | FP delta |
|---|---:|---:|---:|---:|
| case_change | 44 | 0 | 0.00 | 0 |
| encoding | 44 | 31 | 0.70 | -1 |
| path_obfuscation | 44 | 24 | 0.55 | 0 |
| argument_reordering | 2 | 0 | 0.00 | 0 |
| field_splitting | 44 | 14 | 0.32 | 0 |
| alternate_binary | 3 | 3 | 1.00 | -1 |
| benign_padding | 44 | 0 | 0.00 | 0 |

Across 14 verified Sigma rules, 35 of 44 originally detected malicious records evade within edit budget 2. Attack success rate: 0.80.

Case changes do not evade, which matches the matcher's case-insensitive comparison. Encoding and path obfuscation cause most of the misses. Argument reordering applied to only 2 detected attacks, because most pair records have no multi-parameter query or multi-argument command line. Full per-rule table: [docs/sigma-evasion-benchmark.md](../sigma-evasion-benchmark.md).

## Limitations

- Telemetry is synthetic and small. A clean score on these packs is not a production false-positive rate.
- Encoding mutations assume the logged field keeps the encoded form. A proxy that decodes the path before logging would not show that form.
- Alternate-binary substitution changes the program name. It is a detector evasion, not a claim that the replacement binary is equivalent in every environment.
- Mutations are not checked for exploitability.
- Python detectors that complete some verified pairs are outside this Sigma evasion score.
- The repository test suite currently has one known failure on main: `tools/tests/test_benchmark.py::test_interleaved_detection_holds_and_no_fp`.
