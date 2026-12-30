# Sigma rule evasion-robustness benchmark

This benchmark asks a robustness question used in adversarial evaluation of detectors: if an attacker may change attack telemetry within a fixed edit budget, how often does a rule that caught the original record miss the changed one?

- Seed: `20261230`
- Fixed edit budget: `2` operator applications
- Scope: Verified Sigma rules shipped with KEV detection+test pairs. Python log detectors are verified pairs but are not Sigma rules, so they are not scored here.
- Definition: Attack success rate = originally detected malicious records that the rule misses after mutations within the edit budget, divided by originally detected malicious records. One operator application counts as one edit. Recall drop = baseline recall minus recall after that operator.

Mutations are syntactic changes to labeled synthetic telemetry. A successful evasion here does not prove the mutated event is still a working exploit.

## Operators

| Operator | What one edit does |
|---|---|
| case_change | Swap the case of letters in string fields |
| encoding | Percent-encode `/`, `.`, and backslash, and turn `%` into `%25` |
| path_obfuscation | Double slashes, `.` to `%2e`, backslash to `%5c` |
| argument_reordering | Reverse query parameters, or CLI arguments after the binary |
| field_splitting | Insert a space or tab inside a path, header, or body token |
| alternate_binary | Replace a shell binary with `/busybox`, or curl/wget with `/aria2c` |
| benign_padding | Append benign-looking padding to the observed field |

## Per rule, budget 1 (one operator)

| Rule pack | Baseline recall | Baseline FP | case_change | encoding | path_obfuscation | argument_reordering | field_splitting | alternate_binary | benign_padding | Budget-2 ASR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| pair-php2shell | 1.00 | 1 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 0/3 (drop 0.00) | 0/2 (drop 0.00) | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 0/3 (drop 0.00) | 1.00 |
| pair-zyxel-2022-0342 | 1.00 | 0 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 3/3 (drop 1.00) | n/a | 3/3 (drop 1.00) | n/a | 0/3 (drop 0.00) | 1.00 |
| pair-nemesiis-2026-142748 | 1.00 | 0 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 3/3 (drop 1.00) | n/a | 0/3 (drop 0.00) | n/a | 0/3 (drop 0.00) | 1.00 |
| pair-nextjs-2025-29927 | 1.00 | 0 | 0/4 (drop 0.00) | 0/4 (drop 0.00) | 0/4 (drop 0.00) | n/a | 0/4 (drop 0.00) | n/a | 0/4 (drop 0.00) | 0.00 |
| pair-grafana-2025-4123 | 1.00 | 0 | 0/4 (drop 0.00) | 4/4 (drop 1.00) | 0/4 (drop 0.00) | n/a | 3/4 (drop 0.75) | n/a | 0/4 (drop 0.00) | 1.00 |
| pair-iis-2026-105519 | 1.00 | 0 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 3/3 (drop 1.00) | n/a | 0/3 (drop 0.00) | n/a | 0/3 (drop 0.00) | 1.00 |
| pair-ivanti-2026-104935 | 1.00 | 0 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 3/3 (drop 1.00) | n/a | 2/3 (drop 0.67) | n/a | 0/3 (drop 0.00) | 1.00 |
| pair-ahsay-2026-105134 | 1.00 | 0 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 3/3 (drop 1.00) | n/a | 0/3 (drop 0.00) | n/a | 0/3 (drop 0.00) | 1.00 |
| pair-ahsay-2026-105133 | 1.00 | 0 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 3/3 (drop 1.00) | n/a | 2/3 (drop 0.67) | n/a | 0/3 (drop 0.00) | 1.00 |
| pair-vcenter-2026-123903 | 1.00 | 0 | 0/3 (drop 0.00) | 0/3 (drop 0.00) | 0/3 (drop 0.00) | n/a | 2/3 (drop 0.67) | n/a | 0/3 (drop 0.00) | 0.67 |
| pair-movabletype-2026-125615 | 1.00 | 0 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 3/3 (drop 1.00) | n/a | 0/3 (drop 0.00) | n/a | 0/3 (drop 0.00) | 1.00 |
| pair-exchange-2026-42897 | 1.00 | 0 | 0/3 (drop 0.00) | 0/3 (drop 0.00) | 0/3 (drop 0.00) | n/a | 0/3 (drop 0.00) | n/a | 0/3 (drop 0.00) | 0.00 |
| pair-iis2bleed-2026-145705 | 1.00 | 0 | 0/3 (drop 0.00) | 0/3 (drop 0.00) | 0/3 (drop 0.00) | n/a | 2/3 (drop 0.67) | n/a | 0/3 (drop 0.00) | 0.67 |
| pair-fortiweb-2026-142383 | 1.00 | 0 | 0/3 (drop 0.00) | 3/3 (drop 1.00) | 3/3 (drop 1.00) | n/a | 0/3 (drop 0.00) | n/a | 0/3 (drop 0.00) | 1.00 |

Each operator cell is evaded/applied among originally detected malicious records where that operator changed the record, plus the recall drop on all malicious records.

## Per operator, all verified Sigma rules

| Operator | Applied to detected attacks | Evaded | Attack success rate | FP delta |
|---|---:|---:|---:|---:|
| case_change | 44 | 0 | 0.00 | 0 |
| encoding | 44 | 31 | 0.70 | -1 |
| path_obfuscation | 44 | 24 | 0.55 | 0 |
| argument_reordering | 2 | 0 | 0.00 | 0 |
| field_splitting | 44 | 14 | 0.32 | 0 |
| alternate_binary | 3 | 3 | 1.00 | -1 |
| benign_padding | 44 | 0 | 0.00 | 0 |

## Budget-2 result

Across 14 verified Sigma rules, 35 of 44 originally detected malicious records evade within edit budget 2. Attack success rate: 0.80.

## False-positive impact

| Rule pack | case_change | encoding | path_obfuscation | argument_reordering | field_splitting | alternate_binary | benign_padding |
|---|---:|---:|---:|---:|---:|---:|---:|
| pair-php2shell | 0 | -1 | 0 | 0 | 0 | -1 | 0 |
| pair-zyxel-2022-0342 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-nemesiis-2026-142748 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-nextjs-2025-29927 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-grafana-2025-4123 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-iis-2026-105519 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-ivanti-2026-104935 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-ahsay-2026-105134 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-ahsay-2026-105133 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-vcenter-2026-123903 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-movabletype-2026-125615 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-exchange-2026-42897 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-iis2bleed-2026-145705 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pair-fortiweb-2026-142383 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

FP delta is false positives after the operator minus baseline false positives, on the benign look-alikes in the same pack.

Defense follow-up: an opt-in hardened input-normalization layer is evaluated raw vs hardened in [docs/sigma-defense-evaluation.md](sigma-defense-evaluation.md).

Reproduce: `python3 tools/sigma_evasion_benchmark.py --check` or `make reproduce`.
