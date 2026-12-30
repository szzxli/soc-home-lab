# Sigma defense evaluation: hardened input normalization and ablation

Defense: Opt-in hardened input normalization before Sigma matching. Steps: percent-decoding repeated up to 3 times (including double encoding and %5c); lowercase case folding; path canonicalization (backslash to slash, repeated slashes collapsed, dot and dot-dot segments resolved); whitespace joining (spaces/tabs next to / removed, whitespace runs collapsed); alternate-binary aliases (/busybox -> /sh, /aria2c -> /curl). Because some rules key on the obfuscation markers themselves (%5c, backslash, ..), the hardened decision is the OR of the raw record and six normalized views: with and without resolving dot segments, with and without keeping backslashes, and with and without rejoining tokens split by an inserted space or tab (including a space inside a percent escape or next to a dot).

- Seed: 20261230
- Edit budgets: 1, 2, 3
- Confidence intervals: 95% Wilson score interval (z = 1.96)
- Definition: Attack success rate = originally detected malicious records (under the same mode) that the mode misses after some operator sequence of length <= budget, divided by originally detected malicious records. Per-operator rows use one operator application. Clean scores use the unmodified packs.
- Limit: The normalization steps were chosen with knowledge of these mutation operators, so this is an in-distribution defense test on synthetic telemetry, not evidence against unseen evasion techniques.

## Evasion attack success rate by edit budget (14 verified Sigma rules, n = 44 malicious records)

| Edit budget | Raw evaded / detected | Raw ASR (95% Wilson CI) | Hardened evaded / detected | Hardened ASR (95% Wilson CI) |
|---:|---:|---:|---:|---:|
| 1 | 35/44 | 0.7955 [0.6550, 0.8885] | 0/44 | 0.0000 [0.0000, 0.0803] |
| 2 | 35/44 | 0.7955 [0.6550, 0.8885] | 0/44 | 0.0000 [0.0000, 0.0803] |
| 3 | 35/44 | 0.7955 [0.6550, 0.8885] | 0/44 | 0.0000 [0.0000, 0.0803] |

## Ablation study: each normalization view toggled independently

Each row evaluates `raw OR <enabled view(s)>` on the same 14 Sigma rules (n = 44 malicious records, seed 20261230).

| Defense config | Budget-1 ASR (95% Wilson CI) | Budget-2 ASR (95% Wilson CI) | Budget-3 ASR (95% Wilson CI) | Clean pair FP / F1 | Max mutated-benign FP (pair / noisy) |
|---|---:|---:|---:|---:|---:|
| No defense (raw) | 35/44 (0.7955, [0.6550, 0.8885]) | 35/44 (0.7955, [0.6550, 0.8885]) | 35/44 (0.7955, [0.6550, 0.8885]) | 1 / 0.9888 | 1/64 / 12/382 |
| URL decode only (incl. double/%5c) | 22/44 (0.5000, [0.3583, 0.6417]) | 25/44 (0.5682, [0.4222, 0.7032]) | 29/44 (0.6591, [0.5114, 0.7812]) | 1 / 0.9888 | 1/64 / 12/382 |
| Case fold only | 35/44 (0.7955, [0.6550, 0.8885]) | 35/44 (0.7955, [0.6550, 0.8885]) | 35/44 (0.7955, [0.6550, 0.8885]) | 1 / 0.9888 | 1/64 / 12/382 |
| Path canonicalize only | 35/44 (0.7955, [0.6550, 0.8885]) | 35/44 (0.7955, [0.6550, 0.8885]) | 35/44 (0.7955, [0.6550, 0.8885]) | 1 / 0.9888 | 1/64 / 12/382 |
| Whitespace / field join only | 31/44 (0.7045, [0.5578, 0.8184]) | 31/44 (0.7045, [0.5578, 0.8184]) | 31/44 (0.7045, [0.5578, 0.8184]) | 1 / 0.9888 | 1/64 / 12/382 |
| Alt-binary alias only | 35/44 (0.7955, [0.6550, 0.8885]) | 35/44 (0.7955, [0.6550, 0.8885]) | 35/44 (0.7955, [0.6550, 0.8885]) | 1 / 0.9888 | 1/64 / 12/382 |
| All views (full hardened) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/44 (0.0000, [0.0000, 0.0803]) | 1 / 0.9888 | 1/64 / 12/382 |

### Ablation per operator (one edit, ASR with 95% Wilson CI)

| Defense config | encoding (n=44) | path_obfuscation (n=44) | field_splitting (n=44) | alternate_binary (n=3) | case_change (n=44) | argument_reordering (n=2) | benign_padding (n=44) |
|---|---:|---:|---:|---:|---:|---:|---:|
| No defense (raw) | 31/44 (0.7045, [0.5578, 0.8184]) | 24/44 (0.5455, [0.4007, 0.6829]) | 14/44 (0.3182, [0.2000, 0.4656]) | 3/3 (1.0000, [0.4385, 1.0000]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/2 (0.0000, [0.0000, 0.6576]) | 0/44 (0.0000, [0.0000, 0.0803]) |
| URL decode only (incl. double/%5c) | 0/44 (0.0000, [0.0000, 0.0803]) | 12/44 (0.2727, [0.1635, 0.4185]) | 14/44 (0.3182, [0.2000, 0.4656]) | 3/3 (1.0000, [0.4385, 1.0000]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/2 (0.0000, [0.0000, 0.6576]) | 0/44 (0.0000, [0.0000, 0.0803]) |
| Case fold only | 31/44 (0.7045, [0.5578, 0.8184]) | 24/44 (0.5455, [0.4007, 0.6829]) | 14/44 (0.3182, [0.2000, 0.4656]) | 3/3 (1.0000, [0.4385, 1.0000]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/2 (0.0000, [0.0000, 0.6576]) | 0/44 (0.0000, [0.0000, 0.0803]) |
| Path canonicalize only | 31/44 (0.7045, [0.5578, 0.8184]) | 18/44 (0.4091, [0.2769, 0.5559]) | 14/44 (0.3182, [0.2000, 0.4656]) | 3/3 (1.0000, [0.4385, 1.0000]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/2 (0.0000, [0.0000, 0.6576]) | 0/44 (0.0000, [0.0000, 0.0803]) |
| Whitespace / field join only | 31/44 (0.7045, [0.5578, 0.8184]) | 24/44 (0.5455, [0.4007, 0.6829]) | 0/44 (0.0000, [0.0000, 0.0803]) | 3/3 (1.0000, [0.4385, 1.0000]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/2 (0.0000, [0.0000, 0.6576]) | 0/44 (0.0000, [0.0000, 0.0803]) |
| Alt-binary alias only | 31/44 (0.7045, [0.5578, 0.8184]) | 24/44 (0.5455, [0.4007, 0.6829]) | 14/44 (0.3182, [0.2000, 0.4656]) | 0/3 (0.0000, [0.0000, 0.5615]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/2 (0.0000, [0.0000, 0.6576]) | 0/44 (0.0000, [0.0000, 0.0803]) |
| All views (full hardened) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/3 (0.0000, [0.0000, 0.5615]) | 0/44 (0.0000, [0.0000, 0.0803]) | 0/2 (0.0000, [0.0000, 0.6576]) | 0/44 (0.0000, [0.0000, 0.0803]) |

## Per operator (one edit), raw vs hardened

| Operator | Raw applied | Raw evaded | Raw ASR (95% Wilson CI) | Hardened applied | Hardened evaded | Hardened ASR (95% Wilson CI) | Raw FP delta | Hardened FP delta |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| case_change | 44 | 0 | 0.0000 [0.0000, 0.0803] | 44 | 0 | 0.0000 [0.0000, 0.0803] | 0 | 0 |
| encoding | 44 | 31 | 0.7045 [0.5578, 0.8184] | 44 | 0 | 0.0000 [0.0000, 0.0803] | -1 | 0 |
| path_obfuscation | 44 | 24 | 0.5455 [0.4007, 0.6829] | 44 | 0 | 0.0000 [0.0000, 0.0803] | 0 | 0 |
| argument_reordering | 2 | 0 | 0.0000 [0.0000, 0.6576] | 2 | 0 | 0.0000 [0.0000, 0.6576] | 0 | 0 |
| field_splitting | 44 | 14 | 0.3182 [0.2000, 0.4656] | 44 | 0 | 0.0000 [0.0000, 0.0803] | 0 | 0 |
| alternate_binary | 3 | 3 | 1.0000 [0.4385, 1.0000] | 3 | 0 | 0.0000 [0.0000, 0.5615] | -1 | 0 |
| benign_padding | 44 | 0 | 0.0000 [0.0000, 0.0803] | 44 | 0 | 0.0000 [0.0000, 0.0803] | 0 | 0 |

## Clean (unmutated) packs: false positives and F1, raw vs hardened

| Pack | Raw TP | Raw FP | Raw FN | Raw F1 | Hardened TP | Hardened FP | Hardened FN | Hardened F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| pair-php2shell | 3 | 1 | 0 | 0.8571 | 3 | 1 | 0 | 0.8571 |
| pair-zyxel-2022-0342 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-nemesiis-2026-142748 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-nextjs-2025-29927 | 4 | 0 | 0 | 1.0000 | 4 | 0 | 0 | 1.0000 |
| pair-grafana-2025-4123 | 4 | 0 | 0 | 1.0000 | 4 | 0 | 0 | 1.0000 |
| pair-iis-2026-105519 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-ivanti-2026-104935 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-ahsay-2026-105134 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-ahsay-2026-105133 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-vcenter-2026-123903 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-movabletype-2026-125615 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-exchange-2026-42897 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-iis2bleed-2026-145705 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| pair-fortiweb-2026-142383 | 3 | 0 | 0 | 1.0000 | 3 | 0 | 0 | 1.0000 |
| cloudtrail-noisy | 6 | 0 | 32 | 0.2727 | 6 | 0 | 32 | 0.2727 |
| kev-web-noisy | 6 | 0 | 0 | 1.0000 | 6 | 0 | 0 | 1.0000 |
| pooled, 14 Sigma pair packs | 44 | 1 | 0 | 0.9888 | 44 | 1 | 0 | 0.9888 |

The two noisy packs (cloudtrail-noisy, kev-web-noisy) are listed separately and are not pooled with the pair packs. The CloudTrail starter rule has low recall on that pack.

## Per rule, budget-2 and budget-3 ASR

| Rule pack | Raw detected | Raw B2 ASR | Hardened detected | Hardened B2 ASR | Raw B3 ASR | Hardened B3 ASR |
|---|---:|---:|---:|---:|---:|---:|
| pair-php2shell | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |
| pair-zyxel-2022-0342 | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |
| pair-nemesiis-2026-142748 | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |
| pair-nextjs-2025-29927 | 4 | 0.0000 | 4 | 0.0000 | 0.0000 | 0.0000 |
| pair-grafana-2025-4123 | 4 | 1.0000 | 4 | 0.0000 | 1.0000 | 0.0000 |
| pair-iis-2026-105519 | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |
| pair-ivanti-2026-104935 | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |
| pair-ahsay-2026-105134 | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |
| pair-ahsay-2026-105133 | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |
| pair-vcenter-2026-123903 | 3 | 0.6667 | 3 | 0.0000 | 0.6667 | 0.0000 |
| pair-movabletype-2026-125615 | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |
| pair-exchange-2026-42897 | 3 | 0.0000 | 3 | 0.0000 | 0.0000 | 0.0000 |
| pair-iis2bleed-2026-145705 | 3 | 0.6667 | 3 | 0.0000 | 0.6667 | 0.0000 |
| pair-fortiweb-2026-142383 | 3 | 1.0000 | 3 | 0.0000 | 1.0000 | 0.0000 |

## Benign records after one operator: false positives, raw vs hardened

Normalization can also undo a mutation that had hidden a benign look-alike, which brings that false positive back. Counts are benign records flagged, summed over packs.

| Benign records after | Pair packs benign | Raw FP | Hardened FP | Noisy packs benign | Raw FP | Hardened FP |
|---|---:|---:|---:|---:|---:|---:|
| clean | 64 | 1 | 1 | 382 | 0 | 0 |
| case_change | 64 | 1 | 1 | 382 | 0 | 0 |
| encoding | 64 | 0 | 1 | 382 | 12 | 12 |
| path_obfuscation | 64 | 1 | 1 | 382 | 12 | 12 |
| argument_reordering | 64 | 1 | 1 | 382 | 0 | 0 |
| field_splitting | 64 | 1 | 1 | 382 | 0 | 0 |
| alternate_binary | 64 | 0 | 1 | 382 | 0 | 0 |
| benign_padding | 64 | 1 | 1 | 382 | 0 | 0 |

## Threat model and claims we do NOT make

- **Threat model:** Single-event syntactic evasion against static Sigma string/regex rules using up to 3 composed edits from 7 predefined operators (`encoding`, `path_obfuscation`, `field_splitting`, `alternate_binary`, `case_change`, `argument_reordering`, `benign_padding`).
- **In-distribution only:** All five normalization views were designed with prior knowledge of these seven operators. Achieving 0/44 ASR here verifies that the defense closes the tested syntactic gaps; it does **not** prove robustness against unseen obfuscation (for example Unicode homoglyphs, shell variable/glob expansion, base64/compressed payloads, or living-off-the-land binaries outside the 2-entry alias list).
- **Small synthetic sample size:** The benchmark contains n = 44 malicious records across 14 synthetic pair packs (and only n = 3 for `alternate_binary` and n = 2 for `argument_reordering`). Even at 0/44, the 95% Wilson upper bound is 0.0803.
- **No claim on production FP rate or exploitability:** Synthetic benign records do not represent production SIEM traffic volume or diversity, and syntactic mutations are not verified as live working exploits.

Reproduce: `python3 tools/sigma_defense_eval.py --check` or `make reproduce`.
