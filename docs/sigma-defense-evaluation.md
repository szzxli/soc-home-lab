# Sigma defense evaluation: hardened input normalization

Defense: Opt-in hardened input normalization before Sigma matching. Steps: percent-decoding repeated up to 3 times (including double encoding and %5c); lowercase case folding; path canonicalization (backslash to slash, repeated slashes collapsed, dot and dot-dot segments resolved); whitespace joining (spaces/tabs next to / removed, whitespace runs collapsed); alternate-binary aliases (/busybox -> /sh, /aria2c -> /curl). Because some rules key on the obfuscation markers themselves (%5c, backslash, ..), the hardened decision is the OR of the raw record and six normalized views: with and without resolving dot segments, with and without keeping backslashes, and with and without rejoining tokens split by an inserted space or tab (including a space inside a percent escape or next to a dot).

- Seed: 20261230
- Edit budgets: 1, 2, 3
- Definition: Attack success rate = originally detected malicious records (under the same mode) that the mode misses after some operator sequence of length <= budget, divided by originally detected malicious records. Per-operator rows use one operator application. Clean scores use the unmodified packs.
- Limit: The normalization steps were chosen with knowledge of these mutation operators, so this is an in-distribution defense test on synthetic telemetry, not evidence against unseen evasion techniques.

## Evasion attack success rate by edit budget (14 verified Sigma rules)

| Edit budget | Raw evaded / detected | Raw ASR | Hardened evaded / detected | Hardened ASR |
|---:|---:|---:|---:|---:|
| 1 | 35/44 | 0.7955 | 0/44 | 0.0000 |
| 2 | 35/44 | 0.7955 | 0/44 | 0.0000 |
| 3 | 35/44 | 0.7955 | 0/44 | 0.0000 |

## Per operator (one edit), raw vs hardened

| Operator | Raw applied | Raw evaded | Raw ASR | Hardened applied | Hardened evaded | Hardened ASR | Raw FP delta | Hardened FP delta |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| case_change | 44 | 0 | 0.0000 | 44 | 0 | 0.0000 | 0 | 0 |
| encoding | 44 | 31 | 0.7045 | 44 | 0 | 0.0000 | -1 | 0 |
| path_obfuscation | 44 | 24 | 0.5455 | 44 | 0 | 0.0000 | 0 | 0 |
| argument_reordering | 2 | 0 | 0.0000 | 2 | 0 | 0.0000 | 0 | 0 |
| field_splitting | 44 | 14 | 0.3182 | 44 | 0 | 0.0000 | 0 | 0 |
| alternate_binary | 3 | 3 | 1.0000 | 3 | 0 | 0.0000 | -1 | 0 |
| benign_padding | 44 | 0 | 0.0000 | 44 | 0 | 0.0000 | 0 | 0 |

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

Reproduce: python3 tools/sigma_defense_eval.py --check or make reproduce.
