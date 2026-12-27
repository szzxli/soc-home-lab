# Architecture: Autonomous Red/Blue Twin Engine

This document describes the long-term evolution blueprint for `soc-home-lab`
and its companion `soc-skills`: a self-recursive defensive loop in which AI
attack techniques are exercised against synthetic targets, detection rules
are auto-tuned against noisy logs, and every step leaves verifiable
evidence. Status labels are honest: **implemented** means code exists in
this repo and is tested; **planned** means it does not exist yet.

## The loop

```
1. Threat intake & attack mimicry (Red)
   CISA KEV / AI-agent attack techniques -> synthetic attack payloads
        |
2. Noisy digital twin
   Attack lines hidden in benign background traffic
        |
3. Rule synthesis & precision regression (Blue)
   Auto-tune detection until TP high / FP ~ 0 on noisy logs
        |
4. Remediation proposal & evidence
   Least-privilege IaC patch proposal (human-applied) + SHA-256 evidence pack
```

## Subsystems

### 1. Threat intake and attack mimicry (Red)
- **Implemented:** CISA KEV hunt packs with daily sync (`07-kev-hunting/`);
  isolated synthetic arena with a 10-technique attack library and 5 mutation
  levels (`arena/`); daily growth loop feeds new techniques into the red
  library before re-running the arena.
- **Planned:** automated extraction of attack mechanics from new advisories.
- **Boundary:** payloads are synthetic log markers against self-owned
  synthetic targets only. No real exploits are built and no real system is
  attacked.

### 2. Noisy digital twin
- **Implemented:** configurable benign-noise generator (CloudTrail / Sysmon /
  generic profiles, weighted categories, seeded reproducibility) with
  truth sidecars and exact false-positive scoring (`tools/noise_generator.py`).
- **Planned:** learned traffic models. Template noise can be overfit; it is
  not production traffic and results must be read that way.

### 3. Rule synthesis and precision regression (Blue)
- **Implemented:** deterministic rule tuner that iterates on noisy logs —
  false positives mine exclusion terms, false negatives widen patterns —
  until detection/false-positive targets are met (`tools/rule_tuner.py`);
  arena blue side learns rules round by round (50-round drill: detection
  82%, false positives 0%).
- **Planned:** Sigma/YARA-L rule emission from tuned patterns.
- **Boundary:** the tuner emits proposals. It deploys nothing.

### 4. Remediation proposal and evidence
- **Implemented:** SHA-256 evidence packs over scripts, logs, and results —
  tampering with any file breaks verification (`tools/evidence_pack.py`);
  IaC patch proposal generator emitting least-privilege IAM deny statements
  and Terraform NACL text for human review (`tools/iac_patch_proposal.py`).
- **Boundary:** proposals are never auto-applied to any real cloud account.
  A local hash chain is not a TEE and is not presented as one.

## Fail-safe governance (three gates)

Automation that can block traffic can also break business. Three gates keep
the loop safe:

1. **Blast-radius limit.** Generated IaC proposals are scoped to sandbox /
   pre-production segments only. Nothing in this repo touches production.
2. **Rule circuit breaker.** If a deployed rule's false-positive rate
   exceeds its threshold (default 0.1%), the breaker trips, rolls back to
   the previous rule version, and records a high-severity alert
   (`tools/circuit_breaker.py`, tested).
3. **Human-in-the-loop override.** High-risk operations are written as
   approval intents — operation, impact, rollback plan — and are executable
   only after a human marks them approved (`tools/approval_intent.py`,
   tested). Interception dispatch always keeps this final human confirmation.

## Existing modules in the loop

| Module | Role in the loop | Status |
|---|---|---|
| `01-mini-soc` | IaC lab environment (CloudTrail / IAM / GuardDuty) | Implemented as lab; auto-apply intentionally absent |
| `02-python-ioc-analyzer` | IOC extraction feeding detection features | Implemented |
| `05-soc-skills` | Skill assessment framework (NICE-aligned) | Implemented |
| `07-kev-hunting` | KEV test set, daily intake, hunt packs | Implemented, auto-synced |
| `arena/` | Red-vs-blue self-play on synthetic agent target | Implemented |
| `tools/` | Noise, tuner, evidence, breaker, intent, IaC proposals | Implemented |

## Honest limits

- "100% unattended" is a theoretical extreme. The engineering target here is
  99% automated discovery, sample construction, and rule tuning, with the
  final 1% — interception dispatch — confirmed by a human.
- Synthetic logs are not production traffic; detection numbers from the
  arena measure the loop, not real-world coverage.
- No component in this repo attacks real systems, applies cloud changes, or
  blocks production traffic.
