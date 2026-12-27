# Autonomous defensive flywheel: architecture and honest limits

Goal: a self-recursive defensive loop for this lab — new exploited
vulnerability in, tuned detection and evidence out — with a human gate
on anything that could block real traffic. "100% unattended" is a
theoretical limit, not a target: in production, a fully automatic
blocker eventually kills a core business flow. The engineering target
is 99% automated discovery, sample construction, and rule tuning, with
the final 1% — deploying an interception — confirmed by a person.

## The five modules

### 1. Adversarial sample construction (defensive side only)
- Running today: automated CISA KEV catalog monitoring and triage into
  hunt packs or intel-only notes with reasons.
- Boundary: this lab never builds or runs real exploits. Adversarial
  work happens at the synthetic-log layer — attack-shaped log lines,
  not attack tooling. Autonomous POC generation is out of scope.

### 2. Adaptive background noise
- Running today: `tools/noise_generator.py` mixes seeded, configurable
  benign CloudTrail/Sysmon/generic traffic into any lab log, with a
  truth sidecar so false-positive rate is measured exactly.
- Not built: generative (GAN/diffusion) noise learned from real SOC
  traffic. No real traffic dataset is available to this lab, and
  training one is a cost with no measured benefit yet. Template noise
  with configurable weights covers the tuning loop below.

### 3. Rule auto-tuning loop
- Running today: `tools/rule_tuner.py` takes a keyword/regex rule,
  labelled attack lines, and generated noise, then iterates —
  mining exclusion tokens from false positives, widening patterns for
  missed attacks — until recall and false-positive targets are met.
  Every step is deterministic and reported.
- Gate: the tuner outputs a proposed rule and a report. It never
  deploys. A person reviews before anything ships.

### 4. Execution evidence
- Running today: `tools/evidence_pack.py` bundles script + log +
  result into a SHA-256 hash-chained manifest; any later edit breaks
  verification.
- Honest limit: a local hash chain proves the bundle is unchanged
  since packing. It does not prove where or by whom it ran, and it is
  not a TEE/Nitro attestation. Cloud enclaves cost money this free lab
  does not spend.

### 5. Remediation
- Running today: hunt packs ship checklists and least-privilege
  guidance; the report reviewer (`07-kev-hunting/report-reviewer.md`)
  closes the write-up loop.
- Not built, deliberately: automatic hot-patching or policy push.
  A wrong automatic block is an outage. Remediation stays a reviewed
  change, generated as a proposal, applied by a person.

## Loop

```
new KEV entry -> triage -> synthetic attack lines + adaptive noise
      ^                              |
      |                              v
human gate (1%) <- tuned rule + evidence bundle <- rule tuner
```

## Risks stated plainly

- Synthetic logs are not production traffic; tuned rules still need
  validation against real telemetry before any blocking use.
- Template noise can be overfit: a rule tuned to zero false positives
  on generated noise may still fire on real benign behaviour.
- Self-attested evidence is weaker than third-party attestation; the
  hash chain raises tamper cost, it does not create trust from nothing.
