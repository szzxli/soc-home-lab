# Run the loop: one narrow case, end to end

For an individual practitioner, the highest-value use of this repo is not
building an environment that looks like an enterprise SOC. It is turning one
small practice exercise into evidence a reviewer can check quickly — sample,
script, false-positive reasoning, and stated limits, all in one place.

The loop has four steps:

**Pick one narrow scenario → run a reproducible script or rule (with
false-positive exclusion) → write down the honest boundaries → package it as
a showable page and a reusable skill.**

## The four steps

| Step | What you do | What you produce | What it shows |
|---|---|---|---|
| 1. Pick a scenario | Choose one small, frequent Tier-1 action (a CloudTrail anomaly, a phishing header, a single Sigma rule) | One normal sample + one anomalous or noisy sample | You know what the real input looks like |
| 2. Triage it | Extract the key fields and apply rule logic in a script | A re-runnable `triage.py` (or equivalent) + a short output report | You can build tools, not just click through a console |
| 3. Write the boundaries | List 2–3 ways it can false-positive and what the rule does not cover | One page of limitations — start from [`templates/LIMITATIONS.md`](./templates/LIMITATIONS.md) | Engineering judgment and honesty about scope |
| 4. Package it | Put it on a static page (see [`web/`](./web/)) or export it as a standalone skill (see [`05-soc-skills/`](./05-soc-skills/)) | A link a reviewer can open + a reusable `SKILL.md` | The work is checkable without cloning and digging |

## Why this loop, in this order

- **Light input, no half-built lab.** One artifact — one log line set, one
  email header, one sample file, one single-event rule — plus a script with
  minimal dependencies. You finish a full round before infrastructure
  problems can eat the project.
- **Output matches how reviewers actually check.** A dashboard screenshot
  proves little. The loop ships the raw input sample, the script that
  re-runs on it, a structured conclusion, and the false positives you
  excluded — each piece independently verifiable.
- **Stated boundaries build trust.** Label the work honestly:
  **synthetic** (generated sample data, not a real incident), **lab**
  (run locally, not in production), **L2** (single-record logic, no
  cross-event correlation). Naming what it does not do removes the risk of
  being caught overstating it, and shows the rigor blue-team work depends on.
- **The skill is the compounding part.** Package the triage logic as a
  `SKILL.md` with an explicit input/output contract and refusal boundaries,
  and the next similar case — yours or an agent's — starts from a checked
  procedure instead of a blank prompt.

## Worked starting points in this repo

- Phishing header analysis: [`03-phishing-analysis-lab/`](./03-phishing-analysis-lab/)
  (offline walkthrough, header cheatsheet, report template).
- CloudTrail IOC triage: [`02-python-ioc-analyzer/`](./02-python-ioc-analyzer/)
  (analyzer script, synthetic samples, Sigma rules in
  [`02-python-ioc-analyzer/rules/`](./02-python-ioc-analyzer/rules/)).
- Single-event detection logic: pick any hunt pack in
  [`07-kev-hunting/`](./07-kev-hunting/), write your own detection against
  its synthetic log, then compare with the reference script.
- Skill packaging examples: [`05-soc-skills/skills/`](./05-soc-skills/skills/).

## Done means

One loop is done when a reviewer who has never seen your work can, from the
packaged page alone: see the input, re-run the script, read the conclusion,
and read what it does not cover. If any of those four needs you in the room
to explain, the loop is not finished yet.
