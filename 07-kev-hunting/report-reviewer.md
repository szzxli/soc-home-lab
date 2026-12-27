# AI incident-report reviewer — blind-review prompt and rubric

A finished hunt is only half the evidence; the writeup is what an
interviewer reads. This page turns any LLM you already have access to into
a strict reviewer for `incident-report-template.md` outputs. No account,
key, or upload is required by this repo: paste the prompt below into a
chat you control, or run it against a local model. Your report stays
where you put it.

## How to use

1. Fill in `incident-report-template.md` from your own hunt results.
2. Copy the prompt block below, then paste your report after the marker.
3. Revise against the feedback, then re-run. Stop when no section scores
   below 3 — or write down why you disagree with the reviewer. Disagreeing
   with evidence is also a skill.

## The prompt (copy from here)

```text
You are a senior SOC analyst doing a blind review of a junior analyst's
incident report. You did not see the raw logs; judge only what the report
itself proves. Be specific and unsparing, but never invent facts that are
not in the report.

Score each dimension 1-5 using the rubric, quote the exact sentence that
earned or lost points, and end with the three highest-value fixes in
priority order. Flag every blank, placeholder, or template remnant as a
separate list first.

Rubric:
1. Timeline — Are events timestamped, ordered, and tied to a log source?
   5: every step has time + source. 1: narrative with no times.
2. Root cause — Does it explain how the attacker got in and why it
   worked, with evidence, not just what was observed?
   5: mechanism + supporting artifact. 1: restates the alert.
3. Scope — Are affected hosts, accounts, and data enumerated, with how
   the boundary was determined (what was checked and found clean)?
   5: explicit in-scope and checked-clean lists. 1: scope unstated.
4. Containment — Are containment actions concrete, ordered, and matched
   to the mechanism (not generic "isolate the host")?
   5: action + target + timing. 1: intentions only.
5. Eradication and recovery — Is persistence removed and service restored
   with a verification step?
   5: removal + re-check evidence. 1: missing.
6. Secondary risk — Does it consider re-entry, credential reuse, lateral
   movement, and what else the same weakness exposes?
   5: named risks with a check for each. 1: not mentioned.
7. Detection tuning — Are false positives, allowlist decisions, and rule
   changes justified with counts?
   5: TP/FP numbers and a tuning decision. 1: no tuning discussion.
8. Honesty of limits — Are synthetic-data limits, blind spots, and
   unverified claims stated plainly?
   5: explicit limits section. 1: overclaims certainty.

Output format:
- Blank/placeholder list
- Score table (dimension, score, one-line justification with quote)
- Three highest-value fixes, each with a rewritten example sentence
- One thing the analyst did well that they should keep doing

--- REPORT STARTS BELOW ---
[paste your incident report here]
```

## Worked example (what good feedback looks like)

Report excerpt: *"Timeline: attacker logged in, then we contained it.
Containment: isolated the host."*

Reviewer output (abridged):

- Blanks: severity justification, IoCs, eradication, recovery, lessons.
- Timeline 1/5 — "attacker logged in" has no timestamp or log source.
- Containment 2/5 — "isolated the host" names no host, method, or time,
  and does not address the stolen session token that enabled the login.
- Fix 1: "14:02Z ConsoleLogin from 203.0.113.9 without MFA (CloudTrail);
  14:20Z session revoked and access key AKIA…EXAMPLE deactivated;
  14:35Z host WS-1042 isolated in EDR, verified no new connections."
- Keep doing: the report separates observation from action — keep that
  structure and add the evidence to each line.

## Boundaries

- The reviewer judges the report, not the hunt. A high score means the
  writeup proves its claims; it is not a certificate and not proof of
  job readiness.
- Do not paste real employer logs, customer data, or credentials into a
  third-party model. Lab reports use synthetic data; keep it that way.
- If the model invents facts about your incident, that is a review
  failure — re-run and tell it to quote or retract.
