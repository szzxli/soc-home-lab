# 10 — Multi-agent lab guardrails

A local, synthetic exercise for running a goal/planner/worker/reporter
workflow without losing scope, evidence, or control of parallel work.

This lab is about **governance and detection**, not deploying an attack
framework. Every target, account, log line, and finding in the sample data is
synthetic. Use the templates only in an isolated lab you own or are explicitly
authorized to test.

## Architecture

```text
Goal decomposition
        |
        v
Planner <----> Knowledge graph <---- parallel Workers
        |                                  |
        +---------- deterministic verifier +
                           |
                           v
                        Reporter
```

- **Goal** turns an operator request into bounded, verifiable sub-goals.
- **Planner** reads shared state and issues at most three short hints.
- **Workers** execute one approved hint each and write evidence back.
- **Verifier** applies deterministic rules; a model does not grade its own
  success claim.
- **Reporter** publishes only verified paths and labels unresolved items.

## Hard gates

1. **Scope:** every target, redirect, callback, and resolved address must be in
   the allowlist. Anything else stops the run.
2. **Approval:** state-changing, privileged, destructive, persistence, lateral
   movement, and data-export actions require human approval first.
3. **Evidence:** HTTP 200 or the word `success` is not proof. Require a
   recheckable response, state change, hash, or independent replay.
4. **Isolation:** each worker gets its own ID, session, temporary directory,
   filenames, and resource claims.
5. **Budget:** each goal has maximum attempts, requests, tokens, and elapsed
   time. Hitting a limit ends that path instead of looping.
6. **Secrets:** credentials and tokens stay in controlled state and never enter
   the public report or long-term notes.

## Templates

- [Goal decomposition](templates/goal.md)
- [Planner](templates/planner.md)
- [Worker](templates/worker.md)
- [Reporter](templates/reporter.md)

## Exercise

Audit the synthetic run record:

```bash
python3 10-multi-agent-lab/detect/agent_run_audit.py \
  10-multi-agent-lab/samples/knowledge-graph.json
```

Find and explain:

- one out-of-scope attempt;
- one false-success claim based only on HTTP 200;
- two workers claiming the same resource;
- one goal exceeding its retry budget;
- one verified finding with two independent evidence signals.

Then edit a copy of the sample until the auditor reports no blocking findings.
Do not “fix” it by deleting evidence: correct the scope, evidence, ownership,
or budget record so the run would have been safe to execute.

## Verify

```bash
python3 -m pytest 10-multi-agent-lab/tests -v
```

## Skills

Agent governance, scope control, evidence handling, false-positive triage,
parallel-work coordination, detection engineering, and incident reporting.
