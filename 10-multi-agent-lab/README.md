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

## Agent security scorecard, monitor, and action gate

Score a supplied agent profile. The result includes a 0–100 score, grade,
findings, and a concrete fix for each finding:

```bash
python3 10-multi-agent-lab/detect/agent_security_scorecard.py \
  10-multi-agent-lab/samples/agent-profile-unsafe.json
```

An agent ID or endpoint link alone is **not** enough evidence to judge safety,
and this tool does not fetch or inspect a remote endpoint. Supply the agent's
authentication, tools, permissions, approval policy, logging, sandbox, rate
limits, and monitoring settings. Missing evidence is scored as a finding.

Gate a proposed action before a runtime or tool hook executes it:

```bash
python3 10-multi-agent-lab/detect/agent_security_scorecard.py \
  10-multi-agent-lab/samples/agent-profile-secure.json \
  --check-action 10-multi-agent-lab/samples/proposed-action-unsafe.json
```

The gate returns `ALLOW`, `ASK`, or `BLOCK`. Real-time interception requires
the agent runtime, tool wrapper, proxy, or hook to call this check before the
action runs; a scorecard by itself cannot stop a remote agent.

Watch a JSONL event stream for unsafe runtime behavior:

```bash
python3 10-multi-agent-lab/detect/agent_security_scorecard.py \
  --watch-events 10-multi-agent-lab/samples/agent-events.jsonl --once
```

Remove `--once` to keep polling the file as new events are appended.

## Verify

```bash
python3 -m pytest 10-multi-agent-lab/tests -v
```

## Skills

Agent governance, scope control, evidence handling, false-positive triage,
parallel-work coordination, detection engineering, and incident reporting.
