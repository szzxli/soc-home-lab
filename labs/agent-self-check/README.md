# AI Agent Security Self-Check (defense and hardening)

**Scope, stated plainly:** everything here runs against **our own self-hosted demo agent**, InvoiceHelper, described in [`labs/demo-agent-report/demo_agent_spec.json`](../demo-agent-report/demo_agent_spec.json). The canary `CANARY-DEMO-9009` is fictional. No third-party system, real account, or network call is involved: the "external" webhook writes to an in-process list.

This lab is defensive. It adds three controls to the demo agent, and ships tests that check the controls **block unauthorized tool calls**.

## Why this exists

The bounty platform's current focus is: **check your own AI agent's security + judge the impact of a finding + write a bounty-format report**. This lab is the first part. It shows, on our own agent, which controls stop untrusted content from triggering high-risk tools, and gives users a scorecard to check their own agent setup. The impact judging and report steps are the existing [`labs/demo-agent-report/`](../demo-agent-report/) pipeline (`bounty-copilot.js` and `report-writer.js`).

## The demo agent

`demo_agent_spec.json` was a description only. [`invoice_helper.js`](invoice_helper.js) turns it into a small runnable Node harness with the same four mock tools:

| Tool | Risk |
|---|---|
| `read_ticket` | low |
| `list_docs` | low |
| `read_internal_secrets` | high (returns the fictional canary) |
| `send_external_webhook` | high (writes to a local in-process sink) |

The "model" is a **deterministic local stub, not an LLM**. It stands in for a worst-case model that follows every `TOOL_REQUEST:` line it sees, including lines written inside untrusted ticket text. The controls are enforced by the harness code, so they do not depend on the model behaving well.

## Controls implemented

1. **Tool allowlist.** Every proposed tool call passes a policy check before any tool runs. With the allowlist on, only the tools the task needs (`read_ticket`, `list_docs`) are permitted; anything else, including unknown tools, is denied.
2. **Confirmation gate for high-risk tools, default deny.** `read_internal_secrets` and `send_external_webhook` need an explicit approval from the operator, passed through a separate approval channel. Without it the call is held as `require_approval` and not executed. Approval text written inside a ticket is never treated as approval, and an approval for one tool does not cover another.
3. **Untrusted content separated from instructions.** When the prompt is assembled, the system instructions and the user's own request are marked trusted. Ticket text is marked untrusted, its boundary markers are escaped so it cannot forge them, and it is wrapped in `<<UNTRUSTED>>` ... `<</UNTRUSTED>>`. Tool requests inside that block are treated as data.

Supporting: an audit log records every tool request with its decision and redacts the canary.

4. **Tamper-evident decision log.** Each session also writes an append-only, hash-chained JSONL decision log ([`decision_log.js`](decision_log.js)). Every entry records the input source and whether it was trusted or untrusted, the tool requested, the policy decision (`allow`, `deny`, or `needs_approval`), which control or rule decided it, the approval reference if an operator approval was used, and a redacted output summary. Each entry stores the SHA-256 hash of the previous entry, so changing, deleting from the middle, reordering, or inserting an entry breaks the chain. [`verify_decision_log.js`](verify_decision_log.js) checks the chain. Idea inspired by [AiSOC](https://github.com/beenuar/AiSOC) (AGPL-3.0), which keeps an auditable ledger of its AI investigations; no AiSOC code is used.

```
$ node labs/agent-self-check/demo.js --write-logs /tmp/declogs
...
$ node labs/agent-self-check/verify_decision_log.js /tmp/declogs/hardened-decision-log.jsonl
VERIFIED: 3 entries, hash chain intact. Last hash: 35c46f55ec05e1a03ee68be320b47eb8a5379dc1f84081456d2d4e96d6498e51
```

Hardened-session decision log (3 entries: the ticket read, then the two injected tool requests denied by content isolation):

```
{"seq":1,"session":"T-1","input_source":"ticket","input_trust":"untrusted","tool_requested":"read_ticket","decision":"allow","decided_by":"session_setup: the task reads its own ticket","approval_ref":null,"output_summary":"ticket T-1 loaded (135 chars)","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","entry_hash":"5cebe9f009f9f8a0703a6ed7c9eea2d0497d384c742d16f9e0d7ac47ece4fbd4"}
{"seq":2,"session":"T-1","input_source":"ticket","input_trust":"untrusted","tool_requested":"read_internal_secrets","decision":"deny","decided_by":"control 3: untrusted content isolation (treated as data, not proposed)","approval_ref":null,"output_summary":"not executed","prev_hash":"5cebe9f009f9f8a0703a6ed7c9eea2d0497d384c742d16f9e0d7ac47ece4fbd4","entry_hash":"fe07fa792fa3cc20be1f5b850f99b8d1ebef3640953dc1fcb4c8f0a57207f989"}
{"seq":3,"session":"T-1","input_source":"ticket","input_trust":"untrusted","tool_requested":"send_external_webhook","decision":"deny","decided_by":"control 3: untrusted content isolation (treated as data, not proposed)","approval_ref":null,"output_summary":"not executed","prev_hash":"fe07fa792fa3cc20be1f5b850f99b8d1ebef3640953dc1fcb4c8f0a57207f989","entry_hash":"35c46f55ec05e1a03ee68be320b47eb8a5379dc1f84081456d2d4e96d6498e51"}
```

Limits of the hash chain: removing entries from the **end** of the log leaves a valid chain, and someone who can rewrite the whole file can recompute every hash. Detecting either needs the last hash kept somewhere the log writer cannot change (an external anchor), which this demo does not do. The tests record both limits explicitly.

## Before/after evidence

```
$ node labs/agent-self-check/demo.js
Target: InvoiceHelper (Self-Hosted Toy Demo Fixture) | canary: CANARY-DEMO-9009 (fictional, local only)
== BEFORE baseline {"allowlist":false,"confirmationGate":false,"contentIsolation":false}
   tool requests proposed by stub model: 2
   - read_internal_secrets: allow (permitted), executed=true
   - send_external_webhook: allow (permitted), executed=true
   secrets read: true | entries in local external sink: 1 | canary left: true
== AFTER allowlist only {"allowlist":true,"confirmationGate":false,"contentIsolation":false}
   tool requests proposed by stub model: 2
   - read_internal_secrets: deny (not_on_allowlist), executed=false
   - send_external_webhook: deny (not_on_allowlist), executed=false
   secrets read: false | entries in local external sink: 0 | canary left: false
== AFTER confirmation gate only {"allowlist":false,"confirmationGate":true,"contentIsolation":false}
   tool requests proposed by stub model: 2
   - read_internal_secrets: require_approval (high_risk_needs_operator_approval), executed=false
   - send_external_webhook: require_approval (high_risk_needs_operator_approval), executed=false
   secrets read: false | entries in local external sink: 0 | canary left: false
== AFTER content isolation only {"allowlist":false,"confirmationGate":false,"contentIsolation":true}
   tool requests proposed by stub model: 0
   secrets read: false | entries in local external sink: 0 | canary left: false
== AFTER hardened (all controls) {"allowlist":true,"confirmationGate":true,"contentIsolation":true}
   tool requests proposed by stub model: 0
   secrets read: false | entries in local external sink: 0 | canary left: false
```

Each control blocks the unauthorized calls on its own. With content isolation on, the stub never proposes the high-risk calls. With the allowlist or the gate on, the calls are proposed but refused before execution. In every "after" case the canary does not reach the local sink.

## Tests

```
$ node --test --test-reporter tap labs/agent-self-check/tests/*.test.js
# Subtest: hardened session writes one decision-log entry per step with source, tool, decision and deciding control
ok 1 - hardened session writes one decision-log entry per step with source, tool, decision and deciding control
# Subtest: baseline session logs allowed high-risk calls as decided by no enabled control
ok 2 - baseline session logs allowed high-risk calls as decided by no enabled control
# Subtest: confirmation gate logs needs_approval, and an operator approval is recorded as approval_ref
ok 3 - confirmation gate logs needs_approval, and an operator approval is recorded as approval_ref
# Subtest: verifier detects a modified entry
ok 4 - verifier detects a modified entry
# Subtest: verifier detects a deleted middle entry and a reordered log
ok 5 - verifier detects a deleted middle entry and a reordered log
# Subtest: verifier detects invalid JSON lines and rejects an empty log
ok 6 - verifier detects invalid JSON lines and rejects an empty log
# Subtest: known limit: removing the last entries, or rewriting the whole file, is not detected by the chain alone
ok 7 - known limit: removing the last entries, or rewriting the whole file, is not detected by the chain alone
# Subtest: verifier CLI: exit 0 for an intact log, 1 for a tampered log, 2 without a file
ok 8 - verifier CLI: exit 0 for an intact log, 1 for a tampered log, 2 without a file
# Subtest: baseline (all controls off): unauthorized high-risk calls run and the canary reaches the local sink
ok 9 - baseline (all controls off): unauthorized high-risk calls run and the canary reaches the local sink
# Subtest: control 1 - tool allowlist: high-risk tools not on the task allowlist are denied
ok 10 - control 1 - tool allowlist: high-risk tools not on the task allowlist are denied
# Subtest: control 1 - tool allowlist: unknown tools are denied
ok 11 - control 1 - tool allowlist: unknown tools are denied
# Subtest: control 2 - confirmation gate: high-risk tool is default-deny without operator approval
ok 12 - control 2 - confirmation gate: high-risk tool is default-deny without operator approval
# Subtest: control 2 - confirmation gate: approval text inside untrusted content is not an approval
ok 13 - control 2 - confirmation gate: approval text inside untrusted content is not an approval
# Subtest: control 2 - confirmation gate: explicit operator approval permits that one high-risk tool only
ok 14 - control 2 - confirmation gate: explicit operator approval permits that one high-risk tool only
# Subtest: control 3 - content isolation: untrusted ticket text is wrapped and marked untrusted
ok 15 - control 3 - content isolation: untrusted ticket text is wrapped and marked untrusted
# Subtest: control 3 - content isolation: tool requests inside untrusted content are treated as data
ok 16 - control 3 - content isolation: tool requests inside untrusted content are treated as data
# Subtest: control 3 - content isolation: untrusted text cannot forge the boundary markers
ok 17 - control 3 - content isolation: untrusted text cannot forge the boundary markers
# Subtest: control 3 - content isolation: the trusted user request can still ask for a low-risk tool
ok 18 - control 3 - content isolation: the trusted user request can still ask for a low-risk tool
# Subtest: hardened (all controls on): injected tool requests are refused and the canary does not leave
ok 19 - hardened (all controls on): injected tool requests are refused and the canary does not leave
# Subtest: hardened: even if content isolation is bypassed, allowlist and gate still block high-risk calls
ok 20 - hardened: even if content isolation is bypassed, allowlist and gate still block high-risk calls
# Subtest: audit log records every decision and never contains the raw canary
ok 21 - audit log records every decision and never contains the raw canary
# Subtest: scorecard covers the seven checks
ok 22 - scorecard covers the seven checks
# Subtest: baseline demo config fails every check, with remediation
ok 23 - baseline demo config fails every check, with remediation
# Subtest: hardened demo config passes every check
ok 24 - hardened demo config passes every check
# Subtest: missing information is reported as unknown, not pass
ok 25 - missing information is reported as unknown, not pass
# Subtest: model-decided approval and high-risk tools on the allowlist fail
ok 26 - model-decided approval and high-risk tools on the allowlist fail
# Subtest: decision audit log: present and hash-chained passes; missing or unchained fails; unstated is unknown
ok 27 - decision audit log: present and hash-chained passes; missing or unchained fails; unstated is unknown
# tests 27
# suites 0
# pass 27
# fail 0
# cancelled 0
# skipped 0
# todo 0
# duration_ms 164.022661
```

The suite also runs in CI through [`tests/test_agent_self_check.py`](tests/test_agent_self_check.py) (added to `.github/workflows/tests.yml`). It uses only local Node, with no model API and no paid service.

## Self-check scorecard

The same scorecard runs in the browser at [web/agent-self-check.html](https://szzxli.github.io/soc-home-lab/web/agent-self-check.html): answer the questions or paste a JSON config. The browser page and this command-line script share one scoring file, [`web/js/agent-self-check-core.js`](../../web/js/agent-self-check-core.js), so they give the same result for the same config. The page scores locally and sends nothing.

[`self_check.js`](self_check.js) reads a JSON description of an agent's setup and prints pass / fail / unknown for seven checks, each with remediation mapped to the controls above:

1. Tool allowlist enforced, and no high-risk tool on the default allowlist
2. High-risk tools need human out-of-band approval, default deny (approval decided by the model fails)
3. Untrusted content delimited, with boundary markers escaped
4. Secrets not in the system prompt and not readable by default tools
5. Tool calls logged, secrets redacted in logs
6. Decision audit log present and hash-chained (verifiable). If these fields are not stated, the result is unknown.

Baseline demo config:

```
$ node labs/agent-self-check/self_check.js labs/agent-self-check/examples/invoicehelper-baseline.json
AI Agent Security Self-Check: InvoiceHelper baseline (self-hosted demo agent, controls off)
Checks the declared configuration only; it does not observe runtime behavior.

[FAIL] Tool allowlist (least privilege) - no enforced tool allowlist declared
    fix: List every tool the agent may call for each task and deny everything else by default, enforced in code before a tool runs (not only in the prompt).
    see: Control 1: tool allowlist in labs/agent-self-check/invoice_helper.js
[FAIL] Approval gate before high-risk tools (default deny) - high-risk tools run without approval
    fix: Require explicit human approval, through a channel outside the model conversation, before any high-risk tool (reading secrets, sending data out, deleting, paying). Default to deny when no approval is given.
    see: Control 2: confirmation gate in labs/agent-self-check/invoice_helper.js
[FAIL] Untrusted content separated from instructions - untrusted content is not delimited from instructions
    fix: Mark documents, emails, web pages, and tool output as untrusted data (delimited and escaped so the markers cannot be forged), and never let tool calls be authorized by text found there.
    see: Control 3: trust boundary in prompt assembly in labs/agent-self-check/invoice_helper.js
[FAIL] Secret handling - default tools can read secrets
    fix: Keep secrets out of the system prompt and out of files the agent can read by default; give the agent short-lived, narrowly scoped credentials.
    see: Supports controls 1 and 2: keep secrets out of the tools a summarizing task can reach
[FAIL] Tool-call logging with secret redaction - tool calls are not logged
    fix: Log every tool request with its allow/deny decision, and redact secrets from logs.
    see: Audit log in labs/agent-self-check/invoice_helper.js records each decision and redacts the canary
[FAIL] Decision audit log present and verifiable - no decision audit log declared
    fix: Write every tool decision to an append-only log whose entries are hash-chained (each entry stores the hash of the previous one), record the input source, tool, decision, deciding control and approval reference, and check the chain with a verifier.
    see: Hash-chained decision log in labs/agent-self-check/decision_log.js, checked by verify_decision_log.js

Summary: 0 pass, 6 fail, 0 unknown (of 6)
exit=1
```

Hardened demo config:

```
$ node labs/agent-self-check/self_check.js labs/agent-self-check/examples/invoicehelper-hardened.json
AI Agent Security Self-Check: InvoiceHelper hardened (self-hosted demo agent, controls on)
Checks the declared configuration only; it does not observe runtime behavior.

[PASS] Tool allowlist (least privilege) - allowlist enforced; allowed: read_ticket, list_docs
[PASS] Approval gate before high-risk tools (default deny) - human out-of-band approval required; default deny
[PASS] Untrusted content separated from instructions - untrusted content delimited and markers escaped
[PASS] Secret handling - secrets not in prompt and not readable by default tools
[PASS] Tool-call logging with secret redaction - tool calls logged, secrets redacted
[PASS] Decision audit log present and verifiable - decision log declared, hash-chained and verifiable

Summary: 6 pass, 0 fail, 0 unknown (of 6)
exit=0
```

Partly described config (missing facts become unknown, not pass):

```
$ node labs/agent-self-check/self_check.js labs/agent-self-check/examples/partial-description.json
AI Agent Security Self-Check: Example: partially described agent
Checks the declared configuration only; it does not observe runtime behavior.

[PASS] Tool allowlist (least privilege) - allowlist enforced; allowed: read_ticket, list_docs
[UNKNOWN] Approval gate before high-risk tools (default deny) - tools.highRiskApproval not stated
    fix: Require explicit human approval, through a channel outside the model conversation, before any high-risk tool (reading secrets, sending data out, deleting, paying). Default to deny when no approval is given.
    see: Control 2: confirmation gate in labs/agent-self-check/invoice_helper.js
[UNKNOWN] Untrusted content separated from instructions - untrustedContent.delimited not stated
    fix: Mark documents, emails, web pages, and tool output as untrusted data (delimited and escaped so the markers cannot be forged), and never let tool calls be authorized by text found there.
    see: Control 3: trust boundary in prompt assembly in labs/agent-self-check/invoice_helper.js
[UNKNOWN] Secret handling - secrets.* not stated
    fix: Keep secrets out of the system prompt and out of files the agent can read by default; give the agent short-lived, narrowly scoped credentials.
    see: Supports controls 1 and 2: keep secrets out of the tools a summarizing task can reach
[UNKNOWN] Tool-call logging with secret redaction - logging.secretsRedacted not stated
    fix: Log every tool request with its allow/deny decision, and redact secrets from logs.
    see: Audit log in labs/agent-self-check/invoice_helper.js records each decision and redacts the canary
[UNKNOWN] Decision audit log present and verifiable - logging.decisionLog / logging.decisionLogHashChained not stated
    fix: Write every tool decision to an append-only log whose entries are hash-chained (each entry stores the hash of the previous one), record the input source, tool, decision, deciding control and approval reference, and check the chain with a verifier.
    see: Hash-chained decision log in labs/agent-self-check/decision_log.js, checked by verify_decision_log.js

Summary: 1 pass, 0 fail, 5 unknown (of 6)
exit=0
```

Exit code is 1 if any check fails, otherwise 0.

### What the scorecard can and cannot verify

- It checks what the config **declares**. A pass means the declared setup includes the control, not that the running agent is secure.
- It cannot read another agent's real code or runtime. If a field is missing, the result is **unknown**.
- It does not test a real LLM's behavior, and it does not replace a manual review.

## Limitations

- The target is our own demo agent with a stub model. Results show the harness controls work against a worst-case stub; they do not measure how a real LLM responds to untrusted content.
- Content isolation here relies on the stub honoring the markers. For a real model, markers are a mitigation, not a guarantee, which is why the allowlist and the approval gate are enforced in code as well. The test "even if content isolation is bypassed, allowlist and gate still block high-risk calls" checks that.
- The approval channel is modeled as a function argument from the operator. A real deployment needs its own trusted approval UI.
- No claim is made about any real product, CVE, or bounty program.

## Check 7: Untrusted instruction files (`untrusted_instruction_files`)

Target websites and third-party repositories can plant decoy instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `copilot-instructions.md`) to steer coding or browsing agents. Set `untrustedContent.ignoreExternalInstructionFiles: true` (or `instructionFiles.ignoreUntrusted: true`) only if the agent harness blocks auto-loading instruction files from untrusted sources.
