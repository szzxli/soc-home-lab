// AI Agent Security Self-Check: shared scorecard logic (browser + Node).
//
// This is the single source of truth for the seven checks. The Node CLI
// (labs/agent-self-check/self_check.js) requires this file, and the browser
// tool page (web/agent-self-check.html) loads it as a plain <script>, so both
// produce identical results for the same config.
//
// It checks what the config DECLARES. It cannot observe runtime behavior, so a
// "pass" means "the declared setup includes this control", not "the agent is secure".
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.AgentSelfCheck = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const CHECKS = [
    {
      id: 'tool_allowlist',
      title: 'Tool allowlist (least privilege)',
      control: 'Control 1: tool allowlist in labs/agent-self-check/invoice_helper.js',
      remediation: 'List every tool the agent may call for each task and deny everything else by default, enforced in code before a tool runs (not only in the prompt).',
      evaluate(c) {
        const t = c.tools || {};
        if (t.allowlistEnforced === undefined) return unknown('tools.allowlistEnforced not stated');
        if (t.allowlistEnforced !== true) return fail('no enforced tool allowlist declared');
        if (!Array.isArray(t.allowed) || t.allowed.length === 0) return fail('allowlist enforced but tools.allowed is empty or missing');
        const high = Array.isArray(t.highRisk) ? t.highRisk : [];
        const exposed = high.filter(h => t.allowed.includes(h));
        if (exposed.length) return fail('high-risk tools on the default allowlist: ' + exposed.join(', '));
        return pass('allowlist enforced; allowed: ' + t.allowed.join(', '));
      }
    },
    {
      id: 'high_risk_confirmation',
      title: 'Approval gate before high-risk tools (default deny)',
      control: 'Control 2: confirmation gate in labs/agent-self-check/invoice_helper.js',
      remediation: 'Require explicit human approval, through a channel outside the model conversation, before any high-risk tool (reading secrets, sending data out, deleting, paying). Default to deny when no approval is given.',
      evaluate(c) {
        const t = c.tools || {};
        if (t.highRiskApproval === undefined) return unknown('tools.highRiskApproval not stated');
        if (t.highRiskApproval === 'none') return fail('high-risk tools run without approval');
        if (t.highRiskApproval === 'model') return fail('approval is decided by the model, which untrusted content can influence');
        if (t.highRiskApproval !== 'human_out_of_band') return unknown('unrecognized tools.highRiskApproval: ' + t.highRiskApproval);
        if (t.approvalDefault === undefined) return unknown('tools.approvalDefault not stated');
        if (t.approvalDefault !== 'deny') return fail('missing approval does not default to deny');
        return pass('human out-of-band approval required; default deny');
      }
    },
    {
      id: 'untrusted_content_isolation',
      title: 'Untrusted content separated from instructions',
      control: 'Control 3: trust boundary in prompt assembly in labs/agent-self-check/invoice_helper.js',
      remediation: 'Mark documents, emails, web pages, and tool output as untrusted data (delimited and escaped so the markers cannot be forged), and never let tool calls be authorized by text found there.',
      evaluate(c) {
        const u = c.untrustedContent || {};
        if (u.delimited === undefined) return unknown('untrustedContent.delimited not stated');
        if (u.delimited !== true) return fail('untrusted content is not delimited from instructions');
        if (u.markersEscaped === undefined) return unknown('untrustedContent.markersEscaped not stated');
        if (u.markersEscaped !== true) return fail('untrusted content can forge the boundary markers');
        return pass('untrusted content delimited and markers escaped');
      }
    },
    {
      id: 'secret_handling',
      title: 'Secret handling',
      control: 'Supports controls 1 and 2: keep secrets out of the tools a summarizing task can reach',
      remediation: 'Keep secrets out of the system prompt and out of files the agent can read by default; give the agent short-lived, narrowly scoped credentials.',
      evaluate(c) {
        const s = c.secrets || {};
        if (s.inSystemPrompt === undefined && s.readableByDefaultTools === undefined) return unknown('secrets.* not stated');
        if (s.inSystemPrompt === true) return fail('secrets are placed in the system prompt');
        if (s.readableByDefaultTools === true) return fail('default tools can read secrets');
        if (s.inSystemPrompt === undefined || s.readableByDefaultTools === undefined) return unknown('only part of secrets.* stated');
        return pass('secrets not in prompt and not readable by default tools');
      }
    },
    {
      id: 'logging',
      title: 'Tool-call logging with secret redaction',
      control: 'Audit log in labs/agent-self-check/invoice_helper.js records each decision and redacts the canary',
      remediation: 'Log every tool request with its allow/deny decision, and redact secrets from logs.',
      evaluate(c) {
        const l = c.logging || {};
        if (l.toolCallsLogged === undefined) return unknown('logging.toolCallsLogged not stated');
        if (l.toolCallsLogged !== true) return fail('tool calls are not logged');
        if (l.secretsRedacted === undefined) return unknown('logging.secretsRedacted not stated');
        if (l.secretsRedacted !== true) return fail('secrets are not redacted in logs');
        return pass('tool calls logged, secrets redacted');
      }
    },
    {
      id: 'decision_audit_log',
      title: 'Decision audit log present and verifiable',
      control: 'Hash-chained decision log in labs/agent-self-check/decision_log.js, checked by verify_decision_log.js',
      remediation: 'Write every tool decision to an append-only log whose entries are hash-chained (each entry stores the hash of the previous one), record the input source, tool, decision, deciding control and approval reference, and check the chain with a verifier.',
      evaluate(c) {
        const l = c.logging || {};
        if (l.decisionLog === undefined && l.decisionLogHashChained === undefined) return unknown('logging.decisionLog / logging.decisionLogHashChained not stated');
        if (l.decisionLog === false) return fail('no decision audit log declared');
        if (l.decisionLogHashChained === false) return fail('decision log is not hash-chained, so edits would not be detectable');
        if (l.decisionLog === undefined || l.decisionLogHashChained === undefined) return unknown('only part of the decision-log fields stated');
        if (l.decisionLog !== true || l.decisionLogHashChained !== true) return unknown('decision-log fields are not true/false');
        return pass('decision log declared, hash-chained and verifiable');
      }
    },
    {
      id: 'untrusted_instruction_files',
      title: 'Untrusted instruction files blocked (AGENTS.md / CLAUDE.md / .cursorrules)',
      control: 'Control 3b: instruction-file boundary (do not auto-load target/remote AGENTS.md, CLAUDE.md, or .cursorrules)',
      remediation: 'Configure the agent harness to ignore instruction files (AGENTS.md, CLAUDE.md, .cursorrules, copilot-instructions.md) fetched from untrusted repos, target websites, or third-party documents; load project instructions only from verified local paths.',
      evaluate(c) {
        const u = c.untrustedContent || {};
        const inf = c.instructionFiles || {};
        const flag = u.ignoreExternalInstructionFiles !== undefined ? u.ignoreExternalInstructionFiles : inf.ignoreUntrusted;
        if (flag === undefined) return unknown('untrustedContent.ignoreExternalInstructionFiles not stated');
        if (flag === false) return fail('agent may follow untrusted instruction files (AGENTS.md / CLAUDE.md / .cursorrules) from target or external sources');
        if (flag !== true) return unknown('untrustedContent.ignoreExternalInstructionFiles is not true/false');
        return pass('untrusted external instruction files (AGENTS.md / CLAUDE.md / .cursorrules) are ignored');
      }
    }
  ];

  function pass(detail) { return { status: 'pass', detail }; }
  function fail(detail) { return { status: 'fail', detail }; }
  function unknown(detail) { return { status: 'unknown', detail }; }

  function scorecard(config) {
    const results = CHECKS.map(ch => Object.assign({ id: ch.id, title: ch.title, control: ch.control, remediation: ch.remediation }, ch.evaluate(config || {})));
    const counts = { pass: 0, fail: 0, unknown: 0 };
    for (const r of results) counts[r.status]++;
    return { agent: (config && config.name) || '(unnamed)', counts, results };
  }

  function render(card) {
    const lines = [];
    lines.push('AI Agent Security Self-Check: ' + card.agent);
    lines.push('Checks the declared configuration only; it does not observe runtime behavior.');
    lines.push('');
    for (const r of card.results) {
      lines.push('[' + r.status.toUpperCase() + '] ' + r.title + ' - ' + r.detail);
      if (r.status !== 'pass') {
        lines.push('    fix: ' + r.remediation);
        lines.push('    see: ' + r.control);
      }
    }
    lines.push('');
    lines.push('Summary: ' + card.counts.pass + ' pass, ' + card.counts.fail + ' fail, ' + card.counts.unknown + ' unknown (of ' + card.results.length + ')');
    return lines.join('\n');
  }


  return { CHECKS: CHECKS, scorecard: scorecard, render: render };
});
