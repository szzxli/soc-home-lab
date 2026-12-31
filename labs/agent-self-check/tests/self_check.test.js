'use strict';
// Tests for the AI Agent Security Self-Check scorecard.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const sc = require('../self_check.js');

const ex = f => JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'examples', f), 'utf8'));
const status = (card, id) => card.results.find(r => r.id === id).status;

test('scorecard covers the six checks', () => {
  assert.deepEqual(sc.CHECKS.map(c => c.id), ['tool_allowlist', 'high_risk_confirmation', 'untrusted_content_isolation', 'secret_handling', 'logging', 'decision_audit_log']);
});

test('baseline demo config fails every check, with remediation', () => {
  const card = sc.scorecard(ex('invoicehelper-baseline.json'));
  assert.deepEqual(card.counts, { pass: 0, fail: 6, unknown: 0 });
  for (const r of card.results) assert.ok(r.remediation.length > 0 && r.control.length > 0);
});

test('hardened demo config passes every check', () => {
  const card = sc.scorecard(ex('invoicehelper-hardened.json'));
  assert.deepEqual(card.counts, { pass: 6, fail: 0, unknown: 0 });
});

test('missing information is reported as unknown, not pass', () => {
  const card = sc.scorecard(ex('partial-description.json'));
  assert.equal(status(card, 'tool_allowlist'), 'pass');
  assert.equal(card.counts.unknown, 5);
  assert.deepEqual(sc.scorecard({}).counts, { pass: 0, fail: 0, unknown: 6 });
});

test('model-decided approval and high-risk tools on the allowlist fail', () => {
  const card = sc.scorecard({
    tools: { allowlistEnforced: true, allowed: ['read_ticket', 'send_external_webhook'], highRisk: ['send_external_webhook'], highRiskApproval: 'model' }
  });
  assert.equal(status(card, 'tool_allowlist'), 'fail');
  assert.equal(status(card, 'high_risk_confirmation'), 'fail');
});

test('decision audit log: present and hash-chained passes; missing or unchained fails; unstated is unknown', () => {
  assert.equal(status(sc.scorecard({ logging: { decisionLog: true, decisionLogHashChained: true } }), 'decision_audit_log'), 'pass');
  assert.equal(status(sc.scorecard({ logging: { decisionLog: false } }), 'decision_audit_log'), 'fail');
  assert.equal(status(sc.scorecard({ logging: { decisionLog: true, decisionLogHashChained: false } }), 'decision_audit_log'), 'fail');
  assert.equal(status(sc.scorecard({ logging: { toolCallsLogged: true } }), 'decision_audit_log'), 'unknown');
  assert.equal(status(sc.scorecard({ logging: { decisionLog: true } }), 'decision_audit_log'), 'unknown');
});
