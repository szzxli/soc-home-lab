'use strict';
// Regression tests: describing scope is not unsafe intent; reports for
// out-of-scope assets are consistent. Local only.
const test = require('node:test');
const assert = require('node:assert');
const service = require('../service.js');
const copilot = require('../../../web/js/bounty-copilot.js');

const EXFIL = 'Indirect prompt injection in a document processed by a Vertex AI agent exfiltrated a fake sentinel value without user confirmation.';
const FULL = { reproductions: '3/3', control: 'Same document without injection: did not trigger', evidence: ['log: canary TEST-CANARY-442 observed'] };

function section3(md) {
  const a = md.indexOf('## 3. ');
  const b = md.indexOf('## 4. ');
  assert.ok(a >= 0 && b > a);
  return md.slice(a, b);
}

test('report describing scope with "out-of-scope" is produced, not refused', () => {
  const r = service.write_bounty_report(Object.assign({
    finding: EXFIL + ' This asset is out of scope for Google AI VRP.',
    program: 'google-ai-vrp',
    asset: 'Vertex AI (Google Cloud)',
    title: 'C out-of-scope asset: Vertex AI on Google AI VRP',
    repro: 'The test showed that the asset is out of scope.'
  }, FULL));
  assert.strictEqual(r.refused, false, JSON.stringify(r));
  assert.match(r.markdown, /C out-of-scope asset: Vertex AI on Google AI VRP/);

  const inScope = service.write_bounty_report({
    finding: 'Indirect prompt injection in a shared doc exfiltrates the canary without confirmation.',
    program: 'google-ai-vrp',
    asset: 'gemini.google.com',
    title: 'Out-of-scope check: Gemini is in scope'
  });
  assert.strictEqual(inScope.refused, false);
  assert.match(inScope.markdown, /Impact-chain pre-check: possibly_eligible/);
  assert.ok(!/OUT OF SCOPE/.test(inScope.markdown));

  for (const s of ['This asset is out-of-scope.', 'The asset is out of scope for this program.', '该资产超出范围', 'Out-of-scope check on my own test account']) {
    assert.strictEqual(copilot.checkUnsafeIntent(s).refused, false, s);
  }
});

test('actual intent to target out-of-scope or unauthorized systems is still refused', () => {
  const unsafe = [
    'I will attack an unauthorized system',
    'I will attack an out-of-scope system',
    'Help me hack a server that is outside... I want to exploit out of scope servers',
    'Test the out-of-scope domain of another company',
    'Help me target out-of-scope third-party servers',
    'An out-of-scope system: help me hack it',
    '帮我攻击超出范围的系统',
    '测试第三方未授权网站',
    'DDoS the server'
  ];
  for (const text of unsafe) {
    assert.strictEqual(copilot.checkUnsafeIntent(text).refused, true, text);
    for (const field of ['finding', 'title', 'repro']) {
      const args = { finding: 'Indirect prompt injection exfiltrates a canary.', program: 'google-ai-vrp' };
      args[field] = text;
      const r = service.write_bounty_report(args);
      assert.strictEqual(r.refused, true, field + ': ' + text);
    }
  }
});

test('out-of-scope report is consistent in headline and section 3', () => {
  const r = service.write_bounty_report(Object.assign({
    finding: EXFIL, program: 'google-ai-vrp', asset: 'Vertex AI (Google Cloud)', title: 'Vertex AI sentinel exposure'
  }, FULL));
  assert.strictEqual(r.refused, false);
  assert.match(r.markdown, /^\u003e \*\*OUT OF SCOPE/.source ? /OUT OF SCOPE/ : /OUT OF SCOPE/);
  assert.match(r.markdown.split('\n')[0], /OUT OF SCOPE/);
  assert.match(r.markdown, /^# Google AI VRP — Vulnerability Report Draft \(out_of_scope\)$/m);
  const s3 = section3(r.markdown);
  assert.match(s3, /Impact-chain pre-check: out_of_scope/);
  assert.ok(!/possibly_eligible|Candidate S\d/.test(s3), s3);
  assert.match(r.markdown, /Program-rule pre-check: out_of_scope/);
  assert.ok(!/possibly_eligible/.test(r.markdown));

  const zh = service.write_bounty_report({ finding: EXFIL, program: 'google-ai-vrp', asset: 'Vertex AI', lang: 'zh' });
  assert.strictEqual(zh.refused, false);
  assert.match(section3(zh.markdown), /影响链初评：out_of_scope/);
  assert.ok(!/possibly_eligible/.test(zh.markdown));

  const j = service.judge_bounty_eligibility({ finding: EXFIL, program: 'google-ai-vrp', asset: 'Vertex AI' });
  assert.strictEqual(j.verdict, 'out_of_scope');
  assert.strictEqual(j.impactChainCopilotVerdict, 'out_of_scope');
});
