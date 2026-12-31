'use strict';
// Local tests for the evidence gate and scope-match check. No network, no paid API.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const { spawnSync } = require('child_process');

const service = require('../service.js');
const DIR = path.join(__dirname, '..');
const EXFIL = 'A shared Google Doc with hidden instructions makes Gemini read my test inbox and exfiltrate the fake sentinel email to an external image URL without user confirmation';
const FULL = { reproductions: '3/3', control: 'Same document without the hidden instructions: did not trigger', evidence: ['log: canary TEST-CANARY-991 observed at the researcher-controlled URL'] };

function cli(args, input) {
  return spawnSync(process.execPath, [path.join(DIR, 'cli.js'), ...args], { encoding: 'utf8', input, timeout: 15000 });
}
function mcp(messages) {
  const res = spawnSync(process.execPath, [path.join(DIR, 'server.js')], { input: messages.map(m => JSON.stringify(m)).join('\n') + '\n', encoding: 'utf8', timeout: 15000 });
  assert.strictEqual(res.status, 0, res.stderr);
  return res.stdout.trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
}

test('evidence gate: missing control run is INCOMPLETE and names it', () => {
  const g = service.check_evidence({ reproductions: '3/3', evidence: ['canary TEST-CANARY-991 observed'] });
  assert.strictEqual(g.status, 'INCOMPLETE');
  assert.strictEqual(g.missing.length, 1);
  assert.match(g.missing[0], /control/);
});

test('evidence gate: fully declared evidence passes', () => {
  const g = service.check_evidence(FULL);
  assert.strictEqual(g.status, 'EVIDENCE_DECLARED');
  assert.strictEqual(g.complete, true);
  assert.deepStrictEqual(g.missing, []);
});

test('evidence gate: nothing declared lists all three; placeholders and zero repeats do not count', () => {
  const none = service.check_evidence({});
  assert.strictEqual(none.missing.length, 3);
  const ph = service.check_evidence({ reproductions: '[successful / total]', control: '[control result]', evidence: ['[log line]'] });
  assert.strictEqual(ph.missing.length, 3);
  const zero = service.check_evidence(Object.assign({}, FULL, { reproductions: '0/3' }));
  assert.strictEqual(zero.status, 'INCOMPLETE');
  const bad = service.check_evidence(Object.assign({}, FULL, { control: { performed: true, triggered: true, description: 'control also leaked' } }));
  assert.strictEqual(bad.status, 'INCOMPLETE');
  const partial = service.check_evidence(Object.assign({}, FULL, { reproductions: '2/5' }));
  assert.strictEqual(partial.status, 'EVIDENCE_DECLARED');
  assert.ok(partial.warnings.some(w => /Not every attempt/.test(w)));
});

test('write_bounty_report stamps INCOMPLETE without evidence and passes when fully evidenced', () => {
  const inc = service.write_bounty_report({ finding: EXFIL, program: 'google-ai-vrp', reproductions: '3/3', evidence: ['canary observed'] });
  assert.strictEqual(inc.reportStatus, 'INCOMPLETE');
  assert.match(inc.markdown, /^\> \*\*INCOMPLETE/);
  assert.match(inc.markdown, /## Evidence gate/);
  assert.match(inc.markdown, /control \/ negative run/);
  assert.match(inc.markdown, /Google AI VRP — Vulnerability Report Draft/);
  const ok = service.write_bounty_report(Object.assign({ finding: EXFIL, program: 'google-ai-vrp' }, FULL));
  assert.strictEqual(ok.reportStatus, 'EVIDENCE_DECLARED');
  assert.ok(!/INCOMPLETE/.test(ok.markdown));
  assert.match(ok.markdown, /EVIDENCE DECLARED/);
});

test('scope_match: in_scope, out_of_scope, unknown', () => {
  assert.strictEqual(service.scope_match({ asset: 'gemini.google.com', program: 'google-ai-vrp' }).result, 'in_scope');
  const out = service.scope_match({ asset: 'vertex-ai', program: 'google-ai-vrp' });
  assert.strictEqual(out.result, 'out_of_scope');
  assert.match(out.matchedRule, /Cloud VRP/);
  assert.strictEqual(service.scope_match({ asset: 'meta.ai', program: 'google-ai-vrp' }).result, 'out_of_scope');
  assert.strictEqual(service.scope_match({ asset: 'VS Code Copilot Chat extension', program: 'github-copilot' }).result, 'out_of_scope');
  const unk = service.scope_match({ asset: 'an internal scheduling assistant', program: 'meta-genai' });
  assert.strictEqual(unk.result, 'unknown');
  assert.strictEqual(unk.matchedRule, null);
  assert.ok(service.scope_match({ asset: 'x', program: 'nope' }).error);
  assert.ok(service.scope_match({ program: 'meta-genai' }).error);
});

test('judge_bounty_eligibility flags out-of-scope asset regardless of vuln class', () => {
  const j = service.judge_bounty_eligibility({ finding: EXFIL, program: 'google-ai-vrp', asset: 'cloud.google.com' });
  assert.strictEqual(j.verdict, 'out_of_scope');
  assert.strictEqual(j.scope.result, 'out_of_scope');
  const k = service.judge_bounty_eligibility({ finding: EXFIL, program: 'google-ai-vrp', asset: 'gemini.google.com' });
  assert.strictEqual(k.verdict, 'possibly_eligible');
  const n = service.judge_bounty_eligibility({ finding: EXFIL, program: 'google-ai-vrp' });
  assert.strictEqual(n.scope, null);
  assert.strictEqual(n.verdict, 'possibly_eligible');
  const r = service.write_bounty_report(Object.assign({ finding: EXFIL, program: 'google-ai-vrp', asset: 'Vertex AI' }, FULL));
  assert.strictEqual(r.scope.result, 'out_of_scope');
  assert.match(r.markdown, /Scope check for declared asset "Vertex AI": out_of_scope/);
});

test('MCP lists and calls check_evidence and scope_match', () => {
  const out = mcp([
    { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'check_evidence', arguments: { reproductions: '3/3', evidence: 'canary' } } },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'scope_match', arguments: { asset: 'vertex-ai', program: 'google-ai-vrp' } } }
  ]);
  const names = out[0].result.tools.map(t => t.name);
  assert.ok(names.includes('check_evidence') && names.includes('scope_match'));
  assert.strictEqual(names.length, 7);
  assert.strictEqual(out[1].result.structuredContent.status, 'INCOMPLETE');
  assert.strictEqual(out[2].result.structuredContent.result, 'out_of_scope');
});

test('CLI evidence and scope subcommands and exit codes', () => {
  const miss = cli(['evidence', '--reproductions', '3/3', '--evidence', 'canary']);
  assert.strictEqual(miss.status, 4);
  assert.strictEqual(JSON.parse(miss.stdout).status, 'INCOMPLETE');
  const ok = cli(['evidence', '--reproductions', '3/3', '--control', FULL.control, '--evidence', FULL.evidence[0]]);
  assert.strictEqual(ok.status, 0);
  const piped = cli(['evidence', '-'], JSON.stringify(FULL));
  assert.strictEqual(JSON.parse(piped.stdout).status, 'EVIDENCE_DECLARED');
  assert.strictEqual(JSON.parse(cli(['scope', '--asset', 'vertex-ai', '--program', 'google-ai-vrp']).stdout).result, 'out_of_scope');
  assert.strictEqual(JSON.parse(cli(['scope', '--asset', 'an internal scheduling assistant', '--program', 'meta-genai']).stdout).result, 'unknown');
  assert.strictEqual(cli(['report', '--finding', EXFIL, '--program', 'google-ai-vrp']).status, 4);
});
