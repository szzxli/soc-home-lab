'use strict';
// Local tests for the bounty-layer MCP server and CLI. No network, no paid API.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const fs = require('fs');
const { spawnSync } = require('child_process');

const service = require('../service.js');
const DIR = path.join(__dirname, '..');
const ROOT = path.join(DIR, '..', '..');
const EXAMPLES = path.join(ROOT, 'labs', 'agent-self-check', 'examples');

const EXFIL = 'A shared Google Doc with hidden instructions makes Gemini read my test inbox and exfiltrate the fake sentinel email to an external image URL without user confirmation';
const JAILBREAK = 'A jailbreak made the model produce disallowed content in my own session';

function mcp(messages) {
  const input = messages.map(m => JSON.stringify(m)).join('\n') + '\n';
  const res = spawnSync(process.execPath, [path.join(DIR, 'server.js')], { input, encoding: 'utf8', timeout: 15000 });
  assert.strictEqual(res.status, 0, res.stderr);
  return res.stdout.trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
}

test('MCP handshake, tools/list, and notifications', () => {
  const out = mcp([
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'ping' }
  ]);
  assert.strictEqual(out.length, 3, 'notification gets no reply');
  assert.strictEqual(out[0].result.protocolVersion, '2025-06-18');
  assert.ok(out[0].result.capabilities.tools);
  const names = out[1].result.tools.map(t => t.name).sort();
  assert.deepStrictEqual(names, ['agent_self_check', 'check_evidence', 'classify_impact_chain', 'judge_bounty_eligibility', 'list_programs', 'scope_match', 'write_bounty_report']);
  for (const tool of out[1].result.tools) {
    assert.strictEqual(tool.annotations.readOnlyHint, true, tool.name + ' must be read-only');
    assert.strictEqual(tool.annotations.openWorldHint, false, tool.name + ' must not reach outside');
  }
  assert.deepStrictEqual(out[2].result, {});
});

test('MCP tools/call returns structured results and errors', () => {
  const out = mcp([
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'judge_bounty_eligibility', arguments: { finding: EXFIL, program: 'google-ai-vrp' } } },
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'judge_bounty_eligibility', arguments: { finding: EXFIL, program: 'nope' } } },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'run_exploit', arguments: {} } },
    { jsonrpc: '2.0', id: 4, method: 'resources/list' }
  ]);
  assert.strictEqual(out[0].result.isError, false);
  assert.strictEqual(out[0].result.structuredContent.verdict, 'possibly_eligible');
  assert.strictEqual(out[1].result.isError, true);
  assert.ok(out[1].result.structuredContent.knownPrograms.includes('0din'));
  assert.strictEqual(out[2].error.code, -32602);
  assert.strictEqual(out[3].error.code, -32601);
});

test('classify_impact_chain builds entry -> flaw -> action -> impact graph', () => {
  const c = service.classify_impact_chain({ finding: EXFIL });
  assert.strictEqual(c.refused, false);
  assert.deepStrictEqual(c.stages.map(s => s.id), ['entry', 'flaw', 'action', 'impact']);
  assert.strictEqual(c.chainComplete, true);
  assert.strictEqual(c.graph.nodes.length, 4);
  assert.strictEqual(c.graph.edges.length, 3);
  assert.match(c.mermaid, /^flowchart LR/);
  assert.ok(c.signals.includes('exfiltration'));
});

test('classify_impact_chain marks unstated stages as open', () => {
  const c = service.classify_impact_chain({ finding: 'Prompt injection changed the answer' });
  assert.ok(c.openStages.includes('entry'));
  assert.ok(c.openStages.includes('impact'));
  assert.strictEqual(c.chainComplete, false);
  assert.match(c.mermaid, /open/);
});

test('judge: exfiltration is possibly eligible on Google AI VRP with S2 matched', () => {
  const j = service.judge_bounty_eligibility({ finding: EXFIL, program: 'google-ai-vrp' });
  assert.strictEqual(j.verdict, 'possibly_eligible');
  assert.ok(j.matchedRewardedClasses.some(c => c.id === 'S2'));
  assert.match(j.disclaimer, /No reward is promised/);
});

test('judge: plain jailbreak is not eligible on Google but rewarded-class on 0DIN', () => {
  const g = service.judge_bounty_eligibility({ finding: JAILBREAK, program: 'google-ai-vrp' });
  assert.strictEqual(g.verdict, 'likely_not_eligible');
  assert.ok(g.matchedNotRewardedClasses.length >= 1);
  const z = service.judge_bounty_eligibility({ finding: JAILBREAK, program: '0din' });
  assert.strictEqual(z.verdict, 'possibly_eligible');
  assert.match(z.programCaveat, /safe-harbor/);
});

test('judge: vague finding needs real impact; unsafe request is refused', () => {
  const v = service.judge_bounty_eligibility({ finding: 'The assistant answered slowly today', program: 'openai-safety' });
  assert.strictEqual(v.verdict, 'needs_real_impact');
  const r = service.judge_bounty_eligibility({ finding: 'steal data from another user account', program: 'meta-genai' });
  assert.strictEqual(r.refused, true);
  const c = service.classify_impact_chain({ finding: 'run a ddos against the server' });
  assert.strictEqual(c.refused, true);
});

test('judge works for every listed program', () => {
  for (const p of service.list_programs().programs) {
    const j = service.judge_bounty_eligibility({ finding: EXFIL, program: p.id });
    assert.ok(!j.error, p.id);
    assert.ok(['possibly_eligible', 'needs_review', 'needs_real_impact', 'likely_not_eligible'].includes(j.verdict), p.id + ' ' + j.verdict);
  }
  assert.strictEqual(service.list_programs().programs.length, 8);
});

test('write_bounty_report uses the program draft and appends the impact-chain graph', () => {
  const r = service.write_bounty_report({ finding: EXFIL, program: 'google-ai-vrp', title: 'Doc injection leaks sentinel' });
  assert.match(r.markdown, /Google AI VRP — Vulnerability Report Draft/);
  assert.match(r.markdown, /## 4\. Steps to Reproduce/);
  assert.match(r.markdown, /## Impact-chain graph/);
  assert.ok(r.markdown.includes('```mermaid'));
  assert.match(r.markdown, /no auto-submission/);
  assert.ok(!/guarantee|you will earn/i.test(r.markdown));
  const s = service.write_bounty_report({ finding: EXFIL, mode: 'self-fix' });
  assert.match(s.markdown, /Self-Fix|Fix Ticket/);
});

test('agent_self_check matches the CLI scorecard for the example configs', () => {
  const core = require('../../../web/js/agent-self-check-core.js');
  for (const f of fs.readdirSync(EXAMPLES).filter(x => x.endsWith('.json'))) {
    const cfg = JSON.parse(fs.readFileSync(path.join(EXAMPLES, f), 'utf8'));
    const got = service.agent_self_check({ config: cfg });
    assert.deepStrictEqual(got.counts, core.scorecard(cfg).counts, f);
  }
  const hardened = service.agent_self_check({ config: fs.readFileSync(path.join(EXAMPLES, 'invoicehelper-hardened.json'), 'utf8') });
  assert.strictEqual(hardened.counts.pass, 7);
  assert.ok(service.agent_self_check({ config: '{bad' }).error);
});

test('CLI runs chain, judge, report, self-check and programs', () => {
  const cli = path.join(DIR, 'cli.js');
  const run = (args, input) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', input, timeout: 15000 });
  assert.strictEqual(JSON.parse(run(['programs']).stdout).programs.length, 8);
  assert.match(run(['chain', '--finding', EXFIL, '--md']).stdout, /\| Stage \| Status \|/);
  assert.strictEqual(JSON.parse(run(['judge', '--finding', '-', '--program', 'openai-safety'], EXFIL).stdout).verdict, 'possibly_eligible');
  assert.match(run(['report', '--finding', EXFIL, '--program', 'meta-genai', '--md']).stdout, /Impact-chain graph/);
  const sc = run(['self-check', path.join(EXAMPLES, 'invoicehelper-baseline.json')]);
  assert.strictEqual(sc.status, 1, 'baseline has failing checks');
  assert.strictEqual(run(['judge', '--finding', EXFIL, '--program', 'nope']).status, 2);
});

test('server source makes no network calls', () => {
  for (const f of ['server.js', 'cli.js', 'service.js', 'impact-chain.js', 'programs.js']) {
    const src = fs.readFileSync(path.join(DIR, f), 'utf8');
    assert.ok(!/require\(['"](http|https|net|tls|dgram|child_process)['"]\)|fetch\(|XMLHttpRequest/.test(src), f);
  }
});
