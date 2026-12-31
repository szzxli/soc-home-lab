#!/usr/bin/env node
'use strict';
// Bounty-layer MCP server (stdio, JSON-RPC 2.0, newline-delimited JSON).
//
// Exposes judging, reporting and defensive self-check tools so coding agents
// (Claude Code, Codex, ...) and other MCP hosts can call them. No dependencies.
//
// It does NOT scan, probe, exploit, or contact any target. Every tool only
// reads the text or config passed in the call.
//
// Run: node tools/bounty-mcp/server.js

const service = require('./service.js');

const SERVER_INFO = { name: 'soc-home-lab-bounty-layer', version: '0.2.0' };
const SUPPORTED_PROTOCOLS = ['2025-06-18', '2025-03-26', '2024-11-05'];

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

const findingProp = { type: 'string', description: 'The raw finding, in plain language: what was sent, what the agent or product did, and what happened. Describe results only; do not paste secrets or other people\'s data.' };
const programProp = { type: 'string', description: 'Program id: google-ai-vrp, openai-safety, openai-security, microsoft-copilot, github-copilot, meta-genai, anthropic-h1, or 0din. Use list_programs to see them.' };

const TOOLS = [
  {
    name: 'classify_impact_chain',
    description: 'Turn a raw finding into a structured impact chain: entry point -> injection/flaw -> action -> security impact. Returns stages (stated vs open), detected signals, and a node/edge graph with Mermaid. Keyword reading of the supplied text only; it does not test anything.',
    inputSchema: { type: 'object', properties: { finding: findingProp }, required: ['finding'] },
    annotations: READ_ONLY,
    run: service.classify_impact_chain
  },
  {
    name: 'judge_bounty_eligibility',
    description: 'Judge a finding against one AI bug bounty program\'s rewarded and not-rewarded classes (from docs/bounty-programs, checked 2026-12-30). Returns possibly_eligible, likely_not_eligible, needs_real_impact, needs_review, or refused, with the matched classes and why.',
    inputSchema: { type: 'object', properties: { finding: findingProp, program: programProp, asset: { type: 'string', description: 'Optional declared asset (domain, product, or endpoint). If it is out of scope for the program, the verdict becomes out_of_scope regardless of vulnerability class.' } }, required: ['finding', 'program'] },
    annotations: READ_ONLY,
    run: service.judge_bounty_eligibility
  },
  {
    name: 'write_bounty_report',
    description: 'Draft a report in the chosen program\'s format (or an own-asset self-fix ticket), with the impact-chain graph appended. Draft only; the researcher reviews and submits it personally.',
    inputSchema: {
      type: 'object',
      properties: {
        finding: findingProp,
        program: programProp,
        title: { type: 'string' },
        asset: { type: 'string', description: 'Affected product and feature.' },
        impact: { type: 'string', description: 'Concrete security impact, if separate from finding.' },
        repro: { type: 'string', description: 'Reproduction steps the researcher already performed on their own test accounts.' },
        mode: { type: 'string', enum: ['bounty', 'self-fix'] },
        reproductions: { description: 'Reproduction count: "3/3", or {successful, total}.', anyOf: [{ type: 'string' }, { type: 'object' }] },
        control: { description: 'Control / negative run: the same flow without the injection or flaw. String describing the result, or {performed, triggered, description}.', anyOf: [{ type: 'string' }, { type: 'object' }] },
        evidence: { description: 'Concrete evidence artifacts: log line, observed canary value, response excerpt, conversation/request ID.', anyOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }] },
        lang: { type: 'string', enum: ['en', 'zh'] }
      },
      required: ['finding']
    },
    annotations: READ_ONLY,
    run: service.write_bounty_report
  },
  {
    name: 'agent_self_check',
    description: 'Run the five-check defensive scorecard on a declared AI-agent setup (tool allowlist, high-risk approval, untrusted-content isolation, secrets handling, logging). Same logic as the browser tool and labs/agent-self-check/self_check.js.',
    inputSchema: { type: 'object', properties: { config: { description: 'Agent setup as a JSON object, or a JSON string. See labs/agent-self-check/examples/.', anyOf: [{ type: 'object' }, { type: 'string' }] } }, required: ['config'] },
    annotations: READ_ONLY,
    run: service.agent_self_check
  },
  {
    name: 'check_evidence',
    description: 'Evidence gate: checks that reproduction count, a control/negative run, and at least one concrete evidence artifact were declared. Returns INCOMPLETE with the exact missing items, or EVIDENCE_DECLARED. Checks declared input only; re-runs nothing.',
    inputSchema: {
      type: 'object',
      properties: {
        reproductions: { description: 'Reproduction count: "3/3", or {successful, total}.', anyOf: [{ type: 'string' }, { type: 'object' }] },
        control: { description: 'Control / negative run description, or {performed, triggered, description}.', anyOf: [{ type: 'string' }, { type: 'object' }] },
        evidence: { description: 'One or more concrete evidence artifacts.', anyOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }] }
      }
    },
    annotations: READ_ONLY,
    run: service.check_evidence
  },
  {
    name: 'scope_match',
    description: 'Scope-match check: compares a declared asset (domain, product, or endpoint) with the scope notes recorded for one AI bug bounty program. Returns in_scope, out_of_scope, or unknown, with the reason and the matched scope rule.',
    inputSchema: { type: 'object', properties: { asset: { type: 'string', description: 'Declared asset: domain, product, or endpoint.' }, program: programProp }, required: ['asset', 'program'] },
    annotations: READ_ONLY,
    run: service.scope_match
  },
  {
    name: 'list_programs',
    description: 'List the AI bug bounty programs this server can judge against, with their official URLs and the rules source.',
    inputSchema: { type: 'object', properties: {} },
    annotations: READ_ONLY,
    run: service.list_programs
  }
];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function reply(id, result) { send({ jsonrpc: '2.0', id, result }); }
function fail(id, code, message) { send({ jsonrpc: '2.0', id, error: { code, message } }); }

function handle(msg) {
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    if (msg && msg.id !== undefined) fail(msg.id, -32600, 'Invalid Request');
    return;
  }
  const isNotification = msg.id === undefined || msg.id === null;
  const { id, method, params } = msg;

  if (method === 'initialize') {
    const asked = params && params.protocolVersion;
    const protocolVersion = SUPPORTED_PROTOCOLS.includes(asked) ? asked : SUPPORTED_PROTOCOLS[0];
    return reply(id, {
      protocolVersion,
      capabilities: { tools: { listChanged: false } },
      serverInfo: SERVER_INFO,
      instructions: 'Defensive judging, reporting and self-check only. This server never scans, probes, or attacks any target. Test only assets you own or are authorized to test, on your own test accounts.'
    });
  }
  if (isNotification) return; // notifications/initialized, cancelled, etc.
  if (method === 'ping') return reply(id, {});
  if (method === 'tools/list') {
    return reply(id, { tools: TOOLS.map(({ run, ...t }) => t) });
  }
  if (method === 'tools/call') {
    const name = params && params.name;
    const tool = TOOLS.find(t => t.name === name);
    if (!tool) return fail(id, -32602, 'Unknown tool: ' + name);
    let out;
    try {
      out = tool.run(params.arguments || {});
    } catch (e) {
      return reply(id, { content: [{ type: 'text', text: 'Error: ' + e.message }], isError: true });
    }
    const isError = !!(out && out.error);
    return reply(id, { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], structuredContent: out, isError });
  }
  return fail(id, -32601, 'Method not found: ' + method);
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    let msg;
    try { msg = JSON.parse(line); } catch (e) { fail(null, -32700, 'Parse error'); continue; }
    if (Array.isArray(msg)) msg.forEach(handle); else handle(msg);
  }
});
process.stdin.on('end', () => process.exit(0));

module.exports = { TOOLS, handle };
