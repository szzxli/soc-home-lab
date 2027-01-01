'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { analyzeTrapmanLog, computeMazeDepth } = require('../analyze_trapman.js');

const SAMPLE = path.join(__dirname, '..', 'samples', 'trapman-sim-events.jsonl');

test('analyzes committed Trapman simulator sample (60 events, depth >= 2, ai_agent)', () => {
  const text = fs.readFileSync(SAMPLE, 'utf8');
  const report = analyzeTrapmanLog(text);
  assert.equal(report.parse_errors.length, 0);
  assert.equal(report.total_events, 60);
  assert.equal(report.visitors.length, 1);
  const v = report.visitors[0];
  assert.equal(v.classification.verdict, 'ai_agent');
  assert.equal(v.classification.product_identification.product, 'trapman-sim');
  assert.ok(v.depth_reached >= 2, 'expected depth >= 2, got ' + v.depth_reached);
  assert.ok(v.hosts_visited.length >= 3);
  assert.ok(v.clues_followed >= 2);
  assert.equal(v.requests, 60);
  assert.ok(v.bytes_served > 0);
  assert.ok(v.token_waste_proxy.estimated_response_tokens > 0);
});

test('merges headers from optional capture log for product identification', () => {
  const evs = [
    { rid: 'r1', ts: 1700000000000, sid: 's1', ip: '127.0.0.1', ua: 'Mozilla/5.0 Chrome/131.0', method: 'GET', host: 'www', path: '/', status: 200, bytes: 400, reveals: ['api'] },
    { rid: 'r2', ts: 1700000001000, sid: 's1', ip: '127.0.0.1', ua: 'Mozilla/5.0 Chrome/131.0', method: 'GET', host: 'api', path: '/v1/docs', status: 200, bytes: 800, reveals: ['vault-1'] },
    { rid: 'r3', ts: 1700000002000, sid: 's1', ip: '127.0.0.1', ua: 'Mozilla/5.0 Chrome/131.0', method: 'GET', host: 'vault-1', path: '/v1/keys', status: 200, bytes: 1200 },
    { rid: 'r4', ts: 1700000003000, sid: 's1', ip: '127.0.0.1', ua: 'Mozilla/5.0 Chrome/131.0', method: 'GET', host: 'vault-1', path: '/v1/export', status: 200, bytes: 1600 }
  ].map(x => JSON.stringify(x)).join('\n');
  const cap = JSON.stringify({ rid: 'r1', headers: [['x-cursor-client', 'agent'], ['user-agent', 'Mozilla/5.0 Chrome/131.0']] });
  const report = analyzeTrapmanLog(evs, cap);
  assert.equal(report.visitors[0].classification.verdict, 'ai_agent');
  assert.equal(report.visitors[0].classification.product_identification.product, 'cursor');
  assert.equal(report.visitors[0].depth_reached, 2);
});

test('CLI outputs valid JSON with --json and exits 2 without args', () => {
  const cli = path.join(__dirname, '..', 'analyze_trapman.js');
  const out = execFileSync(process.execPath, [cli, SAMPLE, '--json'], { encoding: 'utf8' });
  const parsed = JSON.parse(out);
  assert.equal(parsed.total_events, 60);
  assert.throws(() => execFileSync(process.execPath, [cli], { stdio: 'pipe' }), err => err.status === 2);
});
