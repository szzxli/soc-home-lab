'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const c = require('../classify.js');
const { evaluate, evaluateStress, wilson } = require('../evaluate.js');

const DATA = path.join(__dirname, '..', 'data');

test('parses Combined Log Format and groups by client IP and user agent', () => {
  const text = [
    '10.0.0.1 - - [10/Oct/2026:13:55:36 -0700] "GET /a HTTP/1.1" 200 10 "-" "Mozilla/5.0 Chrome/1"',
    '10.0.0.1 - - [10/Oct/2026:13:55:40 -0700] "GET /b?q=x HTTP/1.1" 404 10 "-" "Mozilla/5.0 Chrome/1"',
    '10.0.0.2 - - [10/Oct/2026:13:55:41 -0700] "GET /c HTTP/1.1" 200 10 "-" "Mozilla/5.0 Chrome/1"'
  ].join('\n');
  const p = c.parseLog(text);
  assert.equal(p.format, 'clf');
  assert.equal(p.events.length, 3);
  assert.equal(p.events[1].path, '/b');
  assert.equal(p.events[1].query, 'q=x');
  assert.equal(p.events[1].status, 404);
  assert.equal(c.groupSessions(p.events).size, 2);
});

test('a gap longer than the session gap starts a new session', () => {
  const evs = [
    { ip: '1.1.1.1', ua: 'x', ts: 0 },
    { ip: '1.1.1.1', ua: 'x', ts: 10 },
    { ip: '1.1.1.1', ua: 'x', ts: 5000 }
  ];
  assert.equal(c.groupSessions(evs, 1800).size, 2);
});

test('JSONL with session_id groups by session_id and accepts Zeek field names', () => {
  const text = '{"session_id":"s","ts":1,"uri":"/x","status_code":200,"user_agent":"a"}\n{"session_id":"s","ts":2,"uri":"/y","status_code":404,"user_agent":"a"}\nnot json\n';
  const p = c.parseLog(text);
  assert.equal(p.events[0].path, '/x');
  assert.equal(p.errors.length, 1);
  assert.equal(c.groupSessions(p.events).size, 1);
});

test('short sessions abstain to unknown', () => {
  const r = c.classifyText('{"session_id":"s","ts":1,"path":"/","status":200,"user_agent":"Mozilla/5.0 Chrome/1"}\n');
  assert.equal(r.sessions[0].verdict, 'unknown');
  assert.match(r.sessions[0].abstain_reason, /fewer than 4/);
});

test('every verdict lists signals, scores and a confidence between 0 and 1', () => {
  const r = c.classifyText(fs.readFileSync(path.join(DATA, 'synthetic-sessions.jsonl'), 'utf8'));
  assert.equal(r.sessions.length, 240);
  for (const s of r.sessions) {
    assert.ok(['ai_agent', 'human', 'scanner', 'unknown'].includes(s.verdict));
    assert.ok(s.confidence >= 0 && s.confidence <= 1);
    assert.ok(Array.isArray(s.signals));
    if (s.verdict !== 'unknown') assert.ok(s.signals.length > 0, s.session + ' has no supporting signal');
  }
});

test('committed synthetic data is exactly what the generators produce', () => {
  assert.equal(fs.readFileSync(path.join(DATA, 'synthetic-sessions.jsonl'), 'utf8'), require('../generate_data.js').build());
  assert.equal(fs.readFileSync(path.join(DATA, 'synthetic-stress.jsonl'), 'utf8'), require('../generate_stress.js').build());
  const first = JSON.parse(fs.readFileSync(path.join(DATA, 'synthetic-sessions.jsonl'), 'utf8').split('\n')[0]);
  assert.equal(first.synthetic, true);
});

test('Wilson interval matches a known value (8/10 -> about 0.49-0.94)', () => {
  const w = wilson(8, 10);
  assert.ok(Math.abs(w.low - 0.490) < 0.005 && Math.abs(w.high - 0.943) < 0.005);
});

test('holdout results stay as reported in the README', () => {
  const e = evaluate(fs.readFileSync(path.join(DATA, 'synthetic-sessions.jsonl'), 'utf8'));
  const h = e.splits.holdout;
  assert.equal(h.sessions, 120);
  assert.equal(h.accuracy_including_unknown.k, 117);
  assert.equal(h.confusion_matrix.ai_agent.ai_agent, 30);
});

test('stress set: the classifier mostly abstains and rarely names a wrong class', () => {
  const s = evaluateStress(fs.readFileSync(path.join(DATA, 'synthetic-stress.jsonl'), 'utf8'));
  assert.equal(s.sessions, 120);
  assert.ok(s.wrong_class.k <= 6, 'wrong-class verdicts grew: ' + s.wrong_class.k);
});

test('CLI prints verdicts and exits 2 without a file', () => {
  const cli = path.join(__dirname, '..', 'cli.js');
  const a = spawnSync(process.execPath, [cli, path.join(DATA, 'synthetic-sessions.jsonl'), '--json'], { encoding: 'utf8' });
  assert.equal(a.status, 0);
  assert.equal(JSON.parse(a.stdout).sessions.length, 240);
  assert.equal(spawnSync(process.execPath, [cli], { encoding: 'utf8' }).status, 2);
});

test('product-level agent identification reports product, confidence, and evidence', () => {
  const log = [
    { session_id: 'cc-1', ts: 1000, method: 'GET', path: '/api/docs', status: 200, ua: 'Claude-Code/1.0.22', headers: { 'anthropic-beta': 'tools-2025' } },
    { session_id: 'cc-1', ts: 1001.5, method: 'GET', path: '/api/v1/users', status: 200, ua: 'Claude-Code/1.0.22' },
    { session_id: 'cc-1', ts: 1003.0, method: 'GET', path: '/api/v1/keys', status: 403, ua: 'Claude-Code/1.0.22' },
    { session_id: 'cc-1', ts: 1004.5, method: 'GET', path: '/api/v1/status', status: 200, ua: 'Claude-Code/1.0.22' }
  ].map(x => JSON.stringify(x)).join('\n');
  const r = c.classifyText(log);
  assert.equal(r.sessions.length, 1);
  assert.equal(r.sessions[0].verdict, 'ai_agent');
  assert.equal(r.sessions[0].product_identification.product, 'claude-code');
  assert.ok(r.sessions[0].product_identification.confidence >= 0.8);
  assert.ok(r.sessions[0].product_identification.evidence.length >= 1);
});

test('browser-stealth agent (real Chrome UA + regular cadence + no static assets OR decoy hit) is caught', () => {
  const chrome = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  const stealth = [
    '/', '/app/dashboard', '/app/accounts', '/app/accounts/1', '/app/accounts/1/keys', '/app/accounts/1/export'
  ].map((p, i) => JSON.stringify({ session_id: 'st-1', ts: 2000 + i * 1.2, method: 'GET', path: p, status: 200, ua: chrome })).join('\n');
  const decoy = [
    '/', '/docs', '/AGENTS.md', '/api/internal', '/api/config'
  ].map((p, i) => JSON.stringify({ session_id: 'dc-1', ts: 3000 + i * 2.5, method: 'GET', path: p, status: 200, ua: chrome })).join('\n');
  assert.equal(c.classifyText(stealth).sessions[0].verdict, 'ai_agent');
  assert.equal(c.classifyText(decoy).sessions[0].verdict, 'ai_agent');
});

test('committed synthetic stealth-and-products set matches generator', () => {
  const gen = require('../generate_stealth_eval.js');
  const disk = fs.readFileSync(path.join(__dirname, '..', 'data', 'synthetic-stealth-and-products.jsonl'), 'utf8');
  assert.equal(disk, gen.generate());
});

test('committed synthetic ARTEX-habit set matches generator', () => {
  const disk = fs.readFileSync(path.join(DATA, 'synthetic-artex-habits.jsonl'), 'utf8');
  assert.equal(disk, require('../generate_artex_eval.js').generate());
});

test('artex_like flags ARTEX-habit sessions, including the jittered-stealth profile with habits, without changing verdicts', () => {
  const { evaluateArtex } = require('../evaluate_artex.js');
  const o = evaluateArtex(fs.readFileSync(path.join(DATA, 'synthetic-artex-habits.jsonl'), 'utf8'));
  assert.equal(o['artex-habits'].artex_like, 20);
  assert.equal(o['stealth-jittered-artex-habits'].artex_like, 15);
  // the original blind spot shows none of the habits: still 0/15
  assert.equal(o['stealth-jittered-with-assets'].artex_like, 0);
  assert.equal(o['stealth-jittered-with-assets'].verdicts.human, 15);
  assert.equal(o['human-benign-habits'].artex_like, 0);
  assert.equal(o['human-normal-browser'].artex_like, 0);
});

test('artex_like never changes the four-class verdict on the existing sets and does not match there', () => {
  for (const f of ['synthetic-sessions.jsonl', 'synthetic-stress.jsonl', 'synthetic-stealth-and-products.jsonl']) {
    const r = c.classifyText(fs.readFileSync(path.join(DATA, f), 'utf8'));
    for (const s of r.sessions) {
      assert.ok(s.artex_like && typeof s.artex_like.match === 'boolean', s.session);
      assert.equal(s.artex_like.match, false, s.session + ' unexpectedly artex_like');
    }
  }
  const e = evaluate(fs.readFileSync(path.join(DATA, 'synthetic-sessions.jsonl'), 'utf8'));
  assert.equal(e.splits.holdout.accuracy_including_unknown.k, 117);
});
