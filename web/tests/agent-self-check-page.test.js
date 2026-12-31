'use strict';
// Browser tool page for the AI Agent Security Self-Check: the page loads the shared
// scoring core, the embedded examples match the repo example files, and the core
// gives the same scorecard as the Node CLI.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const WEB = path.join(__dirname, '..');
const LAB = path.join(WEB, '..', 'labs', 'agent-self-check');
const cli = require(path.join(LAB, 'self_check.js'));
const core = require(path.join(WEB, 'js', 'agent-self-check-core.js'));
const page = fs.readFileSync(path.join(WEB, 'agent-self-check.html'), 'utf8');
const ui = fs.readFileSync(path.join(WEB, 'js', 'agent-self-check.js'), 'utf8');

test('core loads as a plain browser script and exposes the scorecard', () => {
  const ctx = { self: {} };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(WEB, 'js', 'agent-self-check-core.js'), 'utf8'), ctx);
  assert.equal(typeof ctx.self.AgentSelfCheck.scorecard, 'function');
  assert.deepEqual(Array.from(ctx.self.AgentSelfCheck.CHECKS.map(c => c.id)), cli.CHECKS.map(c => c.id));
});

test('CLI and browser core return identical scorecards', () => {
  const files = fs.readdirSync(path.join(LAB, 'examples')).filter(f => f.endsWith('.json'));
  assert.ok(files.length >= 3);
  const configs = files.map(f => JSON.parse(fs.readFileSync(path.join(LAB, 'examples', f), 'utf8')));
  configs.push({}, { tools: { highRiskApproval: 'model' } }, { tools: { highRiskApproval: 'sometimes' } });
  for (const c of configs) {
    assert.deepEqual(core.scorecard(c), cli.scorecard(c));
    assert.equal(core.render(core.scorecard(c)), cli.render(cli.scorecard(c)));
  }
});

test('tool page loads the core and the UI, and states it runs locally', () => {
  assert.match(page, /<script src="js\/agent-self-check-core\.js"><\/script>/);
  assert.match(page, /<script src="js\/agent-self-check\.js"><\/script>/);
  assert.match(page, /runs entirely in your browser/);
  assert.match(page, /id="f-json"/);
  for (const k of ['baseline', 'hardened', 'partial']) assert.ok(page.includes('data-example="' + k + '"'), k);
});

test('examples embedded in the browser UI equal the repo example files', () => {
  const sandbox = { window: {}, document: { readyState: 'loading', addEventListener() {} } };
  vm.createContext(sandbox);
  // capture EXAMPLES by exposing it before the IIFE ends
  const src = ui.replace('function configFromForm()', 'window.__examples = EXAMPLES; function configFromForm()');
  vm.runInContext(src, sandbox);
  const ex = sandbox.window.__examples;
  const map = { baseline: 'invoicehelper-baseline.json', hardened: 'invoicehelper-hardened.json', partial: 'partial-description.json' };
  for (const [k, f] of Object.entries(map)) {
    assert.deepEqual(JSON.parse(JSON.stringify(ex[k])), JSON.parse(fs.readFileSync(path.join(LAB, 'examples', f), 'utf8')), k);
  }
});

test('browser UI makes no network calls and stores nothing', () => {
  for (const src of [ui, fs.readFileSync(path.join(WEB, 'js', 'agent-self-check-core.js'), 'utf8')]) {
    assert.doesNotMatch(src, /fetch\(|XMLHttpRequest|sendBeacon|localStorage|sessionStorage|document\.cookie/);
  }
});

test('nav links to the tool on every page with the shared nav, and the homepage card links to it', () => {
  for (const f of fs.readdirSync(WEB).filter(f => f.endsWith('.html'))) {
    const html = fs.readFileSync(path.join(WEB, f), 'utf8');
    const a = html.indexOf('<nav class="nav"');
    if (a < 0) continue;
    const nav = html.slice(a, html.indexOf('</nav>', a));
    assert.ok(/href="agent-self-check\.html(\?[^"]*)?"/.test(nav), f);
  }
  const index = fs.readFileSync(path.join(WEB, 'index.html'), 'utf8');
  const card = index.slice(index.indexOf('id="agent-self-check"'), index.indexOf('<section id="start"'));
  assert.ok(index.indexOf('id="agent-self-check"') < index.indexOf('<section id="start"'));
  assert.ok(card.includes('href="agent-self-check.html"'));
});
