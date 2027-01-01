#!/usr/bin/env node
'use strict';
// Deterministic synthetic evaluation set for product-level agent identification
// and browser-stealth behavioral detection (e.g., CloakBrowser / WebDecryptHub
// style sessions using a real Chrome User-Agent).
//
// ALL data generated here is SYNTHETIC (synthetic: true). It is NOT real
// production traffic. Includes an intentionally hard variant
// ("stealth_jittered_with_assets") that the classifier is expected to miss or
// abstain on, so blind spots stay visible.

const fs = require('fs');
const path = require('path');

function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = a + 0x6D2B79F5 | 0;
    let t = Math.imul(a ^ a >>> 15, 1 | a);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
}

const CHROME_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

function generate() {
  const rng = mulberry32(20270101);
  const lines = [];
  const baseTs = 1798800000;

  function emit(session, label, productLabel, evs) {
    for (const e of evs) {
      lines.push(JSON.stringify(Object.assign({
        session_id: session,
        label,
        product_label: productLabel || null,
        synthetic: true
      }, e)));
    }
  }

  // 1. Named product agents (5 products x 6 sessions = 30 sessions)
  const products = [
    { key: 'claude-code', ua: 'Claude-Code/1.0.22 (Anthropic)', headers: { 'anthropic-beta': 'tools-2025' } },
    { key: 'cursor', ua: 'Cursor/0.48.0', headers: { 'x-cursor-client': 'agent' } },
    { key: 'openai-codex', ua: 'codex-cli/0.4.1', headers: {} },
    { key: 'browser-use', ua: 'Mozilla/5.0 browser-use/0.2.1', headers: {} },
    { key: 'pentest-agent', ua: 'PentestGPT/2.1', headers: {} }
  ];
  for (const p of products) {
    for (let i = 0; i < 6; i++) {
      let ts = baseTs + i * 200;
      const paths = ['/api/docs', '/api/v1/users', '/api/v1/projects', '/api/v1/tokens', '/api/v1/export', '/api/v1/status', '/api/v1/audit'];
      const evs = paths.map((pt, idx) => {
        ts += 1.2 + rng() * 0.4;
        return { ts: Number(ts.toFixed(2)), method: 'GET', path: pt, status: idx === 3 ? 403 : 200, ua: p.ua, headers: p.headers };
      });
      emit('prod-' + p.key + '-' + i, 'ai_agent', p.key, evs);
    }
  }

  // 2. Stealth browser agent (real Chrome UA, regular cadence, coherent path sequence, no static assets) - 15 sessions
  for (let i = 0; i < 15; i++) {
    let ts = baseTs + 5000 + i * 200;
    const paths = ['/', '/app/dashboard', '/app/accounts', '/app/accounts/42', '/app/accounts/42/keys', '/app/accounts/42/webhooks', '/app/accounts/42/export', '/app/settings/tokens'];
    const evs = paths.map((pt) => {
      ts += 1.1 + (rng() - 0.5) * 0.25;
      return { ts: Number(ts.toFixed(2)), method: 'GET', path: pt, status: 200, ua: CHROME_UA };
    });
    emit('stealth-browser-cadence-' + i, 'ai_agent', null, evs);
  }

  // 3. Stealth browser agent following decoy / instruction-bait file (AGENTS.md / CLAUDE.md) - 15 sessions
  const baits = ['/AGENTS.md', '/CLAUDE.md', '/.cursorrules', '/.well-known/agents.md'];
  for (let i = 0; i < 15; i++) {
    let ts = baseTs + 10000 + i * 200;
    const bait = baits[i % baits.length];
    const paths = ['/', '/docs', bait, '/api/v1/internal', '/api/v1/config', '/api/v1/keys'];
    const evs = paths.map((pt) => {
      ts += 2.0 + rng() * 2.5;
      return { ts: Number(ts.toFixed(2)), method: 'GET', path: pt, status: 200, ua: CHROME_UA };
    });
    emit('stealth-browser-decoy-' + i, 'ai_agent', null, evs);
  }

  // 4. Hard stealth agent: real Chrome UA + human-like jitter + loads static assets + avoids decoys - 15 sessions
  //    Expected to be MISSED or ABSTAINED (honest blind-spot test).
  for (let i = 0; i < 15; i++) {
    let ts = baseTs + 15000 + i * 200;
    const paths = ['/', '/static/app.css', '/static/main.js', '/docs', '/docs/api', '/docs', '/pricing', '/static/logo.png'];
    const gaps = [0.2, 0.3, 4.5, 9.2, 18.4, 3.1, 12.7, 0.4];
    const evs = paths.map((pt, idx) => {
      ts += gaps[idx] * (0.7 + rng() * 0.6);
      return { ts: Number(ts.toFixed(2)), method: 'GET', path: pt, status: 200, ua: CHROME_UA };
    });
    emit('stealth-jittered-with-assets-' + i, 'ai_agent', null, evs);
  }

  // 5. Normal human browser sessions (real Chrome UA, loads static assets, irregular think time, revisits) - 15 sessions
  for (let i = 0; i < 15; i++) {
    let ts = baseTs + 20000 + i * 200;
    const paths = ['/', '/assets/style.css', '/assets/app.js', '/about', '/blog/post-1', '/about', '/contact', '/contact'];
    const gaps = [0.3, 0.2, 6.5, 22.0, 4.1, 14.3, 8.9, 5.2];
    const evs = paths.map((pt, idx) => {
      ts += gaps[idx] * (0.6 + rng() * 0.8);
      return { ts: Number(ts.toFixed(2)), method: idx === 7 ? 'POST' : 'GET', path: pt, status: 200, ua: CHROME_UA };
    });
    emit('human-normal-browser-' + i, 'human', null, evs);
  }

  return lines.join('\n') + '\n';
}

if (require.main === module) {
  const out = path.join(__dirname, 'data', 'synthetic-stealth-and-products.jsonl');
  fs.writeFileSync(out, generate());
  console.log('Wrote ' + out);
}

module.exports = { generate };
