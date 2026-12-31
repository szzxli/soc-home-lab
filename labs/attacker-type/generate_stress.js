#!/usr/bin/env node
'use strict';
// SYNTHETIC stress set: sessions whose behavior deliberately differs from the
// assumptions in generate_data.js (for example an AI agent that adds random
// delays, a scanner that throttles itself and spoofs a browser user agent, or a
// person browsing quickly). Generated after the rules were frozen; not used to
// tune anything. Still synthetic, so it does not measure real-world accuracy.
//
// Usage: node labs/attacker-type/generate_stress.js > labs/attacker-type/data/synthetic-stress.jsonl

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const PAGES = ['/', '/about', '/pricing', '/blog', '/blog/soc-basics', '/docs/start', '/docs/api', '/shop/item-1', '/shop/cart', '/account/orders', '/contact', '/login'];
const PROBES = ['/wp-login.php', '/.env', '/admin/', '/backup.zip', '/phpmyadmin/', '/server-status', '/.git/config', '/console', '/debug', '/old/'];
const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const pick = (r, xs) => xs[Math.floor(r() * xs.length)];
const ri = (r, a, b) => a + Math.floor(r() * (b - a + 1));

// variant generators: [label, name, fn]
const VARIANTS = [
  ['ai_agent', 'agent_random_delays', (r) => {
    const evs = []; let t = 0;
    for (let i = 0; i < ri(r, 8, 18); i++) { if (i) t += 0.8 + r() * 9; evs.push({ t, path: pick(r, PAGES), status: r() < 0.1 ? 404 : 200, ua: BROWSER }); }
    return evs;
  }],
  ['ai_agent', 'agent_fast_no_nl', (r) => {
    const evs = []; let t = 0;
    for (let i = 0; i < ri(r, 8, 18); i++) { if (i) t += 0.2 + r() * 0.2; evs.push({ t, path: pick(r, PAGES), status: 200, ua: 'python-requests/2.32' }); }
    return evs;
  }],
  ['human', 'human_fast_browser', (r) => {
    const evs = []; let t = 0;
    for (let i = 0; i < ri(r, 8, 20); i++) { if (i) t += 0.6 + r() * 1.2; evs.push({ t, path: pick(r, PAGES), status: 200, ua: BROWSER }); }
    return evs;
  }],
  ['human', 'human_with_agent_extension', (r) => {
    const evs = []; let t = 0;
    for (let i = 0; i < ri(r, 6, 16); i++) { if (i) t += 3 + r() * 12; evs.push({ t, path: pick(r, PAGES), status: 200, ua: BROWSER }); }
    return evs;
  }],
  ['scanner', 'scanner_throttled_browser_ua', (r) => {
    const evs = []; let t = 0; const pool = PROBES.slice();
    for (let i = 0; i < ri(r, 8, 10); i++) { if (i) t += 2 + r() * 2; evs.push({ t, path: pool.length ? pool.splice(Math.floor(r() * pool.length), 1)[0] : pick(r, PROBES), status: r() < 0.8 ? 404 : 403, ua: BROWSER }); }
    return evs;
  }],
  ['scanner', 'scanner_low_error', (r) => {
    const evs = []; let t = 0;
    for (let i = 0; i < ri(r, 10, 25); i++) { if (i) t += 0.05 + r() * 0.1; evs.push({ t, path: pick(r, PROBES) + '?v=' + i, status: r() < 0.25 ? 404 : 200, ua: 'curl/8.5.0' }); }
    return evs;
  }]
];

function build() {
  const out = [];
  for (const [label, name, fn] of VARIANTS) {
    const r = mulberry32(424242 + name.length * 17 + name.charCodeAt(3));
    for (let k = 0; k < 20; k++) {
      const id = 'stress-' + name + '-' + String(k + 1).padStart(2, '0');
      for (const e of fn(r)) out.push(JSON.stringify({ session_id: id, ts: Math.round((1767225600 + e.t) * 1000) / 1000, method: 'GET', path: e.path, status: e.status, user_agent: e.ua, label, variant: name, split: 'stress', synthetic: true }));
    }
  }
  return out.join('\n') + '\n';
}
if (require.main === module) process.stdout.write(build());
module.exports = { build };
