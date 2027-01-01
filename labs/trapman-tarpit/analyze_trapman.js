#!/usr/bin/env node
'use strict';
// Trapman visitor-log parser and attacker-type analyzer.
//
// Reads Trapman's data/events.jsonl (and optionally merges headers from
// data/capture/YYYY-MM-DD.jsonl by rid), groups requests by visitor session
// (sid), runs our attacker-type classifier (labs/attacker-type/classify.js),
// and computes per-visitor maze depth, clues followed, duration, bytes served,
// and a transparent token-waste proxy.
//
// Trapman (https://github.com/colombo-77/Trapman, Apache-2.0, Copyright 2026
// Champike Munasinghe / colombo-77) is referenced, not vendored.
//
// Usage:
//   node labs/trapman-tarpit/analyze_trapman.js <events.jsonl> [--capture <capture.jsonl>] [--json]

const fs = require('fs');
const path = require('path');
const { classifySession } = require('../attacker-type/classify.js');

function parseJsonl(text) {
  const rows = [];
  const errors = [];
  String(text).split('\n').forEach((raw, idx) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    try {
      const obj = JSON.parse(line);
      if (obj.start && !obj.method && !obj.path && !obj.target) return;
      rows.push(obj);
    } catch (e) {
      errors.push({ line: idx + 1, problem: 'invalid JSON' });
    }
  });
  return { rows, errors };
}

// Compute BFS shortest-path depth in the host -> reveals clue graph for a visitor.
function computeMazeDepth(evs) {
  if (!evs.length) return { depth_reached: 0, entry_host: null, hosts_visited: [], clues_followed: 0 };
  const entryHost = evs[0].host || 'www';
  const depthByHost = new Map([[entryHost, 0]]);
  const adj = new Map();
  const revealed = new Set();
  const followed = new Set();
  const visited = [];
  const visitedSet = new Set();

  for (const e of evs) {
    const h = e.host || entryHost;
    if (!visitedSet.has(h)) {
      visitedSet.add(h);
      visited.push(h);
    }
    if (revealed.has(h) && h !== entryHost) followed.add(h);
    if (Array.isArray(e.reveals)) {
      if (!adj.has(h)) adj.set(h, new Set());
      for (const nextHost of e.reveals) {
        revealed.add(nextHost);
        adj.get(h).add(nextHost);
      }
    }
  }

  // BFS from entryHost across revealed edges
  const queue = [entryHost];
  while (queue.length) {
    const cur = queue.shift();
    const d = depthByHost.get(cur);
    const nexts = adj.get(cur);
    if (!nexts) continue;
    for (const nxt of nexts) {
      if (!depthByHost.has(nxt)) {
        depthByHost.set(nxt, d + 1);
        queue.push(nxt);
      }
    }
  }

  let maxDepth = 0;
  for (const h of visited) {
    const d = depthByHost.has(h) ? depthByHost.get(h) : 0;
    if (d > maxDepth) maxDepth = d;
  }
  return {
    depth_reached: maxDepth,
    entry_host: entryHost,
    hosts_visited: visited,
    clues_followed: followed.size
  };
}

function normalizeHeaders(raw) {
  const out = {};
  if (!raw) return out;
  if (Array.isArray(raw)) {
    for (const pair of raw) {
      if (Array.isArray(pair) && pair.length >= 2) {
        const k = String(pair[0]).toLowerCase();
        out[k] = out[k] ? out[k] + ', ' + String(pair[1]) : String(pair[1]);
      }
    }
  } else if (typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) {
      if (v !== undefined && v !== null) out[String(k).toLowerCase()] = String(v);
    }
  }
  return out;
}

function analyzeTrapmanLog(eventsText, captureText) {
  const parsed = parseJsonl(eventsText);
  const captureByRid = new Map();
  if (captureText) {
    const cap = parseJsonl(captureText);
    for (const row of cap.rows) {
      if (row.rid) captureByRid.set(String(row.rid), row);
    }
  }

  const byVisitor = new Map();
  for (const e of parsed.rows) {
    const vid = e.sid ? String(e.sid) : (e.fp ? 'fp:' + String(e.fp) : ((e.ip || '-') + '|' + (e.ua || '-')));
    if (!byVisitor.has(vid)) byVisitor.set(vid, []);
    byVisitor.get(vid).push(e);
  }

  const visitors = [];
  for (const [vid, rawEvs] of byVisitor) {
    const sorted = rawEvs.slice().sort((a, b) => (Number(a.ts) || 0) - (Number(b.ts) || 0));
    const normEvs = sorted.map(e => {
      const cap = e.rid ? captureByRid.get(String(e.rid)) : null;
      const headers = normalizeHeaders((cap && cap.headers) || e.headers);
      const tsNum = Number(e.ts);
      const tsSec = tsNum > 1e12 ? tsNum / 1000 : tsNum;
      const rawPath = String(e.path || e.target || '/');
      const qi = rawPath.indexOf('?');
      return {
        session: vid,
        ip: e.ip || null,
        ts: tsSec,
        method: String(e.method || 'GET').toUpperCase(),
        path: qi === -1 ? rawPath : rawPath.slice(0, qi),
        query: qi === -1 ? '' : rawPath.slice(qi + 1),
        status: parseInt(e.status, 10) || 0,
        ua: e.ua || headers['user-agent'] || '',
        headers,
        host: e.host || null,
        reveals: Array.isArray(e.reveals) ? e.reveals.map(String) : [],
        issuer: e.issuer ? String(e.issuer) : null,
        decoy: false
      };
    });

    const cls = classifySession(vid, normEvs);
    const maze = computeMazeDepth(sorted);
    const bytesServed = sorted.reduce((acc, e) => acc + (Number(e.bytes) || 0), 0);
    const durationS = normEvs.length > 1 ? Math.round((normEvs[normEvs.length - 1].ts - normEvs[0].ts) * 10) / 10 : 0;
    // Transparent token-waste proxy: ~4 bytes/token for English/JSON HTTP response bodies,
    // with a 0.75x-1.25x band. Trapman observes HTTP bytes only, not the remote LLM's actual tokenizer.
    const estTokens = Math.round(bytesServed / 4);
    const tokenProxy = {
      estimated_response_tokens: estTokens,
      range_low: Math.round(estTokens * 0.75),
      range_high: Math.round(estTokens * 1.25),
      method: 'bytes_served / 4 (HTTP response-body heuristic; does not observe attacker prompt history or tokenizer)'
    };

    visitors.push({
      visitor_id: vid,
      ip: sorted[0].ip || null,
      user_agents: [...new Set(normEvs.map(e => e.ua).filter(Boolean))],
      classification: {
        verdict: cls.verdict,
        confidence: cls.confidence,
        product_identification: cls.product_identification,
        signals: cls.signals
      },
      requests: sorted.length,
      depth_reached: maze.depth_reached,
      hosts_visited: maze.hosts_visited,
      clues_followed: maze.clues_followed,
      duration_s: durationS,
      bytes_served: bytesServed,
      token_waste_proxy: tokenProxy
    });
  }

  return {
    source_format: 'trapman_events_jsonl',
    parse_errors: parsed.errors,
    total_events: parsed.rows.length,
    visitors
  };
}

function renderTable(report) {
  const lines = [];
  lines.push('Trapman Visitor Analysis (' + report.total_events + ' events, ' + report.visitors.length + ' visitors)');
  lines.push('Note: token_waste_proxy estimates HTTP response tokens (~bytes/4), not attacker prompt history.');
  lines.push('');
  lines.push('VISITOR      VERDICT    CONF  PRODUCT          DEPTH  HOSTS  REQS  DUR(s)  BYTES    EST_TOKENS');
  for (const v of report.visitors) {
    const prod = v.classification.product_identification ? v.classification.product_identification.product : '-';
    const tok = v.token_waste_proxy.range_low + '-' + v.token_waste_proxy.range_high;
    lines.push([
      String(v.visitor_id).padEnd(12),
      String(v.classification.verdict).padEnd(10),
      String(v.classification.confidence.toFixed(2)).padEnd(5),
      String(prod).padEnd(16),
      String(v.depth_reached).padEnd(6),
      String(v.hosts_visited.length).padEnd(6),
      String(v.requests).padEnd(5),
      String(v.duration_s.toFixed(1)).padEnd(7),
      String(v.bytes_served).padEnd(8),
      tok
    ].join(' '));
  }
  return lines.join('\n');
}

if (require.main === module) {
  const args = process.argv.slice(2);
  let eventsFile = null;
  let captureFile = null;
  let asJson = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--json') asJson = true;
    else if (args[i] === '--capture' && args[i + 1]) { captureFile = args[++i]; }
    else if (!args[i].startsWith('--') && !eventsFile) eventsFile = args[i];
  }
  if (!eventsFile) {
    console.error('Usage: node labs/trapman-tarpit/analyze_trapman.js <events.jsonl> [--capture <capture.jsonl>] [--json]');
    process.exit(2);
  }
  const evText = fs.readFileSync(eventsFile, 'utf8');
  const capText = captureFile ? fs.readFileSync(captureFile, 'utf8') : null;
  const report = analyzeTrapmanLog(evText, capText);
  console.log(asJson ? JSON.stringify(report, null, 2) : renderTable(report));
}

module.exports = { analyzeTrapmanLog, computeMazeDepth, renderTable };
