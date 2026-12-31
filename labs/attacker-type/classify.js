'use strict';
// Attacker-type classifier for HTTP access logs (defensive log analysis).
//
// Idea inspired by AiSOC (https://github.com/beenuar/AiSOC, AGPL-3.0).
// No AiSOC code is used here; this is an independent rule-based implementation.
//
// Input: JSON Lines (one request per line) or Common/Combined Log Format.
// Output: one verdict per session: ai_agent, human, scanner, or unknown,
// with a confidence and the signals that fired.
//
// The rules are transparent and hand-written. They were fixed before looking at
// the holdout split (see evaluate.js). They are heuristics, not proof of who
// sent the traffic.

const fs = require('fs');

const LABELS = ['ai_agent', 'human', 'scanner'];

// ---------------------------------------------------------------- parsing

const CLF = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)(?: HTTP\/[\d.]+)?" (\d{3}|-) (\S+)(?: "([^"]*)" "([^"]*)")?/;
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

function parseClfTime(s) {
  // 10/Oct/2000:13:55:36 -0700
  const m = /^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})$/.exec(s);
  if (!m) return NaN;
  const off = (m[7][0] === '-' ? -1 : 1) * (parseInt(m[7].slice(1, 3), 10) * 60 + parseInt(m[7].slice(3), 10));
  return (Date.UTC(+m[3], MONTHS[m[2]], +m[1], +m[4], +m[5], +m[6]) - off * 60000) / 1000;
}

function toEpoch(v) {
  if (typeof v === 'number') return v > 1e12 ? v / 1000 : v;
  if (typeof v === 'string') {
    if (/^\d+(\.\d+)?$/.test(v)) return toEpoch(parseFloat(v));
    const t = Date.parse(v);
    return isNaN(t) ? NaN : t / 1000;
  }
  return NaN;
}

function splitPath(target) {
  const i = String(target).indexOf('?');
  if (i === -1) return { path: String(target), query: '' };
  return { path: String(target).slice(0, i), query: String(target).slice(i + 1) };
}

// Returns { format, events: [{session, ts, method, path, query, status, ua, label?, synthetic?, split?}], errors: [] }
function parseLog(text) {
  const events = [];
  const errors = [];
  let format = null;
  String(text).split('\n').forEach((raw, idx) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    if (line.startsWith('{')) {
      format = format || 'jsonl';
      let o;
      try { o = JSON.parse(line); } catch (e) { errors.push({ line: idx + 1, problem: 'invalid JSON' }); return; }
      const target = o.path !== undefined ? String(o.path) + (o.query ? '?' + o.query : '') : (o.uri || o.url || '/');
      const sp = o.query !== undefined && o.path !== undefined ? { path: String(o.path), query: String(o.query) } : splitPath(target);
      events.push({
        session: o.session_id !== undefined ? String(o.session_id) : null,
        ip: o.ip || o.client_ip || o['id.orig_h'] || null,
        ts: toEpoch(o.ts !== undefined ? o.ts : o.timestamp !== undefined ? o.timestamp : o.time),
        method: String(o.method || 'GET').toUpperCase(),
        path: sp.path,
        query: sp.query,
        status: parseInt(o.status !== undefined ? o.status : o.status_code, 10) || 0,
        ua: o.user_agent !== undefined && o.user_agent !== null ? String(o.user_agent) : (o.ua !== undefined ? String(o.ua) : ''),
        label: o.label,
        synthetic: o.synthetic,
        split: o.split
      });
      return;
    }
    const m = CLF.exec(line);
    if (!m) { errors.push({ line: idx + 1, problem: 'not JSON and not Common Log Format' }); return; }
    format = format || 'clf';
    const sp = splitPath(m[4]);
    events.push({
      session: null, ip: m[1], ts: parseClfTime(m[2]), method: m[3].toUpperCase(),
      path: sp.path, query: sp.query, status: m[5] === '-' ? 0 : parseInt(m[5], 10),
      ua: m[8] || ''
    });
  });
  return { format: format || 'unknown', events, errors };
}

// Group events into sessions. JSONL with session_id uses it. Otherwise group by
// client IP + user agent, starting a new session after a gap of more than
// gapSeconds (default 1800).
function groupSessions(events, gapSeconds) {
  const gap = gapSeconds || 1800;
  const sessions = new Map();
  const lastByKey = new Map();
  const sorted = events.map((e, i) => Object.assign({ _i: i }, e)).sort((a, b) => (a.ts - b.ts) || (a._i - b._i));
  for (const e of sorted) {
    let id;
    if (e.session) id = e.session;
    else {
      const key = (e.ip || '-') + '|' + (e.ua || '-');
      const last = lastByKey.get(key);
      if (!last || !(e.ts - last.ts <= gap)) {
        const n = (last ? last.n : 0) + 1;
        lastByKey.set(key, { ts: e.ts, n, id: key + '#' + n });
      } else {
        last.ts = e.ts;
      }
      id = lastByKey.get(key).id;
    }
    if (!sessions.has(id)) sessions.set(id, []);
    sessions.get(id).push(e);
  }
  return sessions;
}

// ---------------------------------------------------------------- features

function median(xs) {
  if (!xs.length) return null;
  const s = xs.slice().sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

function dirOf(p) {
  const parts = p.split('/').filter(Boolean);
  return parts.length ? parts[0] : '';
}

const SCANNER_UA = /(scanner|nikto|sqlmap|nmap|masscan|dirbuster|gobuster|feroxbuster|wpscan|acunetix|nessus|openvas|zgrab|nuclei|w3af|arachni|dirb\b|ffuf|zap)/i;
const AGENT_UA = /(ai[-_ ]?agent|agent[-_\/]|autogpt|browser[-_ ]?use|playwright|puppeteer|selenium|headlesschrome|langchain|openai|anthropic|claude|gpt-|llm)/i;
const BROWSER_UA = /mozilla\/.*(chrome|firefox|safari|edg)/i;
const NL_WORDS = /\b(please|could|would|show|find|help|what|which|how|where|the|my|me|can|you|i|need|want|list|explain)\b/gi;

function features(evs) {
  const n = evs.length;
  const gaps = [];
  for (let i = 1; i < n; i++) {
    const g = evs[i].ts - evs[i - 1].ts;
    if (isFinite(g) && g >= 0) gaps.push(g);
  }
  const mean = gaps.length ? gaps.reduce((a, b) => a + b, 0) / gaps.length : null;
  const sd = gaps.length ? Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length) : null;
  const cv = mean && mean > 0 ? sd / mean : null;
  const paths = evs.map(e => e.path);
  const uniq = new Set(paths).size;
  let repeats = 0;
  for (let i = 1; i < n; i++) if (paths[i] === paths[i - 1]) repeats++;
  const dirs = new Set(paths.map(dirOf));
  let dirChanges = 0;
  for (let i = 1; i < n; i++) if (dirOf(paths[i]) !== dirOf(paths[i - 1])) dirChanges++;
  const errors = evs.filter(e => e.status >= 400).length;
  let errFollowed = 0, errChanged = 0;
  for (let i = 0; i < n - 1; i++) {
    if (evs[i].status >= 400) {
      errFollowed++;
      if (paths[i + 1] !== paths[i] || evs[i + 1].query !== evs[i].query) errChanged++;
    }
  }
  // adaptive follow-up: after a non-error response, the next request goes to a
  // path that appeared in... we cannot see bodies, so use: next path shares a
  // directory with the previous one and was not requested before (link-following).
  let follow = 0, followOpp = 0;
  const seen = new Set();
  for (let i = 0; i < n; i++) {
    if (i < n - 1 && evs[i].status < 400) {
      followOpp++;
      const nxt = paths[i + 1];
      if (!seen.has(nxt) && nxt !== paths[i] && (dirOf(nxt) === dirOf(paths[i]) || paths[i] === '/' )) follow++;
    }
    seen.add(paths[i]);
  }
  const uas = [...new Set(evs.map(e => e.ua))];
  const ua = uas.join(' ');
  const queries = evs.map(e => { try { return decodeURIComponent(e.query.replace(/\+/g, ' ')); } catch (x) { return e.query; } });
  const nonEmptyQ = queries.filter(q => q);
  const nlHits = nonEmptyQ.filter(q => (q.match(NL_WORDS) || []).length >= 2 && /\s/.test(q)).length;
  const qShapes = new Set(nonEmptyQ.map(q => q.replace(/[^=&]+/g, 'v'))).size;
  const duration = n > 1 ? evs[n - 1].ts - evs[0].ts : 0;
  return {
    requests: n,
    median_gap_s: median(gaps),
    gap_cv: cv,
    max_burst_2s: maxBurst(evs, 2),
    unique_path_ratio: uniq / n,
    repeat_ratio: n > 1 ? repeats / (n - 1) : 0,
    distinct_dirs: dirs.size,
    dir_change_ratio: n > 1 ? dirChanges / (n - 1) : 0,
    error_ratio: errors / n,
    error_change_ratio: errFollowed ? errChanged / errFollowed : null,
    link_follow_ratio: followOpp ? follow / followOpp : null,
    user_agents: uas,
    scanner_ua: SCANNER_UA.test(ua),
    agent_ua: AGENT_UA.test(ua),
    browser_ua: BROWSER_UA.test(ua) && !AGENT_UA.test(ua),
    empty_ua: uas.every(u => !u || u === '-'),
    nl_query_ratio: nonEmptyQ.length ? nlHits / nonEmptyQ.length : 0,
    query_shape_diversity: nonEmptyQ.length ? qShapes / nonEmptyQ.length : 0,
    post_ratio: evs.filter(e => e.method === 'POST').length / n,
    duration_s: duration
  };
}

function maxBurst(evs, window) {
  let best = 0, j = 0;
  for (let i = 0; i < evs.length; i++) {
    while (evs[i].ts - evs[j].ts > window) j++;
    best = Math.max(best, i - j + 1);
  }
  return best;
}

// ---------------------------------------------------------------- rules

// Each rule: signal name, class it supports, weight, predicate on features, text.
const RULES = [
  { id: 'scanner_ua', cls: 'scanner', w: 3, when: f => f.scanner_ua, text: 'user agent names a known scanning tool' },
  { id: 'fast_broad_errors', cls: 'scanner', w: 2, when: f => f.median_gap_s !== null && f.median_gap_s < 0.5 && f.unique_path_ratio >= 0.8 && f.error_ratio >= 0.4, text: 'very fast requests (<0.5 s median gap), almost every path new, many errors' },
  { id: 'no_recovery_after_errors', cls: 'scanner', w: 1, when: f => f.error_ratio >= 0.4 && f.error_change_ratio !== null && f.error_change_ratio < 0.3, text: 'keeps requesting the same failing path after errors (no recovery)' },
  { id: 'wide_dir_sweep', cls: 'scanner', w: 1, when: f => f.requests >= 8 && f.distinct_dirs >= 5 && f.unique_path_ratio >= 0.8 && f.dir_change_ratio >= 0.6, text: 'sweeps many unrelated directories' },
  { id: 'empty_ua_fast', cls: 'scanner', w: 1, when: f => f.empty_ua && f.median_gap_s !== null && f.median_gap_s < 1, text: 'no user agent and fast requests' },

  { id: 'agent_ua', cls: 'ai_agent', w: 3, when: f => f.agent_ua, text: 'user agent names an automation or AI-agent framework' },
  { id: 'regular_short_gaps', cls: 'ai_agent', w: 2, when: f => f.gap_cv !== null && f.gap_cv < 0.35 && f.median_gap_s !== null && f.median_gap_s >= 0.5 && f.median_gap_s <= 8, text: 'regular gaps between requests (low variation) of 0.5-8 s, like a fixed think/act loop' },
  { id: 'nl_params', cls: 'ai_agent', w: 2, when: f => f.nl_query_ratio >= 0.3, text: 'query parameters contain natural-language phrases' },
  { id: 'adaptive_recovery', cls: 'ai_agent', w: 1, when: f => f.error_change_ratio !== null && f.error_change_ratio >= 0.6 && f.error_ratio > 0 && f.error_ratio < 0.4, text: 'changes the request after an error (adaptive recovery)' },
  { id: 'coherent_exploration', cls: 'ai_agent', w: 1, when: f => f.link_follow_ratio !== null && f.link_follow_ratio >= 0.6 && f.gap_cv !== null && f.gap_cv < 0.5, text: 'follows related paths step by step with fairly regular timing' },

  { id: 'browser_ua', cls: 'human', w: 1, when: f => f.browser_ua, text: 'ordinary browser user agent' },
  { id: 'irregular_think_time', cls: 'human', w: 2, when: f => f.gap_cv !== null && f.gap_cv >= 0.6 && f.median_gap_s !== null && f.median_gap_s >= 2, text: 'irregular gaps with human-scale think time (median >= 2 s)' },
  { id: 'revisits', cls: 'human', w: 1, when: f => f.repeat_ratio >= 0.15 || (f.unique_path_ratio <= 0.6 && f.requests >= 5), text: 'revisits or reloads pages' },
  { id: 'slow_pace', cls: 'human', w: 1, when: f => f.median_gap_s !== null && f.median_gap_s >= 5 && !f.scanner_ua, text: 'slow pace (median gap >= 5 s)' },
  { id: 'form_posts', cls: 'human', w: 1, when: f => f.post_ratio >= 0.1 && f.browser_ua, text: 'submits forms from a browser' }
];

const MIN_REQUESTS = 4;
const MIN_SCORE = 3;
const MIN_MARGIN = 2;

function round(x, d) { return x === null || x === undefined ? null : Math.round(x * 10 ** d) / 10 ** d; }

function classifySession(id, evs) {
  const f = features(evs);
  const scores = { ai_agent: 0, human: 0, scanner: 0 };
  const fired = [];
  for (const r of RULES) {
    if (r.when(f)) {
      scores[r.cls] += r.w;
      fired.push({ signal: r.id, supports: r.cls, weight: r.w, detail: r.text });
    }
  }
  const ranked = LABELS.slice().sort((a, b) => scores[b] - scores[a]);
  const top = ranked[0], second = ranked[1];
  const total = scores.ai_agent + scores.human + scores.scanner;
  let verdict = top;
  let reason = null;
  if (f.requests < MIN_REQUESTS) { verdict = 'unknown'; reason = 'fewer than ' + MIN_REQUESTS + ' requests'; }
  else if (scores[top] < MIN_SCORE) { verdict = 'unknown'; reason = 'top score ' + scores[top] + ' below ' + MIN_SCORE; }
  else if (scores[top] - scores[second] < MIN_MARGIN) { verdict = 'unknown'; reason = 'margin between ' + top + ' and ' + second + ' below ' + MIN_MARGIN; }
  const confidence = verdict === 'unknown' ? round(total ? scores[top] / (total + 2) : 0, 2) : round(scores[top] / (total + 1), 2);
  const labels = [...new Set(evs.map(e => e.label).filter(Boolean))];
  const out = {
    session: id,
    verdict,
    confidence,
    scores,
    signals: fired.filter(s => verdict === 'unknown' || s.supports === verdict),
    other_signals: fired.filter(s => verdict !== 'unknown' && s.supports !== verdict),
    features: Object.assign({}, f, {
      median_gap_s: round(f.median_gap_s, 2), gap_cv: round(f.gap_cv, 2),
      unique_path_ratio: round(f.unique_path_ratio, 2), repeat_ratio: round(f.repeat_ratio, 2),
      dir_change_ratio: round(f.dir_change_ratio, 2), error_ratio: round(f.error_ratio, 2),
      error_change_ratio: round(f.error_change_ratio, 2), link_follow_ratio: round(f.link_follow_ratio, 2),
      nl_query_ratio: round(f.nl_query_ratio, 2), query_shape_diversity: round(f.query_shape_diversity, 2),
      post_ratio: round(f.post_ratio, 2), duration_s: round(f.duration_s, 1)
    })
  };
  if (reason) out.abstain_reason = reason;
  if (labels.length) out.label = labels.length === 1 ? labels[0] : labels;
  return out;
}

function classifyText(text, opts) {
  const parsed = parseLog(text);
  const sessions = groupSessions(parsed.events, opts && opts.gapSeconds);
  const results = [];
  for (const [id, evs] of sessions) results.push(classifySession(id, evs));
  return { format: parsed.format, parse_errors: parsed.errors, sessions: results };
}

module.exports = { parseLog, groupSessions, features, classifySession, classifyText, RULES, LABELS, MIN_REQUESTS, MIN_SCORE, MIN_MARGIN };
