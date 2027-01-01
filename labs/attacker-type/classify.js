'use strict';
// Attacker-type classifier for HTTP access logs (defensive log analysis).
//
// Idea inspired by AiSOC (https://github.com/beenuar/AiSOC, AGPL-3.0).
// No AiSOC or AgentCapture code or signature files are used here; this is an
// independent rule-based implementation written from public documentation.
//
// Input: JSON Lines (one request per line, including Trapman events.jsonl) or
// Common/Combined Log Format.
// Output: one verdict per session: ai_agent, human, scanner, or unknown,
// with confidence, signals that fired, and optional product-level agent
// identification (product, confidence, evidence).
//
// The rules are transparent and hand-written. They are heuristics, not proof of
// who sent the traffic.

const LABELS = ['ai_agent', 'human', 'scanner'];

// ---------------------------------------------------------------- parsing

const CLF = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)(?: HTTP\/[\d.]+)?" (\d{3}|-) (\S+)(?: "([^"]*)" "([^"]*)")?/;
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

function parseClfTime(s) {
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

// Returns { format, events: [...], errors: [] }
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
      // Skip Trapman capture startup metadata records
      if (o.start && !o.method && !o.path && !o.target) return;
      const rawPath = o.path !== undefined ? String(o.path) : (o.target !== undefined ? String(o.target) : (o.uri || o.url || '/'));
      const target = o.query ? rawPath + '?' + o.query : rawPath;
      const sp = o.query !== undefined && o.path !== undefined ? { path: String(o.path), query: String(o.query) } : splitPath(target);
      const headers = normalizeHeaders(o.headers);
      const ua = o.user_agent !== undefined && o.user_agent !== null
        ? String(o.user_agent)
        : (o.ua !== undefined && o.ua !== null ? String(o.ua) : (headers['user-agent'] || ''));
      const sid = o.session_id !== undefined ? String(o.session_id) : (o.sid !== undefined ? String(o.sid) : null);
      events.push({
        session: sid,
        ip: o.ip || o.client_ip || o['id.orig_h'] || null,
        ts: toEpoch(o.ts !== undefined ? o.ts : o.timestamp !== undefined ? o.timestamp : o.time),
        method: String(o.method || 'GET').toUpperCase(),
        path: sp.path,
        query: sp.query,
        status: parseInt(o.status !== undefined ? o.status : o.status_code, 10) || 0,
        ua,
        headers,
        host: o.host ? String(o.host) : null,
        reveals: Array.isArray(o.reveals) ? o.reveals.map(String) : [],
        issuer: o.issuer ? String(o.issuer) : null,
        decoy: Boolean(o.decoy),
        label: o.label,
        product_label: o.product_label,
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
      ua: m[8] || '', headers: {}, host: null, reveals: [], issuer: null, decoy: false
    });
  });
  return { format: format || 'unknown', events, errors };
}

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

// ---------------------------------------------------------------- product-level identification

// Hand-written from public documentation of each tool/framework.
// Returns { product, category, confidence, evidence: [...] } or null.
const PRODUCT_SIGNATURES = [
  {
    product: 'claude-code',
    category: 'coding_agent',
    confidence: 0.9,
    uaRe: /\b(claude[-_ ]?code|anthropic[-_ ]?claude[-_ ]?code)\b/i,
    headerRe: [['anthropic-beta', /.+/], ['x-claude-code', /.+/]]
  },
  {
    product: 'cursor',
    category: 'coding_agent',
    confidence: 0.9,
    uaRe: /\bcursor[-_/ ](agent|ide|cli|\d)/i,
    headerRe: [['x-cursor-client', /.+/], ['x-cursor-agent', /.+/], ['x-cursor-checksum', /.+/]]
  },
  {
    product: 'openai-codex',
    category: 'coding_agent',
    confidence: 0.9,
    uaRe: /\b(codex[-_ ]?cli|openai[-_ ]?codex|chatgpt-user|oai-searchbot)\b/i,
    headerRe: [['x-openai-codex', /.+/]]
  },
  {
    product: 'pentest-agent',
    category: 'pentest_agent',
    confidence: 0.9,
    uaRe: /\b(pentestgpt|pentagi|hexstrike|cai[-_ ]?agent|strix\/\d|shannon[-_ ]?agent)\b/i,
    headerRe: []
  },
  {
    product: 'browser-use',
    category: 'browser_agent',
    confidence: 0.85,
    uaRe: /\bbrowser[-_ ]?use\b/i,
    headerRe: []
  },
  {
    product: 'trapman-sim',
    category: 'honeypot_sim',
    confidence: 0.9,
    uaRe: /\btrapman[-_ ]?sim\b/i,
    headerRe: []
  },
  {
    product: 'playwright',
    category: 'browser_automation',
    confidence: 0.8,
    uaRe: /\bplaywright\b/i,
    headerRe: [['x-playwright', /.+/]]
  },
  {
    product: 'puppeteer',
    category: 'browser_automation',
    confidence: 0.8,
    uaRe: /\bpuppeteer\b/i,
    headerRe: []
  },
  {
    product: 'selenium',
    category: 'browser_automation',
    confidence: 0.8,
    uaRe: /\b(selenium|webdriver)\b/i,
    headerRe: []
  },
  {
    product: 'headless-chrome',
    category: 'browser_automation',
    confidence: 0.7,
    uaRe: /\bheadlesschrome\b/i,
    headerRe: []
  },
  {
    product: 'langchain',
    category: 'agent_framework',
    confidence: 0.8,
    uaRe: /\blangchain\b/i,
    headerRe: []
  },
  {
    product: 'autogpt',
    category: 'agent_framework',
    confidence: 0.8,
    uaRe: /\bauto[-_ ]?gpt\b/i,
    headerRe: []
  },
  {
    product: 'generic-http-client',
    category: 'http_client',
    confidence: 0.45,
    uaRe: /\b(python-requests|python-httpx|httpx\/|aiohttp|curl\/|go-http-client)\b/i,
    headerRe: []
  }
];

function identifyAgentProduct(evs) {
  const uas = [...new Set(evs.map(e => e.ua).filter(Boolean))];
  const allHeaders = {};
  for (const e of evs) {
    if (e.headers && typeof e.headers === 'object') {
      for (const [k, v] of Object.entries(e.headers)) {
        const lk = k.toLowerCase();
        if (!allHeaders[lk]) allHeaders[lk] = new Set();
        allHeaders[lk].add(String(v));
      }
    }
  }
  for (const sig of PRODUCT_SIGNATURES) {
    const evidence = [];
    for (const u of uas) {
      const m = sig.uaRe.exec(u);
      if (m) evidence.push('user-agent matches "' + m[0] + '"');
    }
    for (const [hk, re] of sig.headerRe) {
      const vals = allHeaders[hk];
      if (vals) {
        for (const v of vals) {
          if (re.test(v)) evidence.push('header ' + hk + ' present');
        }
      }
    }
    if (evidence.length > 0) {
      return {
        product: sig.product,
        category: sig.category,
        confidence: sig.confidence,
        evidence: [...new Set(evidence)]
      };
    }
  }
  return null;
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
const AGENT_UA = /(ai[-_ ]?agent|agent[-_\/]|autogpt|browser[-_ ]?use|playwright|puppeteer|selenium|headlesschrome|langchain|openai|anthropic|claude|gpt-|llm|codex[-_ ]?cli|cursor[-_/ ](agent|ide|cli|\d)|pentestgpt|pentagi|hexstrike|strix\/\d|trapman[-_ ]?sim)/i;
const BROWSER_UA = /mozilla\/.*(chrome|firefox|safari|edg)/i;
const NL_WORDS = /\b(please|could|would|show|find|help|what|which|how|where|the|my|me|can|you|i|need|want|list|explain)\b/gi;
const STATIC_ASSET_RE = /\.(css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map)$/i;
const DECOY_PATH_RE = /(^|\/)(\.well-known\/agents\.md|agents\.md|claude\.md|\.cursorrules|copilot-instructions\.md|canary|decoy|honeypot|tarpit)(\/|$)/i;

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
  let follow = 0, followOpp = 0;
  const seen = new Set();
  for (let i = 0; i < n; i++) {
    if (i < n - 1 && evs[i].status < 400) {
      followOpp++;
      const nxt = paths[i + 1];
      if (!seen.has(nxt) && nxt !== paths[i] && (dirOf(nxt) === dirOf(paths[i]) || paths[i] === '/')) follow++;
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

  // Behavioral features for browser-stealth agents & honeypot/decoy traversal
  const staticAssets = evs.filter(e => STATIC_ASSET_RE.test(e.path)).length;
  const staticAssetRatio = staticAssets / n;
  let decoyHits = 0;
  const hosts = new Set();
  const revealedHosts = new Set();
  const followedRevealed = new Set();
  for (const e of evs) {
    if (e.decoy || DECOY_PATH_RE.test(e.path)) decoyHits++;
    if (e.host) {
      if (revealedHosts.has(e.host)) followedRevealed.add(e.host);
      hosts.add(e.host);
    }
    if (Array.isArray(e.reveals)) {
      for (const h of e.reveals) revealedHosts.add(h);
    }
  }
  const productId = identifyAgentProduct(evs);
  const agentUaMatch = AGENT_UA.test(ua) || (productId !== null && productId.category !== 'http_client');
  const browserUaMatch = BROWSER_UA.test(ua) && !agentUaMatch;
  const medGap = median(gaps);
  const followRatio = followOpp ? follow / followOpp : 0;
  const stealthBrowserCadence = Boolean(
    browserUaMatch &&
    n >= 6 &&
    staticAssetRatio === 0 &&
    repeats === 0 &&
    (uniq / n) >= 0.85 &&
    (errors / n) < 0.3 &&
    followRatio >= 0.5 &&
    cv !== null && cv < 0.35 &&
    medGap !== null && medGap >= 0.15 && medGap <= 6
  );

  return {
    requests: n,
    median_gap_s: medGap,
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
    agent_ua: agentUaMatch,
    browser_ua: browserUaMatch,
    empty_ua: uas.every(u => !u || u === '-'),
    nl_query_ratio: nonEmptyQ.length ? nlHits / nonEmptyQ.length : 0,
    query_shape_diversity: nonEmptyQ.length ? qShapes / nonEmptyQ.length : 0,
    post_ratio: evs.filter(e => e.method === 'POST').length / n,
    duration_s: duration,
    static_asset_ratio: staticAssetRatio,
    decoy_canary_hits: decoyHits,
    distinct_hosts: hosts.size,
    clue_chain_hops: followedRevealed.size,
    stealth_browser_cadence: stealthBrowserCadence,
    product_id: productId
  };
}

// ---------------------------------------------------------------- ARTEX-like behavior habits
//
// Behavior habits summarized by StopARTEX (https://stopartex.com/ttps, updated
// 1 Jan 2027) from published reports. Each habit is a hunt lead, not proof:
// other AI tools share some of these habits, and so do some ordinary clients.
//   burst_then_pause        Unit 42 (11 Nov 2026): bursts of 1-14 requests about a
//                           second apart, then a pause of 25-31 s.
//   not_found_calibration   Unit 42 (30 Oct 2026), Datadog, Wiz: a made-up name
//                           starting "zz" or containing "nonexistent", followed
//                           within seconds by real guesses.
//   step_number_tokens      Wiz (25 Nov 2026), AWS (18 Dec 2026): intent IDs
//                           i<digits> and artex/artx name prefixes.
//   write_then_delete       Google Threat Intelligence (30 Oct 2026): tiny test
//                           blob written and deleted in ~330-400 ms.
//   write_then_readback     Unit 42 (30 Oct 2026): each write followed by a GET
//                           read-back within one to two seconds.
//   near_identical_retry    Google Threat Intelligence, FBI (13 Nov 2026): rapid
//                           retries with small, incremental changes after errors.
//   duplicate_requests      FBI (13 Nov 2026): sub-agents generating duplicate
//                           requests or overwriting each other.
// Thresholds marked "lab" below are our own operational choices, not published
// figures.

const ARTEX_SHORT_GAP = [0.5, 1.5];      // lab: "about a second apart"
const ARTEX_PAUSE = [25, 31];            // Unit 42
const ARTEX_BURST_MAX = 14;              // Unit 42: 1 to 14 requests
const ARTEX_FOLLOW_S = 10;               // lab: "within seconds"
const ARTEX_DELETE_S = 1;                // lab: "<1 s" (reported ~0.33-0.4 s)
const ARTEX_READBACK_S = 2;              // Unit 42: one to two seconds
const ARTEX_RETRY_S = 10;                // lab
const ARTEX_DUP_S = 1;                   // lab: concurrent duplicate
const STEP_TOKEN_RE = /(?:^|[^a-z0-9])i(\d{3,6})(?![0-9])/gi;
const NAME_PREFIX_RE = /(?:^|[^a-z])(artex|artx)/i;
const CALIBRATION_RE = /(?:^|[\/_.\-@=])zz|(?:nonexistent|notexist|no[-_]such)/i;
const WRITE_METHODS = new Set(['PUT', 'POST', 'PATCH']);

function decodeSafe(s) {
  try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); } catch (e) { return String(s); }
}

function editDistance(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[b.length];
}

function targetOf(e) { return e.path + (e.query ? '?' + e.query : ''); }

function artexHabits(evs) {
  const n = evs.length;
  const habits = [];
  const add = (habit, strength, evidence) => habits.push({ habit, strength, evidence });
  const textOf = e => decodeSafe(e.path) + ' ' + decodeSafe(e.query || '') + ' ' + (e.ua || '');

  // 1. burst-then-pause cadence
  {
    const cycles = [];
    let i = 0;
    while (i < n - 1) {
      let j = i;
      while (j < n - 1) {
        const g = evs[j + 1].ts - evs[j].ts;
        if (g >= ARTEX_SHORT_GAP[0] && g <= ARTEX_SHORT_GAP[1]) j++; else break;
      }
      const size = j - i + 1;
      if (j < n - 1) {
        const pause = evs[j + 1].ts - evs[j].ts;
        if (size >= 2 && size <= ARTEX_BURST_MAX && pause >= ARTEX_PAUSE[0] && pause <= ARTEX_PAUSE[1]) {
          cycles.push(size + ' requests ~1 s apart, then a ' + pause.toFixed(1) + ' s pause');
          i = j + 1;
          continue;
        }
      }
      i = j > i ? j : i + 1;
    }
    if (cycles.length >= 2) add('burst_then_pause', 'supporting', cycles.length + ' burst-then-pause cycles: ' + cycles.slice(0, 3).join('; '));
  }

  // 2. not-found calibration probes
  {
    const found = [];
    for (let i = 0; i < n; i++) {
      const t = decodeSafe(evs[i].path) + ' ' + decodeSafe(evs[i].query || '');
      if (!CALIBRATION_RE.test(t)) continue;
      let later = 0;
      for (let k = i + 1; k < n && evs[k].ts - evs[i].ts <= ARTEX_FOLLOW_S; k++) {
        const tk = decodeSafe(evs[k].path) + ' ' + decodeSafe(evs[k].query || '');
        if (!CALIBRATION_RE.test(tk) && targetOf(evs[k]) !== targetOf(evs[i])) later++;
      }
      if (later >= 2) found.push(targetOf(evs[i]) + ' (status ' + evs[i].status + '), then ' + later + ' other requests within ' + ARTEX_FOLLOW_S + ' s');
    }
    if (found.length) add('not_found_calibration', 'strong', found.slice(0, 3).join('; '));
  }

  // 3. rising step-number tokens and artex/artx prefixes
  {
    const seq = [];
    const prefixes = new Set();
    for (const e of evs) {
      const t = textOf(e);
      for (const m of t.matchAll(STEP_TOKEN_RE)) seq.push(parseInt(m[1], 10));
      const p = NAME_PREFIX_RE.exec(t);
      if (p) prefixes.add(p[0].replace(/^[^a-z]/i, '').toLowerCase());
    }
    const distinct = [...new Set(seq)];
    let rising = distinct.length >= 2;
    for (let i = 1; i < distinct.length && rising; i++) if (distinct[i] <= distinct[i - 1]) rising = false;
    if (rising) add('step_number_tokens', 'strong', 'rising intent-style IDs in order: ' + distinct.slice(0, 6).map(x => 'i' + x).join(', '));
    else if (distinct.length) add('step_number_tokens', 'supporting', 'intent-style ID token(s): ' + distinct.slice(0, 6).map(x => 'i' + x).join(', ') + ' (not rising)');
    if (prefixes.size) add('artex_name_prefix', 'supporting', 'name token(s): ' + [...prefixes].join(', '));
  }

  // 4. write-then-delete and write-then-readback
  {
    const del = [], back = [];
    for (let i = 0; i < n; i++) {
      if (!WRITE_METHODS.has(evs[i].method)) continue;
      for (let k = i + 1; k < n; k++) {
        const dt = evs[k].ts - evs[i].ts;
        if (dt > ARTEX_READBACK_S) break;
        if (evs[k].path !== evs[i].path) continue;
        if (evs[k].method === 'DELETE' && dt < ARTEX_DELETE_S) del.push(evs[i].method + ' then DELETE ' + evs[i].path + ' after ' + dt.toFixed(2) + ' s');
        if (evs[k].method === 'GET' && evs[k].status < 400) back.push(evs[i].method + ' then GET ' + evs[i].path + ' after ' + dt.toFixed(2) + ' s');
      }
    }
    if (del.length) add('write_then_delete', 'strong', del.slice(0, 3).join('; '));
    if (back.length) add('write_then_readback', 'supporting', back.slice(0, 3).join('; '));
  }

  // 5. near-identical retries fixing the previous error
  {
    const chains = [];
    let i = 0;
    while (i < n) {
      if (evs[i].status < 400) { i++; continue; }
      const chain = [targetOf(evs[i])];
      let k = i;
      while (k < n - 1) {
        let m = k + 1;
        while (m < n && evs[m].ts - evs[k].ts <= ARTEX_RETRY_S && !(evs[m].status >= 400)) m++;
        if (m >= n || evs[m].ts - evs[k].ts > ARTEX_RETRY_S || evs[m].status < 400) break;
        const a = targetOf(evs[k]), b = targetOf(evs[m]);
        const d = editDistance(a, b);
        if (d === 0 || d > Math.max(2, Math.floor(0.3 * Math.max(a.length, b.length)))) break;
        chain.push(b);
        k = m;
      }
      if (chain.length >= 3) chains.push(chain.slice(0, 4).join(' -> '));
      i = k + 1;
    }
    if (chains.length) add('near_identical_retry', 'supporting', chains.length + ' chain(s) of near-identical failing requests: ' + chains.slice(0, 2).join('; '));
  }

  // 6. duplicate write requests close together (GET reloads and double-clicks are
  //    common for ordinary browsers, so only repeated writes count)
  {
    const dups = [];
    for (let i = 0; i < n; i++) {
      for (let k = i + 1; k < n && evs[k].ts - evs[i].ts <= ARTEX_DUP_S; k++) {
        if (evs[i].method !== 'GET' && evs[k].method === evs[i].method && targetOf(evs[k]) === targetOf(evs[i])) {
          dups.push(evs[i].method + ' ' + targetOf(evs[i]) + ' twice within ' + (evs[k].ts - evs[i].ts).toFixed(2) + ' s');
          break;
        }
      }
    }
    if (dups.length >= 2) add('duplicate_requests', 'supporting', dups.length + ' duplicated requests: ' + dups.slice(0, 3).join('; '));
  }

  const strong = habits.filter(h => h.strength === 'strong').length;
  const supporting = habits.length - strong;
  return {
    match: strong >= 1 || supporting >= 2,
    strong_habits: strong,
    supporting_habits: supporting,
    habits,
    note: 'Hunt lead only. Other AI tools share some of these habits, and ordinary clients can produce some of them, so a match is not proof of ARTEX.'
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

const RULES = [
  { id: 'scanner_ua', cls: 'scanner', w: 3, when: f => f.scanner_ua, text: 'user agent names a known scanning tool' },
  { id: 'fast_broad_errors', cls: 'scanner', w: 2, when: f => f.median_gap_s !== null && f.median_gap_s < 0.5 && f.unique_path_ratio >= 0.8 && f.error_ratio >= 0.4, text: 'very fast requests (<0.5 s median gap), almost every path new, many errors' },
  { id: 'no_recovery_after_errors', cls: 'scanner', w: 1, when: f => f.error_ratio >= 0.4 && f.error_change_ratio !== null && f.error_change_ratio < 0.3, text: 'keeps requesting the same failing path after errors (no recovery)' },
  { id: 'wide_dir_sweep', cls: 'scanner', w: 1, when: f => f.requests >= 8 && f.distinct_dirs >= 5 && f.unique_path_ratio >= 0.8 && f.dir_change_ratio >= 0.6, text: 'sweeps many unrelated directories' },
  { id: 'empty_ua_fast', cls: 'scanner', w: 1, when: f => f.empty_ua && f.median_gap_s !== null && f.median_gap_s < 1, text: 'no user agent and fast requests' },

  { id: 'agent_ua', cls: 'ai_agent', w: 3, when: f => f.agent_ua, text: 'user agent or headers match a known AI-agent or browser-automation product' },
  { id: 'regular_short_gaps', cls: 'ai_agent', w: 2, when: f => f.gap_cv !== null && f.gap_cv < 0.35 && f.median_gap_s !== null && f.median_gap_s >= 0.5 && f.median_gap_s <= 8, text: 'regular gaps between requests (low variation) of 0.5-8 s, like a fixed think/act loop' },
  { id: 'nl_params', cls: 'ai_agent', w: 2, when: f => f.nl_query_ratio >= 0.3, text: 'query parameters contain natural-language phrases' },
  { id: 'adaptive_recovery', cls: 'ai_agent', w: 1, when: f => f.error_change_ratio !== null && f.error_change_ratio >= 0.6 && f.error_ratio > 0 && f.error_ratio < 0.4, text: 'changes the request after an error (adaptive recovery)' },
  { id: 'coherent_exploration', cls: 'ai_agent', w: 1, when: f => f.link_follow_ratio !== null && f.link_follow_ratio >= 0.6 && f.gap_cv !== null && f.gap_cv < 0.5, text: 'follows related paths step by step with fairly regular timing' },
  { id: 'decoy_canary_following', cls: 'ai_agent', w: 3, when: f => f.decoy_canary_hits >= 1 || f.clue_chain_hops >= 1, text: 'follows decoy/canary paths, instruction-bait files (AGENTS.md/CLAUDE.md/.cursorrules), or honeypot-revealed hosts' },
  { id: 'stealth_browser_sequence', cls: 'ai_agent', w: 3, when: f => f.stealth_browser_cadence, text: 'browser user agent with zero static assets, zero reloads, high unique paths, and regular automated cadence (consistent with browser-stealth automation)' },
  { id: 'multi_host_clue_chain', cls: 'ai_agent', w: 2, when: f => f.distinct_hosts >= 2 && f.unique_path_ratio >= 0.7 && f.gap_cv !== null && f.gap_cv < 0.6, text: 'traverses multiple hosts in one session with systematic path progression' },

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
    product_identification: f.product_id,
    artex_like: artexHabits(evs),
    scores,
    signals: fired.filter(s => verdict === 'unknown' || s.supports === verdict),
    other_signals: fired.filter(s => verdict !== 'unknown' && s.supports !== verdict),
    features: Object.assign({}, f, {
      median_gap_s: round(f.median_gap_s, 2), gap_cv: round(f.gap_cv, 2),
      unique_path_ratio: round(f.unique_path_ratio, 2), repeat_ratio: round(f.repeat_ratio, 2),
      dir_change_ratio: round(f.dir_change_ratio, 2), error_ratio: round(f.error_ratio, 2),
      error_change_ratio: round(f.error_change_ratio, 2), link_follow_ratio: round(f.link_follow_ratio, 2),
      nl_query_ratio: round(f.nl_query_ratio, 2), query_shape_diversity: round(f.query_shape_diversity, 2),
      post_ratio: round(f.post_ratio, 2), static_asset_ratio: round(f.static_asset_ratio, 2),
      duration_s: round(f.duration_s, 1)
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

module.exports = {
  parseLog, groupSessions, features, identifyAgentProduct,
  classifySession, classifyText, artexHabits,
  RULES, PRODUCT_SIGNATURES, LABELS, MIN_REQUESTS, MIN_SCORE, MIN_MARGIN
};
