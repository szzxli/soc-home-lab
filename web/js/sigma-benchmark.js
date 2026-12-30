(function (global) {
  'use strict';

  function lookupField(record, field) {
    var cur = record;
    var parts = String(field || '').split('.');
    for (var i = 0; i < parts.length; i++) {
      if (cur && typeof cur === 'object' && Object.prototype.hasOwnProperty.call(cur, parts[i])) {
        cur = cur[parts[i]];
      } else {
        return { found: false, value: undefined };
      }
    }
    return { found: true, value: cur };
  }

  function matchSingle(expected, actual, mod) {
    if (actual === undefined || actual === null) return false;
    var a = String(actual);
    var e = String(expected);
    if (mod === 're') {
      try { return new RegExp(e, 'i').test(a); } catch (_) { return false; }
    }
    var al = a.toLowerCase();
    var el = e.toLowerCase();
    if (mod === 'contains') return al.indexOf(el) !== -1;
    if (mod === 'startswith') return al.indexOf(el) === 0;
    if (mod === 'endswith') return el.length === 0 ? true : al.slice(-el.length) === el;
    return al === el;
  }

  function matchItem(item, record) {
    var got = lookupField(record, item.field);
    if (!got.found) return false;
    var values = item.values || [];
    var mods = Array.isArray(item.modifiers) ? item.modifiers : (item.modifier ? [item.modifier] : []);
    var requireAll = mods.indexOf('all') !== -1;
    var opMod = mods.find(function (m) { return m === 'contains' || m === 'startswith' || m === 'endswith' || m === 're'; }) || '';
    if (requireAll) {
      return values.length > 0 && values.every(function (v) { return matchSingle(v, got.value, opMod); });
    }
    return values.some(function (v) { return matchSingle(v, got.value, opMod); });
  }

  function matchSelection(items, record) {
    if (!items || !items.length) return false;
    return items.every(function (it) { return matchItem(it, record); });
  }

  function tokenize(cond) {
    var out = [], i = 0, s = String(cond || '');
    while (i < s.length) {
      if (/\s/.test(s[i])) { i++; continue; }
      if (s[i] === '(' || s[i] === ')') { out.push(s[i++]); continue; }
      var j = i;
      while (j < s.length && !/\s/.test(s[j]) && s[j] !== '(' && s[j] !== ')') j++;
      out.push(s.slice(i, j));
      i = j;
    }
    return out;
  }

  function evalCondition(condition, results) {
    var tokens = tokenize(condition);
    var pos = 0;
    function peek() { return pos < tokens.length ? tokens[pos] : null; }
    function next() { return tokens[pos++]; }
    function expand(pat) {
      if (pat === 'them') return Object.keys(results);
      if (pat.slice(-1) === '*') {
        var pre = pat.slice(0, -1);
        return Object.keys(results).filter(function (k) { return k.indexOf(pre) === 0; });
      }
      return Object.prototype.hasOwnProperty.call(results, pat) ? [pat] : [];
    }
    function parsePrimary() {
      var t = next();
      if (t === '(') {
        var v = parseOr();
        if (next() !== ')') throw new Error('Unbalanced parentheses in condition');
        return v;
      }
      if (t === '1' || t === 'all') {
        if (next() !== 'of') throw new Error('Expected "of" after "' + t + '"');
        var names = expand(next());
        if (!names.length) return false;
        return t === '1' ? names.some(function (n) { return !!results[n]; }) : names.every(function (n) { return !!results[n]; });
      }
      if (!Object.prototype.hasOwnProperty.call(results, t)) throw new Error('Unknown selection: ' + t);
      return !!results[t];
    }
    function parseNot() {
      if (peek() === 'not') { next(); return !parseNot(); }
      return parsePrimary();
    }
    function parseAnd() {
      var v = parseNot();
      while (peek() === 'and') { next(); var r = parseNot(); v = v && r; }
      return v;
    }
    function parseOr() {
      var v = parseAnd();
      while (peek() === 'or') { next(); var r = parseAnd(); v = v || r; }
      return v;
    }
    var val = parseOr();
    if (pos < tokens.length) throw new Error('Unexpected token in condition: ' + tokens[pos]);
    return val;
  }

  function matchRule(rule, record) {
    var results = {};
    var det = rule.detection || {};
    var names = Object.keys(det);
    for (var i = 0; i < names.length; i++) {
      results[names[i]] = matchSelection(det[names[i]], record);
    }
    if (!rule.condition) return names.length === 1 ? !!results[names[0]] : false;
    return evalCondition(rule.condition, results);
  }

  function unquote(s) {
    var t = String(s || '').trim();
    if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
      return t.slice(1, -1);
    }
    if (/^-?\d+$/.test(t)) return Number(t);
    return t;
  }

  function parseInlineList(s) {
    var inner = s.trim().slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(',').map(function (p) { return unquote(p); });
  }

  /** Lightweight Sigma YAML parser for browser rule editing & benchmarking. */
  function parseSigmaYaml(text) {
    var lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
    var rule = { id: 'custom-rule', title: 'Custom Sigma Rule', level: 'medium', detection: {}, condition: '' };
    var inDetection = false;
    var curSel = null;
    var curItem = null;

    for (var i = 0; i < lines.length; i++) {
      var raw = lines[i];
      var trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      var indent = raw.length - raw.replace(/^\s+/, '').length;

      if (indent === 0) {
        inDetection = false;
        curSel = null;
        curItem = null;
        var m0 = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
        if (!m0) continue;
        var k0 = m0[1], v0 = m0[2].trim();
        if (k0 === 'detection') { inDetection = true; }
        else if (k0 === 'title' && v0) rule.title = String(unquote(v0));
        else if (k0 === 'id' && v0) rule.id = String(unquote(v0));
        else if (k0 === 'level' && v0) rule.level = String(unquote(v0));
        continue;
      }

      if (!inDetection) continue;

      if (indent === 2) {
        curItem = null;
        var m2 = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
        if (!m2) continue;
        var k2 = m2[1], v2 = m2[2].trim();
        if (k2 === 'condition') {
          rule.condition = String(unquote(v2));
          curSel = null;
        } else {
          curSel = k2;
          rule.detection[curSel] = [];
        }
        continue;
      }

      if (curSel && indent >= 4 && trimmed.startsWith('- ')) {
        if (!curItem) throw new Error('List value without field under selection "' + curSel + '"');
        curItem.values.push(unquote(trimmed.slice(2)));
        continue;
      }

      if (curSel && indent >= 4) {
        var m4 = trimmed.match(/^([A-Za-z0-9_.|-]+)\s*:\s*(.*)$/);
        if (!m4) continue;
        var fieldSpec = m4[1].split('|');
        var fieldName = fieldSpec[0];
        var mods = fieldSpec.slice(1).map(function (x) { return x.toLowerCase(); });
        var v4 = m4[2].trim();
        curItem = { field: fieldName, modifiers: mods, values: [] };
        if (v4.startsWith('[') && v4.endsWith(']')) {
          curItem.values = parseInlineList(v4);
        } else if (v4 !== '') {
          curItem.values = [unquote(v4)];
        }
        rule.detection[curSel].push(curItem);
      }
    }

    if (!Object.keys(rule.detection).length) {
      throw new Error('No detection selections found in YAML.');
    }
    if (!rule.condition) {
      var keys = Object.keys(rule.detection);
      if (keys.length === 1) rule.condition = keys[0];
      else throw new Error('Missing detection.condition.');
    }
    return rule;
  }


  /* ---- Opt-in hardened input normalization (defense) ----
     Applied to a copy of the record before matching. The hardened decision is
     raw match OR normalized match, so rules that key on an obfuscation marker
     (for example %3f, %5c, /../) keep their raw detection. */
  var HARDEN_SKIP = { _id: 1, _label: 1, _reason: 1, _context: 1, 'c-ip': 1, Time: 1, eventTime: 1, ProcessGuid: 1, ParentProcessGuid: 1 };
  var BINARY_ALIASES = [
    [/\/busybox(?=$|[\s"'\/])/g, '/sh'],
    [/\/aria2c(?=$|[\s"'])/g, '/curl']
  ];

  function decodePercent(s) {
    var cur = s;
    for (var round = 0; round < 3; round++) {
      var next = cur.replace(/%([0-9a-fA-F]{2})/g, function (m, hex) {
        var code = parseInt(hex, 16);
        // Decode only printable ASCII; leave other escapes as written.
        return (code >= 0x20 && code <= 0x7e) ? String.fromCharCode(code) : m;
      });
      if (next === cur) break;
      cur = next;
    }
    return cur;
  }

  function canonicalPath(s) {
    if (s.indexOf('/') === -1 && s.indexOf('\\') === -1) return s;
    var v = s.replace(/\\/g, '/');
    // Collapse repeated slashes, but keep a URL scheme separator "://".
    v = v.replace(/([^:])\/{2,}/g, '$1/').replace(/^\/{2,}/, '/');
    // Resolve "." and ".." segments (segment must be exactly . or ..).
    var parts = v.split('/');
    var out = [];
    for (var i = 0; i < parts.length; i++) {
      var seg = parts[i];
      if (seg === '.' && i > 0) continue;
      if (seg === '..' && out.length && out[out.length - 1] !== '..' && out[out.length - 1] !== '' ) { out.pop(); continue; }
      if (seg === '..' && out.length && out[out.length - 1] === '') { continue; }
      out.push(seg);
    }
    return out.join('/');
  }

  function joinWhitespace(s) {
    var v = s.replace(/[ \t]*\/[ \t]*/g, '/');
    v = v.replace(/[ \t]+/g, ' ');
    return v;
  }

  function aliasBinaries(s) {
    var v = s;
    for (var i = 0; i < BINARY_ALIASES.length; i++) v = v.replace(BINARY_ALIASES[i][0], BINARY_ALIASES[i][1]);
    return v;
  }

  // Remove a space or tab that splits a percent escape, e.g. "% 2e" or "%2 e".
  function repairPercentEscapes(s) {
    var v = s, prev;
    do {
      prev = v;
      v = v.replace(/%[ \t]+([0-9a-fA-F]{2})/g, '%$1').replace(/(%[0-9a-fA-F]+)[ \t]+([0-9a-fA-F])/g, '$1$2');
    } while (v !== prev);
    return v;
  }

  // Remove a space or tab inserted between two letters or digits of one token.
  function joinSplitTokens(s) {
    var v = s, prev;
    do {
      prev = v;
      v = v.replace(/([A-Za-z0-9])[ \t]+([A-Za-z0-9])/g, '$1$2').replace(/([A-Za-z0-9])[ \t]+\.([A-Za-z0-9])/g, '$1.$2').replace(/([A-Za-z0-9])\.[ \t]+([A-Za-z0-9])/g, '$1.$2');
    } while (v !== prev);
    return v;
  }

  function canonicalSlashes(s, keepBackslash) {
    var v = keepBackslash ? s : s.replace(/\\/g, '/');
    return v.replace(/([^:])\/{2,}/g, '$1/').replace(/^\/{2,}/, '/');
  }

  var DEFAULT_DEFENSE_FLAGS = {
    urlDecode: true,
    caseFold: true,
    pathCanonicalize: true,
    whitespaceJoin: true,
    altBinary: true
  };

  function pipelineWithFlags(s, flags, opts) {
    var f = flags || DEFAULT_DEFENSE_FLAGS;
    var o = opts || {};
    var v = String(s);
    if (f.whitespaceJoin && o.joinTokens) v = repairPercentEscapes(v);
    if (f.urlDecode) v = decodePercent(v);
    if (f.caseFold) v = v.toLowerCase();
    if (f.whitespaceJoin) {
      v = joinWhitespace(v);
      if (o.joinTokens) v = joinSplitTokens(v);
    }
    if (f.pathCanonicalize) {
      v = o.resolveDots ? canonicalPath(v) : canonicalSlashes(v, o.keepBackslash);
    }
    if (f.altBinary) v = aliasBinaries(v);
    return v;
  }

  function pipeline(s, resolveDots, joinTokens, keepBackslash) {
    return pipelineWithFlags(s, DEFAULT_DEFENSE_FLAGS, {
      resolveDots: resolveDots,
      joinTokens: joinTokens,
      keepBackslash: keepBackslash
    });
  }

  // Default normalized view: full path canonicalization, whitespace next to "/" removed.
  function normalizeString(s) {
    return pipeline(s, true, false);
  }

  // Extra views used by the hardened matcher:
  //  - keepDots: same pipeline without resolving "."/"..", so rules that key on
  //    traversal markers ("..", "/../") still see them after decoding.
  //  - joined: also rejoins tokens split by an inserted space or tab.
  function normalizeStringKeepDots(s) { return pipeline(s, false, false); }
  function normalizeStringJoined(s) { return pipeline(s, true, true); }
  function normalizeStringJoinedKeepDots(s) { return pipeline(s, false, true); }
  // Keep backslashes (after decoding %5c) and ".." so rules that key on a
  // backslash or traversal marker still see them.
  function normalizeStringKeepMarkers(s) { return pipeline(s, false, false, true); }
  function normalizeStringJoinedKeepMarkers(s) { return pipeline(s, false, true, true); }

  function mapRecord(record, fn) {
    if (Array.isArray(record)) return record.map(function (x) { return mapRecord(x, fn); });
    if (record && typeof record === 'object') {
      var out = {};
      Object.keys(record).forEach(function (k) {
        out[k] = HARDEN_SKIP[k] ? record[k] : mapRecord(record[k], fn);
      });
      return out;
    }
    if (typeof record === 'string') return fn(record);
    return record;
  }

  function normalizeRecord(record) {
    if (Array.isArray(record)) return record.map(normalizeRecord);
    if (record && typeof record === 'object') {
      var out = {};
      Object.keys(record).forEach(function (k) {
        out[k] = HARDEN_SKIP[k] ? record[k] : normalizeRecord(record[k]);
      });
      return out;
    }
    if (typeof record === 'string') return normalizeString(record);
    return record;
  }

  function hardenedViewsWithFlags(record, flags) {
    var f = flags || DEFAULT_DEFENSE_FLAGS;
    if (!f.urlDecode && !f.caseFold && !f.pathCanonicalize && !f.whitespaceJoin && !f.altBinary) {
      return [];
    }
    var joinModes = f.whitespaceJoin ? [false, true] : [false];
    var pathModes = f.pathCanonicalize
      ? [
          { resolveDots: true, keepBackslash: false },
          { resolveDots: false, keepBackslash: false },
          { resolveDots: false, keepBackslash: true }
        ]
      : [{ resolveDots: false, keepBackslash: false }];
    var views = [];
    for (var j = 0; j < joinModes.length; j++) {
      for (var p = 0; p < pathModes.length; p++) {
        (function (jt, pm) {
          views.push(mapRecord(record, function (s) {
            return pipelineWithFlags(s, f, {
              resolveDots: pm.resolveDots,
              joinTokens: jt,
              keepBackslash: pm.keepBackslash
            });
          }));
        })(joinModes[j], pathModes[p]);
      }
    }
    return views;
  }

  // Hardened decision: match if the raw record or any normalized view matches.
  function hardenedViews(record) {
    return hardenedViewsWithFlags(record, DEFAULT_DEFENSE_FLAGS);
  }

  function matchRuleWithDefense(rule, record, flags) {
    if (matchRule(rule, record)) return true;
    return hardenedViewsWithFlags(record, flags).some(function (v) { return matchRule(rule, v); });
  }

  function matchRuleHardened(rule, record) {
    return matchRuleWithDefense(rule, record, DEFAULT_DEFENSE_FLAGS);
  }

  function scoreRuleOnPack(rule, pack, options) {
    var hardened = !!(options && options.hardened);
    var records = (pack && pack.records) || [];
    var tp = 0, fp = 0, fn = 0, tn = 0;
    var missedAttacks = [];
    var falsePositives = [];

    for (var i = 0; i < records.length; i++) {
      var rec = records[i];
      var hit = hardened ? matchRuleHardened(rule, rec) : matchRule(rule, rec);
      var isMal = rec._label === 'malicious';
      if (hit && isMal) tp++;
      else if (hit && !isMal) { fp++; falsePositives.push(rec); }
      else if (!hit && isMal) { fn++; missedAttacks.push(rec); }
      else tn++;
    }

    var precision = (tp + fp) ? tp / (tp + fp) : 0;
    var recall = (tp + fn) ? tp / (tp + fn) : 0;
    var f1 = (precision + recall) ? (2 * precision * recall) / (precision + recall) : 0;
    var fpr = (fp + tn) ? fp / (fp + tn) : 0;

    return {
      ruleId: rule.id || 'custom',
      ruleTitle: rule.title || 'Custom Rule',
      level: rule.level || 'medium',
      tp: tp, fp: fp, fn: fn, tn: tn,
      totalMalicious: tp + fn,
      totalBenign: fp + tn,
      precision: Number(precision.toFixed(4)),
      recall: Number(recall.toFixed(4)),
      f1: Number(f1.toFixed(4)),
      fpr: Number(fpr.toFixed(4)),
      missedAttacks: missedAttacks,
      falsePositives: falsePositives
    };
  }

  function scoreRulesLeaderboard(rules, pack) {
    return (rules || [])
      .map(function (r) { return scoreRuleOnPack(r, pack); })
      .sort(function (a, b) { return (b.f1 - a.f1) || (a.fp - b.fp) || (b.tp - a.tp); });
  }

  var api = {
    lookupField: lookupField,
    matchRule: matchRule,
    parseSigmaYaml: parseSigmaYaml,
    scoreRuleOnPack: scoreRuleOnPack,
    normalizeRecord: normalizeRecord,
    normalizeString: normalizeString,
    DEFAULT_DEFENSE_FLAGS: DEFAULT_DEFENSE_FLAGS,
    hardenedViewsWithFlags: hardenedViewsWithFlags,
    matchRuleWithDefense: matchRuleWithDefense,
    matchRuleHardened: matchRuleHardened,
    scoreRulesLeaderboard: scoreRulesLeaderboard
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (global) global.SIGMA_BENCHMARK = api;
})(typeof window !== 'undefined' ? window : globalThis);
