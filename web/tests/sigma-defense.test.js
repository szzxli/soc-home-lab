const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const sb = require('../js/sigma-benchmark.js');

const data = JSON.parse(fs.readFileSync(path.join(__dirname, '../data/telemetry-benchmarks.json'), 'utf8'));

test('hardened normalization decodes, folds case, canonicalizes paths, and maps aliases', () => {
  assert.equal(sb.normalizeString('/cgi-bin//zysh%2dcgi'), '/cgi-bin/zysh-cgi');
  assert.equal(sb.normalizeString('/public/..%252f%255Cexample.invalid'), '/example.invalid');
  assert.equal(sb.normalizeString('/a/ /b'), '/a/b');
  assert.equal(sb.normalizeString('/bin/busybox'), '/bin/sh');
  assert.equal(sb.normalizeString('/usr/bin/aria2c'), '/usr/bin/curl');
  assert.equal(sb.normalizeString('/(S(X))/.../.../x'), '/(s(x))/.../.../x');
});

test('default scoring stays raw; hardened is opt-in', () => {
  const p = data.packs.find(x => x.id === 'pair-zyxel-2022-0342');
  const rule = sb.parseSigmaYaml(p.starterYaml);
  const rec = Object.assign({}, p.records.find(r => r._label === 'malicious'), { 'cs-uri-stem': '/cgi-bin//zysh%2dcgi' });
  assert.equal(sb.matchRule(rule, rec), false);
  assert.equal(sb.matchRuleHardened(rule, rec), true);
  const pack = { records: [rec] };
  assert.equal(sb.scoreRuleOnPack(rule, pack).tp, 0);
  assert.equal(sb.scoreRuleOnPack(rule, pack, { hardened: true }).tp, 1);
});

test('hardened matching keeps detections that key on obfuscation markers', () => {
  for (const id of ['pair-grafana-2025-4123', 'pair-fortiweb-2026-142383', 'pair-nemesiis-2026-142748']) {
    const p = data.packs.find(x => x.id === id);
    const rule = sb.parseSigmaYaml(p.starterYaml);
    for (const r of p.records.filter(r => r._label === 'malicious')) {
      assert.equal(sb.matchRuleHardened(rule, r), true, id + ' ' + r._id);
    }
  }
});

test('hardened scoring does not add false positives on clean packs', () => {
  for (const p of data.packs) {
    const rule = sb.parseSigmaYaml(p.starterYaml);
    const a = sb.scoreRuleOnPack(rule, p);
    const b = sb.scoreRuleOnPack(rule, p, { hardened: true });
    assert.equal(b.fp, a.fp, p.id);
    assert.ok(b.tp >= a.tp, p.id);
  }
});

test('individual defense view flags can be toggled independently', () => {
  const p = data.packs.find(x => x.id === 'pair-zyxel-2022-0342');
  const rule = sb.parseSigmaYaml(p.starterYaml);
  const baseRec = p.records.find(r => r._label === 'malicious');
  const none = { urlDecode: false, caseFold: false, pathCanonicalize: false, whitespaceJoin: false, altBinary: false };

  // Percent-encoded record: only urlDecode fixes it, pathCanonicalize alone does not.
  const encRec = Object.assign({}, baseRec, { 'cs-uri-stem': '/cgi-bin/zysh%2dcgi' });
  assert.equal(sb.matchRuleWithDefense(rule, encRec, none), false);
  assert.equal(sb.matchRuleWithDefense(rule, encRec, Object.assign({}, none, { pathCanonicalize: true })), false);
  assert.equal(sb.matchRuleWithDefense(rule, encRec, Object.assign({}, none, { urlDecode: true })), true);

  // Double-slash path record: only pathCanonicalize fixes it, urlDecode alone does not.
  const pathRec = Object.assign({}, baseRec, { 'cs-uri-stem': '/cgi-bin//zysh-cgi' });
  assert.equal(sb.matchRuleWithDefense(rule, pathRec, none), false);
  assert.equal(sb.matchRuleWithDefense(rule, pathRec, Object.assign({}, none, { urlDecode: true })), false);
  assert.equal(sb.matchRuleWithDefense(rule, pathRec, Object.assign({}, none, { pathCanonicalize: true })), true);

  // Split-token record: whitespaceJoin fixes it.
  const wsRec = Object.assign({}, baseRec, { 'cs-uri-stem': '/cgi-bin/ zysh-cgi' });
  assert.equal(sb.matchRuleWithDefense(rule, wsRec, none), false);
  assert.equal(sb.matchRuleWithDefense(rule, wsRec, Object.assign({}, none, { whitespaceJoin: true })), true);

  // All-flags-on matches matchRuleHardened.
  const allOn = sb.DEFAULT_DEFENSE_FLAGS;
  const comboRec = Object.assign({}, baseRec, { 'cs-uri-stem': '/cgi-bin// zysh%2dcgi' });
  assert.equal(sb.matchRuleWithDefense(rule, comboRec, allOn), sb.matchRuleHardened(rule, comboRec));
  assert.equal(sb.matchRuleWithDefense(rule, comboRec, allOn), true);
});

test('sigma-defense.json includes 7-config ablation with 95% Wilson CIs', () => {
  const defJson = JSON.parse(fs.readFileSync(path.join(__dirname, '../data/sigma-defense.json'), 'utf8'));
  assert.ok(defJson.ablation && Array.isArray(defJson.ablation.configs));
  assert.equal(defJson.ablation.configs.length, 7);
  const ids = defJson.ablation.configs.map(c => c.id);
  assert.deepEqual(ids, ['raw', 'url_decode', 'case_fold', 'path_canonicalize', 'whitespace_join', 'alt_binary', 'hardened']);
  for (const cfg of defJson.ablation.configs) {
    for (const b of ['1', '2', '3']) {
      const ci = cfg.budgets[b].wilson95;
      assert.ok(Array.isArray(ci) && ci.length === 2 && ci[0] >= 0 && ci[1] <= 1 && ci[0] <= ci[1], cfg.id + ' b' + b);
    }
  }
});
