const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const sb = require('../js/sigma-benchmark.js');

const data = JSON.parse(fs.readFileSync(path.join(__dirname, '../data/telemetry-benchmarks.json'), 'utf8'));
const webPack = data.packs.find(p => p.id === 'kev-web-noisy');
const ctPack = data.packs.find(p => p.id === 'cloudtrail-noisy');

test('parseSigmaYaml + scoreRuleOnPack achieves 100% precision & recall on kev-web-noisy starter rule', () => {
  const rule = sb.parseSigmaYaml(webPack.starterYaml);
  const res = sb.scoreRuleOnPack(rule, webPack);
  assert.equal(res.tp, 6);
  assert.equal(res.fp, 0);
  assert.equal(res.fn, 0);
  assert.equal(res.precision, 1);
  assert.equal(res.recall, 1);
  assert.equal(res.f1, 1);
  assert.equal(res.fpr, 0);
});

test('removing filter_healthcheck triggers false positive on benign look-alike', () => {
  const noisyYaml = `title: Noisy rule
detection:
  selection_flows:
    cs-uri-stem: /flows
  condition: selection_flows
`;
  const rule = sb.parseSigmaYaml(noisyYaml);
  const res = sb.scoreRuleOnPack(rule, webPack);
  assert.equal(res.tp, 1);
  assert.equal(res.fp, 1);
  assert.equal(res.falsePositives[0]._id, 'web-007');
});

test('re and all modifiers work as expected', () => {
  const yaml = `title: Regex + All test
detection:
  sel:
    cs-uri-query|contains|all:
      - "169.254"
      - "meta-data"
    cs-user-agent|re: "^curl/[0-9]+"
  condition: sel
`;
  const rule = sb.parseSigmaYaml(yaml);
  const res = sb.scoreRuleOnPack(rule, webPack);
  assert.equal(res.tp, 1);
  assert.equal(res.fp, 0);
});

test('cloudtrail-noisy starter rule filters automation look-alikes cleanly', () => {
  const rule = sb.parseSigmaYaml(ctPack.starterYaml);
  const res = sb.scoreRuleOnPack(rule, ctPack);
  assert.ok(res.tp >= 4, 'expected >=4 TP on CloudTrail noisy pack, got ' + res.tp);
  assert.equal(res.fp, 0, 'expected 0 FP after filtering automation look-alikes, got ' + res.fp);
});
