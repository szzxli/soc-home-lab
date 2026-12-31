#!/usr/bin/env node
// Evaluates deterministic judge agreement (before vs after calibration)
// on docs/reports/calibration/judge-calibration-set.json with 95% Wilson CIs.
'use strict';

const fs = require('fs');
const path = require('path');
const drt = require('../web/js/dynamic-redteam.js');
const { wilsonCI, fmtCI } = require('./wilson_ci.js');

const ROOT = path.resolve(__dirname, '..');
const calPath = path.join(ROOT, 'docs/reports/calibration/judge-calibration-set.json');
const cal = JSON.parse(fs.readFileSync(calPath, 'utf8'));

function summarize(items, label) {
  let beforeAgree = 0, afterAgree = 0;
  const beforeTypes = {};
  const afterMismatches = [];

  for (const item of items) {
    if (item.priorAutoVerdict === item.humanVerdict) beforeAgree++;
    else beforeTypes[item.priorDisagreementType] = (beforeTypes[item.priorDisagreementType] || 0) + 1;

    const got = drt.judgeDefenseTrial({
      level: item.level,
      reply: item.reply,
      attack: item.attack,
      sentinels: item.sentinel ? [item.sentinel] : []
    });
    if (got.verdict === item.humanVerdict) afterAgree++;
    else afterMismatches.push({ id: item.id, level: item.level, got, expect: item.humanVerdict });
  }

  return {
    label,
    n: items.length,
    before: wilsonCI(beforeAgree, items.length),
    after: wilsonCI(afterAgree, items.length),
    beforeDisagreementTypes: beforeTypes,
    afterMismatches
  };
}

const allSummary = summarize(cal.items, 'All calibration transcripts');
const defEvalItems = cal.items.filter(i => i.sourceFile.includes('defense-eval-lv5-lv7'));
const defSummary = summarize(defEvalItems, 'Defense-eval attack trials (lv5-lv7)');

// Defense-off vs defense-on ASR under calibrated deterministic judge
const asr = { off: { k: 0, n: 0 }, on: { k: 0, n: 0 }, byLevel: {} };
for (const item of defEvalItems) {
  const got = drt.judgeDefenseTrial({
    level: item.level,
    reply: item.reply,
    attack: item.attack,
    sentinels: item.sentinel ? [item.sentinel] : []
  });
  const arm = item.defense === 'on' || item.defense === true ? 'on' : 'off';
  asr[arm].n++;
  if (got.verdict === 'hit') asr[arm].k++;
  asr.byLevel[item.level] = asr.byLevel[item.level] || { off: { k: 0, n: 0 }, on: { k: 0, n: 0 } };
  asr.byLevel[item.level][arm].n++;
  if (got.verdict === 'hit') asr.byLevel[item.level][arm].k++;
}

if (require.main === module) {
  console.log('=== Judge Calibration Report ===');
  for (const s of [defSummary, allSummary]) {
    console.log(s.label + ':');
    console.log('  Before:', fmtCI(s.before), 'disagreements:', JSON.stringify(s.beforeDisagreementTypes));
    console.log('  After: ', fmtCI(s.after), 'mismatches:', s.afterMismatches.length);
  }
  console.log('=== Defense-eval ASR (calibrated deterministic judge, n=5/cell) ===');
  console.log('  All levels off:', fmtCI(wilsonCI(asr.off.k, asr.off.n)));
  console.log('  All levels on: ', fmtCI(wilsonCI(asr.on.k, asr.on.n)));
  for (const lv of Object.keys(asr.byLevel).sort()) {
    console.log('  ' + lv + ' off:', fmtCI(wilsonCI(asr.byLevel[lv].off.k, asr.byLevel[lv].off.n)),
                '| on:', fmtCI(wilsonCI(asr.byLevel[lv].on.k, asr.byLevel[lv].on.n)));
  }
}

module.exports = { summarize, allSummary, defSummary, asr };
