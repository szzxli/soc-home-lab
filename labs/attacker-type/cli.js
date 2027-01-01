#!/usr/bin/env node
'use strict';
// Classify sessions in an HTTP access log by likely actor type.
// Usage: node labs/attacker-type/classify.js <log.jsonl|log.txt> [--json] [--gap SECONDS]
// Input: JSON Lines (fields: ts, path or uri, status, user_agent, optional session_id)
//        or Common/Combined Log Format. Use "-" to read stdin.
// Defensive analysis of logs only.

const fs = require('fs');
const { classifyText } = require('./classify.js');

const args = process.argv.slice(2);
const file = args.find(a => !a.startsWith('--') && args[args.indexOf(a) - 1] !== '--gap');
if (!file) {
  console.error('Usage: node labs/attacker-type/classify.js <log file | -> [--json] [--gap SECONDS]');
  process.exit(2);
}
let text;
try { text = fs.readFileSync(file === '-' ? 0 : file, 'utf8'); }
catch (e) { console.error('Cannot read ' + file + ': ' + e.message); process.exit(2); }
const gi = args.indexOf('--gap');
const gap = gi !== -1 ? parseFloat(args[gi + 1]) : undefined;
const r = classifyText(text, { gapSeconds: gap });

if (args.includes('--json')) {
  console.log(JSON.stringify(r, null, 2));
} else {
  console.log('Format: ' + r.format + ' | sessions: ' + r.sessions.length + (r.parse_errors.length ? ' | parse errors: ' + r.parse_errors.length : ''));
  for (const s of r.sessions) {
    console.log('\n' + s.session + ': ' + s.verdict + ' (confidence ' + s.confidence + ')' + (s.abstain_reason ? ' - abstained: ' + s.abstain_reason : ''));
    console.log('  scores: ai_agent=' + s.scores.ai_agent + ' human=' + s.scores.human + ' scanner=' + s.scores.scanner + ' | requests=' + s.features.requests);
    for (const g of s.signals) console.log('  + [' + g.supports + '] ' + g.signal + ': ' + g.detail);
    for (const g of s.other_signals) console.log('  - [' + g.supports + '] ' + g.signal + ': ' + g.detail);
    if (s.artex_like && s.artex_like.habits.length) {
      console.log('  artex_like: ' + (s.artex_like.match ? 'match' : 'no match') + ' (hunt lead, not proof)');
      for (const h of s.artex_like.habits) console.log('    * ' + h.habit + ' [' + h.strength + ']: ' + h.evidence);
    }
  }
  for (const e of r.parse_errors) console.log('parse error line ' + e.line + ': ' + e.problem);
}
process.exitCode = r.sessions.length ? 0 : 1;
