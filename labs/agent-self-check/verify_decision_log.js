#!/usr/bin/env node
'use strict';
// Verify a hash-chained decision log (JSONL) written by the InvoiceHelper demo agent.
// Usage: node labs/agent-self-check/verify_decision_log.js <log.jsonl>
// Exit: 0 verified, 1 problems found, 2 usage / read error.

const fs = require('fs');
const { verifyJSONL } = require('./decision_log.js');

const file = process.argv[2];
if (!file) {
  console.error('Usage: node labs/agent-self-check/verify_decision_log.js <log.jsonl>');
  process.exit(2);
}
let text;
try { text = fs.readFileSync(file, 'utf8'); }
catch (e) { console.error('Cannot read ' + file + ': ' + e.message); process.exit(2); }

const r = verifyJSONL(text);
if (r.entries === 0 && r.problems.length === 0) {
  console.log('EMPTY: no entries in ' + file);
  process.exit(1);
}
if (r.ok) {
  console.log('VERIFIED: ' + r.entries + ' entries, hash chain intact. Last hash: ' + r.head);
  process.exit(0);
}
console.log('TAMPERED OR INCOMPLETE: ' + r.problems.length + ' problem(s) in ' + r.entries + ' entries');
for (const p of r.problems) console.log('  line ' + p.line + (p.seq !== null ? ' (seq ' + p.seq + ')' : '') + ': ' + p.problem);
process.exit(1);
