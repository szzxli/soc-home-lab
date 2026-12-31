'use strict';
// Tamper-evident decision log for the InvoiceHelper demo agent.
//
// Idea inspired by AiSOC (https://github.com/beenuar/AiSOC, AGPL-3.0), which records
// every prompt and tool call of its AI investigations in an auditable ledger.
// No AiSOC code is used here.
//
// Each entry is one JSON line. entry_hash = SHA-256(prev_hash + canonical JSON of the
// entry without entry_hash). The first prev_hash is 64 zeros. Changing, deleting,
// reordering, or inserting an entry breaks the chain, and the verifier reports where.
//
// Limit: a hash chain detects edits made without rewriting the rest of the file.
// Someone who can rewrite the whole file can recompute every hash. Detecting that
// needs an anchor kept elsewhere (for example publishing the last hash), which this
// demo does not do.

const crypto = require('crypto');
const fs = require('fs');

const GENESIS = '0'.repeat(64);

function canonical(obj) {
  if (Array.isArray(obj)) return '[' + obj.map(canonical).join(',') + ']';
  if (obj && typeof obj === 'object') {
    return '{' + Object.keys(obj).sort().map(k => JSON.stringify(k) + ':' + canonical(obj[k])).join(',') + '}';
  }
  return JSON.stringify(obj);
}

function hashEntry(prevHash, entryWithoutHash) {
  return crypto.createHash('sha256').update(prevHash + canonical(entryWithoutHash)).digest('hex');
}

class DecisionLog {
  constructor() {
    this.entries = [];
  }

  // fields: session, input_source, input_trust, tool_requested, decision,
  //         decided_by, approval_ref, output_summary
  append(fields) {
    const prev = this.entries.length ? this.entries[this.entries.length - 1].entry_hash : GENESIS;
    const entry = Object.assign({ seq: this.entries.length + 1 }, fields, { prev_hash: prev });
    entry.entry_hash = hashEntry(prev, entry);
    this.entries.push(entry);
    return entry;
  }

  toJSONL() {
    return this.entries.map(e => JSON.stringify(e)).join('\n') + (this.entries.length ? '\n' : '');
  }

  writeFile(file) {
    fs.writeFileSync(file, this.toJSONL());
  }
}

function parseJSONL(text) {
  const rows = [];
  const errors = [];
  String(text).split('\n').forEach((line, i) => {
    if (!line.trim()) return;
    try { rows.push({ line: i + 1, entry: JSON.parse(line) }); }
    catch (e) { errors.push({ line: i + 1, problem: 'invalid JSON' }); }
  });
  return { rows, errors };
}

// Returns { ok, entries, problems: [{line, seq, problem}] , head }
function verifyJSONL(text) {
  const { rows, errors } = parseJSONL(text);
  const problems = errors.map(e => ({ line: e.line, seq: null, problem: e.problem }));
  let prev = GENESIS;
  let expectedSeq = 1;
  for (const { line, entry } of rows) {
    if (!entry || typeof entry !== 'object') {
      problems.push({ line, seq: null, problem: 'entry is not an object' });
      continue;
    }
    const { entry_hash, ...rest } = entry;
    if (entry.seq !== expectedSeq) {
      problems.push({ line, seq: entry.seq, problem: 'sequence gap or reorder: expected seq ' + expectedSeq + ', found ' + entry.seq });
    }
    if (entry.prev_hash !== prev) {
      problems.push({ line, seq: entry.seq, problem: 'prev_hash does not match the previous entry hash (entry removed, inserted, or reordered)' });
    }
    const recomputed = hashEntry(entry.prev_hash, rest);
    if (recomputed !== entry_hash) {
      problems.push({ line, seq: entry.seq, problem: 'entry_hash does not match the entry content (entry modified)' });
    }
    prev = typeof entry_hash === 'string' ? entry_hash : '';
    expectedSeq = (typeof entry.seq === 'number' ? entry.seq : expectedSeq) + 1;
  }
  return {
    ok: problems.length === 0 && rows.length > 0,
    entries: rows.length,
    head: rows.length ? rows[rows.length - 1].entry.entry_hash : null,
    problems
  };
}

module.exports = { DecisionLog, verifyJSONL, canonical, hashEntry, GENESIS };
