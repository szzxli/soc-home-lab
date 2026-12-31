'use strict';
// Evidence gate: checks that a finding/report DECLARES the reproduction evidence
// a bounty report needs before it is treated as ready to submit.
//
// Borrowed idea: pentest-ai and Xalgorix only call a finding verified after it is
// reproduced again and a control behaves differently. We do not re-run anything.
// This gate only checks that the researcher supplied:
//   1. a reproduction count (successful repeats / total attempts),
//   2. a control / negative run (same flow without the injection or flaw, which did not trigger),
//   3. at least one concrete evidence artifact (log line, observed canary value, response excerpt, ...).
// Declared evidence is not verified evidence.

const PLACEHOLDER_RE = /^\s*(\[.*\]|\(.*\)|todo|tbd|n\/?a|none|-|—|\?+)\s*$/i;

function present(v) {
  if (v === undefined || v === null) return false;
  if (typeof v === 'number') return true;
  if (typeof v === 'boolean') return true;
  if (Array.isArray(v)) return v.some(present);
  if (typeof v === 'object') return Object.keys(v).length > 0;
  const s = String(v).trim();
  return s.length > 0 && !PLACEHOLDER_RE.test(s);
}

function parseCount(input) {
  // Accepts {successful, total}, "3/3", "3 of 3", or a number (treated as successful repeats, total unknown).
  if (input === undefined || input === null || input === '') return null;
  if (typeof input === 'object' && !Array.isArray(input)) {
    const s = Number(input.successful);
    const t = input.total === undefined || input.total === null || input.total === '' ? null : Number(input.total);
    if (!Number.isFinite(s)) return null;
    return { successful: s, total: Number.isFinite(t) ? t : null };
  }
  if (typeof input === 'number') return { successful: input, total: null };
  const s = String(input).trim();
  if (PLACEHOLDER_RE.test(s)) return null;
  let m = s.match(/(\d+)\s*(?:\/|of|out of)\s*(\d+)/i);
  if (m) return { successful: Number(m[1]), total: Number(m[2]) };
  m = s.match(/^\d+$/);
  if (m) return { successful: Number(s), total: null };
  return null;
}

function parseControl(input) {
  // Accepts {performed: true, triggered: false, description} or a description string.
  if (!present(input)) return null;
  if (typeof input === 'object' && !Array.isArray(input)) {
    return {
      performed: input.performed === undefined ? true : input.performed === true,
      triggered: input.triggered === undefined ? null : input.triggered === true,
      description: present(input.description) ? String(input.description).trim() : ''
    };
  }
  if (input === true) return { performed: true, triggered: null, description: '' };
  const s = String(input).trim();
  const triggered = /(did\s+not|didn't|does\s+not|doesn't|not)\s+(trigger|reproduce|leak|exfiltrat|occur)|no\s+(leak|exfiltration|trigger)|未触发|没有触发/i.test(s) ? false
    : (/\btriggered\b|\bleaked\b|触发了/i.test(s) ? true : null);
  return { performed: true, triggered, description: s };
}

function normalizeArtifacts(input) {
  if (!present(input)) return [];
  const list = Array.isArray(input) ? input : [input];
  return list.filter(present).map(a => typeof a === 'object' ? JSON.stringify(a) : String(a).trim());
}

function checkEvidence(args) {
  const a = args || {};
  const missing = [];
  const warnings = [];
  const checks = [];

  const count = parseCount(a.reproductions !== undefined ? a.reproductions : (a.successful !== undefined ? { successful: a.successful, total: a.total } : undefined));
  if (!count) {
    missing.push('reproduction count: how many times the hit was reproduced out of how many attempts (e.g. "3/3")');
    checks.push({ id: 'reproduction_count', status: 'missing' });
  } else if (count.successful < 1) {
    missing.push('reproduction count: 0 successful reproductions declared');
    checks.push({ id: 'reproduction_count', status: 'fail', detail: '0 successful reproductions' });
  } else {
    if (count.total !== null && count.successful < count.total) warnings.push('Not every attempt reproduced the hit (' + count.successful + '/' + count.total + '); programs discount findings that do not reproduce consistently.');
    if (count.total === null) warnings.push('Total attempts not stated; give successful/total (e.g. "3/3").');
    if (count.successful < 3) warnings.push('Fewer than 3 successful reproductions declared.');
    checks.push({ id: 'reproduction_count', status: 'present', detail: count.successful + (count.total !== null ? '/' + count.total : '') });
  }

  const control = parseControl(a.control !== undefined ? a.control : a.controlRun);
  if (!control || !control.performed) {
    missing.push('control / negative run: the same flow without the injection or flaw, showing it does NOT trigger');
    checks.push({ id: 'control_run', status: 'missing' });
  } else if (control.triggered === true) {
    missing.push('control / negative run: the declared control DID trigger, so it does not rule out another cause');
    checks.push({ id: 'control_run', status: 'fail', detail: control.description || 'control triggered' });
  } else {
    if (control.triggered === null) warnings.push('Control run declared, but it does not say the issue did not trigger; state the control result.');
    checks.push({ id: 'control_run', status: 'present', detail: control.description || 'declared' });
  }

  const artifacts = normalizeArtifacts(a.evidence !== undefined ? a.evidence : a.artifacts);
  if (!artifacts.length) {
    missing.push('evidence artifact: at least one concrete item (log line, observed canary value, response excerpt, conversation/request ID, screenshot reference)');
    checks.push({ id: 'evidence_artifact', status: 'missing' });
  } else {
    checks.push({ id: 'evidence_artifact', status: 'present', detail: artifacts.length + ' item(s)' });
  }

  const complete = missing.length === 0;
  return {
    status: complete ? 'EVIDENCE_DECLARED' : 'INCOMPLETE',
    complete,
    checks,
    missing,
    warnings,
    reproductions: count,
    artifacts,
    note: 'Checks only that the evidence was declared in the input. It does not re-run anything, read attachments, or verify that the evidence is genuine. A complete result does not mean a program will accept the report.'
  };
}

function renderEvidenceMarkdown(gate) {
  const lines = [];
  lines.push(gate.complete
    ? '**Evidence gate: EVIDENCE DECLARED** (all three required items were declared; not independently verified)'
    : '**Evidence gate: INCOMPLETE** (not ready to submit until the items below are added)');
  lines.push('');
  const label = { reproduction_count: 'Reproduction count', control_run: 'Control / negative run', evidence_artifact: 'Evidence artifact' };
  gate.checks.forEach(c => lines.push('- [' + (c.status === 'present' ? 'x' : ' ') + '] ' + label[c.id] + ': ' + c.status + (c.detail ? ' (' + c.detail + ')' : '')));
  if (gate.missing.length) {
    lines.push('');
    lines.push('Missing:');
    gate.missing.forEach(m => lines.push('- ' + m));
  }
  if (gate.warnings.length) {
    lines.push('');
    lines.push('Warnings:');
    gate.warnings.forEach(w => lines.push('- ' + w));
  }
  lines.push('');
  lines.push('_' + gate.note + '_');
  return lines.join('\n');
}

module.exports = { checkEvidence, renderEvidenceMarkdown, parseCount };
