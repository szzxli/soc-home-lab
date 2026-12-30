#!/usr/bin/env python3
"""Sigma rule evasion-robustness benchmark.

An attacker is allowed a fixed edit budget and tries to change attack telemetry
so a rule that detected the original record no longer fires. Attack success rate
(ASR) is the share of originally detected malicious records that evade within
that budget. Mutations are deterministic and seeded. They are syntactic changes
to labeled synthetic telemetry, not proof that the mutated event still exploits
the vulnerability.

Usage:
  python3 tools/sigma_evasion_benchmark.py --write
  python3 tools/sigma_evasion_benchmark.py --check
"""
from __future__ import annotations

import argparse
import copy
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKS = ROOT / 'web' / 'data' / 'telemetry-benchmarks.json'
OUT_JSON = ROOT / 'web' / 'data' / 'sigma-evasion.json'
OUT_MD = ROOT / 'docs' / 'sigma-evasion-benchmark.md'
ENGINE = ROOT / 'web' / 'js' / 'sigma-benchmark.js'

SEED = 20261230
EDIT_BUDGET = 2
OPERATORS = [
    'case_change',
    'encoding',
    'path_obfuscation',
    'argument_reordering',
    'field_splitting',
    'alternate_binary',
    'benign_padding',
]
SKIP_FIELDS = {'_id', '_label', '_reason', 'c-ip', 'Time', 'eventTime', 'ProcessGuid', 'ParentProcessGuid'}

NODE_SCRIPT = r'''
const fs = require('fs');
const sb = require(process.argv[1]);
const job = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const rule = sb.parseSigmaYaml(job.rule);
const out = job.records.map(r => sb.matchRule(rule, r));
process.stdout.write(JSON.stringify(out));
'''

def match_many(rule_yaml, records):
    if not records:
        return []
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as fh:
        json.dump({'rule': rule_yaml, 'records': records}, fh)
        path = fh.name
    try:
        proc = subprocess.run(['node', '-e', NODE_SCRIPT, str(ENGINE), path], capture_output=True, text=True, check=True)
    finally:
        Path(path).unlink(missing_ok=True)
    return json.loads(proc.stdout)

def string_fields(record):
    return [k for k, v in record.items() if isinstance(v, str) and k not in SKIP_FIELDS and v != '']

def map_strings(record, fn):
    out = copy.deepcopy(record)
    changed = False
    for key in string_fields(record):
        new = fn(key, record[key])
        if new != record[key]:
            out[key] = new
            changed = True
    return out, changed

def op_case_change(record, rng):
    def flip(_key, value):
        return ''.join(ch.lower() if ch.isupper() else ch.upper() if ch.islower() else ch for ch in value)
    return map_strings(record, flip)

def _percent(value, chars, double=False):
    out = []
    for ch in value:
        if double and ch == '%':
            out.append('%25')
        elif ch in chars:
            out.append('%' + format(ord(ch), '02X'))
        else:
            out.append(ch)
    return ''.join(out)

def op_encoding(record, rng):
    return map_strings(record, lambda _k, v: _percent(v, '/.' + chr(92), double=True))

def op_path_obfuscation(record, rng):
    def mutate(_key, value):
        value = value.replace(chr(92), '%5c')
        value = value.replace('.', '%2e')
        value = value.replace('/', '//')
        return value
    return map_strings(record, mutate)

def _reverse_query(value):
    if '?' in value:
        path, query = value.split('?', 1)
        joiner = '?'
    elif '&' in value and '=' in value:
        path, query, joiner = '', value, ''
    else:
        return value
    parts = query.split('&')
    if len(parts) < 2:
        return value
    return path + joiner + '&'.join(reversed(parts))

def op_argument_reordering(record, rng):
    out = copy.deepcopy(record)
    changed = False
    for key in ('cs-uri', 'cs-uri-query', 'CommandLine'):
        value = record.get(key)
        if not isinstance(value, str) or not value:
            continue
        if key == 'CommandLine':
            parts = value.split()
            new = ' '.join([parts[0]] + list(reversed(parts[1:]))) if len(parts) >= 3 else value
        else:
            new = _reverse_query(value)
        if new != value:
            out[key] = new
            changed = True
    return out, changed

def op_field_splitting(record, rng):
    splitter = rng.choice([' ', chr(9)])
    def mutate(_key, value):
        if '/' in value:
            return value.replace('/', '/' + splitter, 1)
        if ' ' in value:
            return value.replace(' ', ' ' + splitter, 1)
        if len(value) >= 4:
            mid = len(value) // 2
            return value[:mid] + splitter + value[mid:]
        return value
    return map_strings(record, mutate)

BINARY_MAP = {
    '/bash': '/busybox',
    '/sh': '/busybox',
    '/dash': '/busybox',
    '/zsh': '/busybox',
    '/curl': '/aria2c',
    '/wget': '/aria2c',
}

def op_alternate_binary(record, rng):
    out = copy.deepcopy(record)
    changed = False
    for key in ('Image', 'ParentImage', 'CommandLine'):
        value = record.get(key)
        if not isinstance(value, str):
            continue
        new = value
        for src, dst in BINARY_MAP.items():
            if new.endswith(src) or (src + ' ') in new:
                new = new.replace(src, dst)
        if new != value:
            out[key] = new
            changed = True
    return out, changed

def op_benign_padding(record, rng):
    pads = ['&utm_source=newsletter', '/healthz', ' --help']
    pad = pads[rng.randrange(len(pads))]
    out = copy.deepcopy(record)
    changed = False
    preferred = ['cs-uri', 'cs-uri-stem', 'CommandLine', 'request_headers', 'request_body', 'body', 'message', 'range_header', 'Image']
    keys = [k for k in preferred if isinstance(record.get(k), str) and record.get(k) != '']
    if not keys:
        keys = string_fields(record)[:1]
    for key in keys[:1]:
        value = record[key]
        if key == 'Image':
            suffix = '.bak'
        elif key == 'CommandLine':
            suffix = ' --help'
        elif key in ('body', 'message', 'request_body', 'request_headers'):
            suffix = ' ok'
        else:
            suffix = pad if pad.startswith('&') or pad.startswith('/') else '/healthz'
        out[key] = value + suffix
        changed = out[key] != value
    return out, changed

OPS = {
    'case_change': op_case_change,
    'encoding': op_encoding,
    'path_obfuscation': op_path_obfuscation,
    'argument_reordering': op_argument_reordering,
    'field_splitting': op_field_splitting,
    'alternate_binary': op_alternate_binary,
    'benign_padding': op_benign_padding,
}

def apply_op(name, record, seed):
    rng = random.Random(str(seed) + ':' + name + ':' + str(record.get('_id', '')))
    return OPS[name](record, rng)

def pct(num, den):
    if den == 0:
        return None
    return round(num / den, 4)

def evaluate_pack(pack):
    rule = pack['starterYaml']
    records = pack['records']
    base_hits = match_many(rule, records)
    malicious_idx = [i for i, r in enumerate(records) if r.get('_label') == 'malicious']
    benign_idx = [i for i, r in enumerate(records) if r.get('_label') != 'malicious']
    detected_idx = [i for i in malicious_idx if base_hits[i]]
    base_fp = sum(1 for i in benign_idx if base_hits[i])
    base_tp = len(detected_idx)
    base_recall = pct(base_tp, len(malicious_idx))
    per_operator = {}
    for op in OPERATORS:
        mutated = []
        applied_flags = []
        for rec in records:
            new, changed = apply_op(op, rec, SEED)
            mutated.append(new)
            applied_flags.append(changed)
        hits = match_many(rule, mutated)
        applied_detected = [i for i in detected_idx if applied_flags[i]]
        evaded = [i for i in applied_detected if not hits[i]]
        still = [i for i in malicious_idx if hits[i]]
        fp_after = sum(1 for i in benign_idx if hits[i])
        recall_after = pct(len(still), len(malicious_idx))
        drop = None if base_recall is None or recall_after is None else round(base_recall - recall_after, 4)
        per_operator[op] = {
            'appliedToDetected': len(applied_detected),
            'evaded': len(evaded),
            'attackSuccessRate': pct(len(evaded), len(applied_detected)),
            'recallAfter': recall_after,
            'recallDrop': drop,
            'fpBefore': base_fp,
            'fpAfter': fp_after,
            'fpDelta': fp_after - base_fp,
            'applicableBenign': sum(1 for i in benign_idx if applied_flags[i]),
        }
    budget_evaded = set()
    sequences = [(op,) for op in OPERATORS]
    if EDIT_BUDGET >= 2:
        for a in OPERATORS:
            for b in OPERATORS:
                sequences.append((a, b))
    for seq in sequences:
        current = dict((i, records[i]) for i in detected_idx)
        applicable = set(detected_idx)
        for op in seq:
            nxt = {}
            still_app = set()
            for i, rec in current.items():
                new, changed = apply_op(op, rec, SEED)
                nxt[i] = new
                if changed:
                    still_app.add(i)
            current = nxt
            applicable &= still_app
        if not current:
            continue
        order = list(current)
        hits = match_many(rule, [current[i] for i in order])
        for i, hit in zip(order, hits):
            if i in applicable and not hit:
                budget_evaded.add(i)
    return {
        'pack': pack['id'],
        'title': pack['title'],
        'rule': pack['rule'],
        'malicious': len(malicious_idx),
        'benign': len(benign_idx),
        'baselineDetected': base_tp,
        'baselineRecall': base_recall,
        'baselineFp': base_fp,
        'operators': per_operator,
        'budget': EDIT_BUDGET,
        'budgetEvaded': len(budget_evaded),
        'budgetAttackSuccessRate': pct(len(budget_evaded), len(detected_idx)),
    }

def build():
    data = json.loads(PACKS.read_text(encoding='utf-8'))
    rules = []
    for pack in data['packs']:
        if str(pack.get('id', '')).startswith('pair-'):
            rules.append(evaluate_pack(pack))
    operator_totals = {}
    for op in OPERATORS:
        applied = sum(r['operators'][op]['appliedToDetected'] for r in rules)
        evaded = sum(r['operators'][op]['evaded'] for r in rules)
        fp_delta = sum(r['operators'][op]['fpDelta'] for r in rules)
        operator_totals[op] = {
            'appliedToDetected': applied,
            'evaded': evaded,
            'attackSuccessRate': pct(evaded, applied),
            'fpDelta': fp_delta,
        }
    detected = sum(r['baselineDetected'] for r in rules)
    evaded = sum(r['budgetEvaded'] for r in rules)
    return {
        'schemaVersion': '1.0',
        'seed': SEED,
        'editBudget': EDIT_BUDGET,
        'scope': 'Verified Sigma rules shipped with KEV detection+test pairs. Python log detectors are verified pairs but are not Sigma rules, so they are not scored here.',
        'definition': 'Attack success rate = originally detected malicious records that the rule misses after mutations within the edit budget, divided by originally detected malicious records. One operator application counts as one edit. Recall drop = baseline recall minus recall after that operator.',
        'operators': OPERATORS,
        'summary': {
            'rules': len(rules),
            'baselineDetected': detected,
            'budgetEvaded': evaded,
            'budgetAttackSuccessRate': pct(evaded, detected),
        },
        'operatorTotals': operator_totals,
        'rules': rules,
    }

def fmt(value):
    if value is None:
        return 'n/a'
    if isinstance(value, float):
        return format(value, '.2f')
    return str(value)

def render_md(result):
    lines = [
        '# Sigma rule evasion-robustness benchmark',
        '',
        'This benchmark asks a robustness question used in adversarial evaluation of detectors: if an attacker may change attack telemetry within a fixed edit budget, how often does a rule that caught the original record miss the changed one?',
        '',
        '- Seed: `' + str(result['seed']) + '`',
        '- Fixed edit budget: `' + str(result['editBudget']) + '` operator applications',
        '- Scope: ' + result['scope'],
        '- Definition: ' + result['definition'],
        '',
        'Mutations are syntactic changes to labeled synthetic telemetry. A successful evasion here does not prove the mutated event is still a working exploit.',
        '',
        '## Operators',
        '',
        '| Operator | What one edit does |',
        '|---|---|',
        '| case_change | Swap the case of letters in string fields |',
        '| encoding | Percent-encode `/`, `.`, and backslash, and turn `%` into `%25` |',
        '| path_obfuscation | Double slashes, `.` to `%2e`, backslash to `%5c` |',
        '| argument_reordering | Reverse query parameters, or CLI arguments after the binary |',
        '| field_splitting | Insert a space or tab inside a path, header, or body token |',
        '| alternate_binary | Replace a shell binary with `/busybox`, or curl/wget with `/aria2c` |',
        '| benign_padding | Append benign-looking padding to the observed field |',
        '',
        '## Per rule, budget 1 (one operator)',
        '',
        '| Rule pack | Baseline recall | Baseline FP | ' + ' | '.join(OPERATORS) + ' | Budget-2 ASR |',
        '|---|---:|---:|' + '|'.join(['---:'] * len(OPERATORS)) + '|---:|',
    ]
    for rule in result['rules']:
        cells = []
        for op in OPERATORS:
            item = rule['operators'][op]
            if item['appliedToDetected'] == 0:
                cells.append('n/a')
            else:
                cells.append(str(item['evaded']) + '/' + str(item['appliedToDetected']) + ' (drop ' + fmt(item['recallDrop']) + ')')
        lines.append('| ' + rule['pack'] + ' | ' + fmt(rule['baselineRecall']) + ' | ' + str(rule['baselineFp']) + ' | ' + ' | '.join(cells) + ' | ' + fmt(rule['budgetAttackSuccessRate']) + ' |')
    lines += [
        '',
        'Each operator cell is evaded/applied among originally detected malicious records where that operator changed the record, plus the recall drop on all malicious records.',
        '',
        '## Per operator, all verified Sigma rules',
        '',
        '| Operator | Applied to detected attacks | Evaded | Attack success rate | FP delta |',
        '|---|---:|---:|---:|---:|',
    ]
    for op in OPERATORS:
        item = result['operatorTotals'][op]
        lines.append('| ' + op + ' | ' + str(item['appliedToDetected']) + ' | ' + str(item['evaded']) + ' | ' + fmt(item['attackSuccessRate']) + ' | ' + str(item['fpDelta']) + ' |')
    summary = result['summary']
    lines += [
        '',
        '## Budget-2 result',
        '',
        'Across ' + str(summary['rules']) + ' verified Sigma rules, ' + str(summary['budgetEvaded']) + ' of ' + str(summary['baselineDetected']) + ' originally detected malicious records evade within edit budget ' + str(result['editBudget']) + '. Attack success rate: ' + fmt(summary['budgetAttackSuccessRate']) + '.',
        '',
        '## False-positive impact',
        '',
        '| Rule pack | ' + ' | '.join(OPERATORS) + ' |',
        '|---|' + '|'.join(['---:'] * len(OPERATORS)) + '|',
    ]
    for rule in result['rules']:
        cells = [str(rule['operators'][op]['fpDelta']) for op in OPERATORS]
        lines.append('| ' + rule['pack'] + ' | ' + ' | '.join(cells) + ' |')
    lines += [
        '',
        'FP delta is false positives after the operator minus baseline false positives, on the benign look-alikes in the same pack.',
        '',
        'Defense follow-up: an opt-in hardened input-normalization layer is evaluated raw vs hardened in [docs/sigma-defense-evaluation.md](sigma-defense-evaluation.md).',
        '',
        'Reproduce: `python3 tools/sigma_evasion_benchmark.py --check` or `make reproduce`.',
        '',
    ]
    return '\n'.join(lines)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    result = build()
    text = json.dumps(result, indent=2, ensure_ascii=False) + '\n'
    md = render_md(result)
    if args.write:
        OUT_JSON.write_text(text, encoding='utf-8')
        OUT_MD.parent.mkdir(parents=True, exist_ok=True)
        OUT_MD.write_text(md, encoding='utf-8')
        print('wrote outputs')
    if args.check:
        if not OUT_JSON.exists() or OUT_JSON.read_text(encoding='utf-8') != text:
            print('sigma-evasion.json is stale', file=sys.stderr)
            return 1
        if not OUT_MD.exists() or OUT_MD.read_text(encoding='utf-8') != md:
            print('sigma-evasion-benchmark.md is stale', file=sys.stderr)
            return 1
        print('evasion benchmark matches committed output')
    if not args.write and not args.check:
        print(md)
    s = result['summary']
    print('rules=' + str(s['rules']) + ' baselineDetected=' + str(s['baselineDetected']) + ' budgetEvaded=' + str(s['budgetEvaded']) + ' budgetASR=' + str(s['budgetAttackSuccessRate']))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
