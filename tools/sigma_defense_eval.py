#!/usr/bin/env python3
"""Hardened-normalization defense evaluation and ablation for the Sigma evasion benchmark.

Compares raw Sigma matching with an opt-in hardened matcher and each single
normalization view toggled independently (URL decode incl. double/%5c, case
folding, path canonicalization, whitespace/field joining, alternate-binary
aliases; each mode is raw OR normalized view(s)). Reruns the seeded evasion
operators at edit budgets 1, 2 and 3, computes 95% Wilson confidence intervals,
and scores clean and mutated-benign packs for false positives and F1.

Usage:
  python3 tools/sigma_defense_eval.py --write
  python3 tools/sigma_defense_eval.py --check
"""
from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sigma_evasion_benchmark as ev  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PACKS = ROOT / 'web' / 'data' / 'telemetry-benchmarks.json'
OUT_JSON = ROOT / 'web' / 'data' / 'sigma-defense.json'
OUT_MD = ROOT / 'docs' / 'sigma-defense-evaluation.md'
ENGINE = ROOT / 'web' / 'js' / 'sigma-benchmark.js'

SEED = ev.SEED
BUDGETS = [1, 2, 3]
OPERATORS = ev.OPERATORS

ALL_FALSE = {
    'urlDecode': False,
    'caseFold': False,
    'pathCanonicalize': False,
    'whitespaceJoin': False,
    'altBinary': False,
}
ALL_TRUE = {k: True for k in ALL_FALSE}

ABLATION_CONFIGS = [
    ('raw', 'No defense (raw)', dict(ALL_FALSE)),
    ('url_decode', 'URL decode only (incl. double/%5c)', {**ALL_FALSE, 'urlDecode': True}),
    ('case_fold', 'Case fold only', {**ALL_FALSE, 'caseFold': True}),
    ('path_canonicalize', 'Path canonicalize only', {**ALL_FALSE, 'pathCanonicalize': True}),
    ('whitespace_join', 'Whitespace / field join only', {**ALL_FALSE, 'whitespaceJoin': True}),
    ('alt_binary', 'Alt-binary alias only', {**ALL_FALSE, 'altBinary': True}),
    ('hardened', 'All views (full hardened)', dict(ALL_TRUE)),
]

NODE_SCRIPT = r'''
const fs = require('fs');
const sb = require(process.argv[1]);
const job = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const rule = sb.parseSigmaYaml(job.rule);
const flags = job.flags;
const anyOn = flags && Object.values(flags).some(Boolean);
const out = job.groups.map(g => g.map(r => anyOn ? sb.matchRuleWithDefense(rule, r, flags) : sb.matchRule(rule, r)));
process.stdout.write(JSON.stringify(out));
'''


def match_groups(rule_yaml, groups, flags):
    if not groups:
        return []
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as fh:
        json.dump({'rule': rule_yaml, 'groups': groups, 'flags': flags}, fh)
        path = fh.name
    try:
        proc = subprocess.run(['node', '-e', NODE_SCRIPT, str(ENGINE), path], capture_output=True, text=True, check=True)
    finally:
        Path(path).unlink(missing_ok=True)
    return json.loads(proc.stdout)


def sequences_upto(budget):
    seqs = []
    frontier = [()]
    for _ in range(budget):
        frontier = [s + (op,) for s in frontier for op in OPERATORS]
        seqs.extend(frontier)
    return seqs


def pct(num, den):
    return None if den == 0 else round(num / den, 4)


def wilson_ci(k, n, z=1.959963984540054):
    """95% Wilson score confidence interval for binomial proportion k / n."""
    if n == 0:
        return None
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def score(tp, fp, fn, tn):
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn,
        'precision': round(precision, 4),
        'recall': round(recall, 4),
        'f1': round(f1, 4),
        'fpr': round(fp / (fp + tn), 4) if fp + tn else 0.0,
    }


SEQ_VARIANTS = {}


def sequence_variants(pack):
    """For every sequence up to the max budget: mutated copy of each record and
    whether every operator in the sequence changed that record. Depends only on
    the records, so it is shared across all defense configurations."""
    key = pack['id']
    if key in SEQ_VARIANTS:
        return SEQ_VARIANTS[key]
    records = pack['records']
    out = {}
    for seq in sequences_upto(max(BUDGETS)):
        current = list(records)
        applicable = [True] * len(records)
        for op in seq:
            nxt = []
            for i, rec in enumerate(current):
                new, changed = ev.apply_op(op, rec, SEED)
                nxt.append(new)
                applicable[i] = applicable[i] and changed
            current = nxt
        out[seq] = (current, applicable)
    SEQ_VARIANTS[key] = out
    return out


def evaluate_pack(pack, flags):
    rule = pack['starterYaml']
    records = pack['records']
    groups = [records]
    op_flags = {}
    for op in OPERATORS:
        mutated, flags_list = [], []
        for rec in records:
            new, changed = ev.apply_op(op, rec, SEED)
            mutated.append(new)
            flags_list.append(changed)
        groups.append(mutated)
        op_flags[op] = flags_list
    variants = sequence_variants(pack)
    seqs = sequences_upto(max(BUDGETS))
    for seq in seqs:
        groups.append(variants[seq][0])
    results = match_groups(rule, groups, flags)

    base_hits = results[0]
    mal = [i for i, r in enumerate(records) if r.get('_label') == 'malicious']
    ben = [i for i, r in enumerate(records) if r.get('_label') != 'malicious']
    detected = [i for i in mal if base_hits[i]]
    base_fp = sum(1 for i in ben if base_hits[i])

    per_op = {}
    for k, op in enumerate(OPERATORS):
        hits = results[k + 1]
        fl = op_flags[op]
        applied = [i for i in detected if fl[i]]
        evaded = [i for i in applied if not hits[i]]
        fp_after = sum(1 for i in ben if hits[i])
        per_op[op] = {
            'appliedToDetected': len(applied),
            'evaded': len(evaded),
            'attackSuccessRate': pct(len(evaded), len(applied)),
            'fpBefore': base_fp,
            'fpAfter': fp_after,
            'fpDelta': fp_after - base_fp,
        }

    seq_hits = {seq: results[1 + len(OPERATORS) + k] for k, seq in enumerate(seqs)}
    budgets = {}
    for budget in BUDGETS:
        evaded_set = set()
        for seq in sequences_upto(budget):
            applicable = variants[seq][1]
            hits = seq_hits[seq]
            for i in detected:
                if applicable[i] and not hits[i]:
                    evaded_set.add(i)
        budgets[str(budget)] = {
            'evaded': len(evaded_set),
            'attackSuccessRate': pct(len(evaded_set), len(detected)),
        }

    tp = len(detected)
    return {
        'pack': pack['id'],
        'malicious': len(mal),
        'benign': len(ben),
        'baselineDetected': tp,
        'baselineFp': base_fp,
        'clean': score(tp, base_fp, len(mal) - tp, len(ben) - base_fp),
        'operators': per_op,
        'budgets': budgets,
    }


def aggregate(rules):
    ops = {}
    for op in OPERATORS:
        applied = sum(r['operators'][op]['appliedToDetected'] for r in rules)
        evaded = sum(r['operators'][op]['evaded'] for r in rules)
        ops[op] = {
            'appliedToDetected': applied,
            'evaded': evaded,
            'attackSuccessRate': pct(evaded, applied),
            'wilson95': wilson_ci(evaded, applied),
            'fpDelta': sum(r['operators'][op]['fpDelta'] for r in rules),
        }
    detected = sum(r['baselineDetected'] for r in rules)
    budgets = {}
    for b in BUDGETS:
        e = sum(r['budgets'][str(b)]['evaded'] for r in rules)
        budgets[str(b)] = {
            'evaded': e,
            'detected': detected,
            'attackSuccessRate': pct(e, detected),
            'wilson95': wilson_ci(e, detected),
        }
    tp = sum(r['clean']['tp'] for r in rules)
    fp = sum(r['clean']['fp'] for r in rules)
    fn = sum(r['clean']['fn'] for r in rules)
    tn = sum(r['clean']['tn'] for r in rules)
    return {'rules': len(rules), 'baselineDetected': detected, 'operators': ops, 'budgets': budgets, 'cleanPooled': score(tp, fp, fn, tn)}


def benign_under_mutation(packs, flags):
    """False positives on benign records after each single operator, per pack group."""
    out = {}
    for op in [None] + list(OPERATORS):
        row = {'pair': {'benign': 0, 'fp': 0}, 'noisy': {'benign': 0, 'fp': 0}}
        rules_groups = {}
        for p in packs:
            recs = []
            for r in p['records']:
                if r.get('_label') == 'malicious':
                    continue
                cur = r if op is None else ev.apply_op(op, r, SEED)[0]
                recs.append(cur)
            rules_groups.setdefault(p['starterYaml'], []).append((p, recs))
        for rule, items in rules_groups.items():
            res = match_groups(rule, [recs for _, recs in items], flags)
            for (p, recs), hits in zip(items, res):
                g = 'pair' if str(p['id']).startswith('pair-') else 'noisy'
                row[g]['benign'] += len(recs)
                row[g]['fp'] += sum(1 for h in hits if h)
        out['clean' if op is None else op] = row
    return out


def eval_noisy_packs(noisy_packs, flags):
    noisy_rows = []
    for p in noisy_packs:
        hits = match_groups(p['starterYaml'], [p['records']], flags)[0]
        tp = fp = fn = tn = 0
        for r, hit in zip(p['records'], hits):
            m = r.get('_label') == 'malicious'
            if hit and m:
                tp += 1
            elif hit:
                fp += 1
            elif m:
                fn += 1
            else:
                tn += 1
        noisy_rows.append({'pack': p['id'], 'clean': score(tp, fp, fn, tn)})
    return noisy_rows


def build():
    all_packs = json.loads(PACKS.read_text(encoding='utf-8'))['packs']
    pair_packs = [p for p in all_packs if str(p.get('id', '')).startswith('pair-') and p.get('starterYaml')]
    noisy_packs = [p for p in all_packs if not str(p.get('id', '')).startswith('pair-') and p.get('starterYaml')]

    all_results = {}
    for key, label, flags in ABLATION_CONFIGS:
        rules = [evaluate_pack(p, flags) for p in pair_packs]
        benign_mut = benign_under_mutation(pair_packs + noisy_packs, flags)
        noisy_rows = eval_noisy_packs(noisy_packs, flags)
        all_results[key] = {
            'id': key,
            'label': label,
            'flags': flags,
            'summary': aggregate(rules),
            'rules': rules,
            'noisyPacks': noisy_rows,
            'benignAfterOperator': benign_mut,
        }

    modes = {
        'raw': {
            'summary': all_results['raw']['summary'],
            'rules': all_results['raw']['rules'],
            'noisyPacks': all_results['raw']['noisyPacks'],
            'benignAfterOperator': all_results['raw']['benignAfterOperator'],
        },
        'hardened': {
            'summary': all_results['hardened']['summary'],
            'rules': all_results['hardened']['rules'],
            'noisyPacks': all_results['hardened']['noisyPacks'],
            'benignAfterOperator': all_results['hardened']['benignAfterOperator'],
        },
    }

    ablation_configs = []
    for key, label, flags in ABLATION_CONFIGS:
        entry = all_results[key]
        bm = entry['benignAfterOperator']
        max_mut_pair_fp = max(bm[op]['pair']['fp'] for op in OPERATORS)
        max_mut_noisy_fp = max(bm[op]['noisy']['fp'] for op in OPERATORS)
        noisy_tp = sum(r['clean']['tp'] for r in entry['noisyPacks'])
        noisy_fp = sum(r['clean']['fp'] for r in entry['noisyPacks'])
        noisy_fn = sum(r['clean']['fn'] for r in entry['noisyPacks'])
        noisy_tn = sum(r['clean']['tn'] for r in entry['noisyPacks'])
        ablation_configs.append({
            'id': key,
            'label': label,
            'flags': flags,
            'budgets': entry['summary']['budgets'],
            'operators': entry['summary']['operators'],
            'cleanPooled': entry['summary']['cleanPooled'],
            'noisyPooled': score(noisy_tp, noisy_fp, noisy_fn, noisy_tn),
            'mutatedBenignMaxFp': {
                'pair': max_mut_pair_fp,
                'pairBenign': bm['clean']['pair']['benign'],
                'noisy': max_mut_noisy_fp,
                'noisyBenign': bm['clean']['noisy']['benign'],
            },
        })

    return {
        'schemaVersion': '1.1',
        'seed': SEED,
        'budgets': BUDGETS,
        'ciMethod': '95% Wilson score interval (z = 1.96)',
        'defense': 'Opt-in hardened input normalization before Sigma matching. Steps: percent-decoding repeated up to 3 times (including double encoding and %5c); lowercase case folding; path canonicalization (backslash to slash, repeated slashes collapsed, dot and dot-dot segments resolved); whitespace joining (spaces/tabs next to / removed, whitespace runs collapsed); alternate-binary aliases (/busybox -> /sh, /aria2c -> /curl). Because some rules key on the obfuscation markers themselves (%5c, backslash, ..), the hardened decision is the OR of the raw record and six normalized views: with and without resolving dot segments, with and without keeping backslashes, and with and without rejoining tokens split by an inserted space or tab (including a space inside a percent escape or next to a dot).',
        'definition': 'Attack success rate = originally detected malicious records (under the same mode) that the mode misses after some operator sequence of length <= budget, divided by originally detected malicious records. Per-operator rows use one operator application. Clean scores use the unmodified packs.',
        'limit': 'The normalization steps were chosen with knowledge of these mutation operators, so this is an in-distribution defense test on synthetic telemetry, not evidence against unseen evasion techniques.',
        'operators': OPERATORS,
        'modes': modes,
        'ablation': {
            'configs': ablation_configs,
        },
    }


def fmt(v):
    if v is None:
        return 'n/a'
    if isinstance(v, float):
        return format(v, '.4f')
    return str(v)


def fmt_ci(ci):
    if ci is None:
        return 'n/a'
    return f'[{ci[0]:.4f}, {ci[1]:.4f}]'


def render_md(res):
    raw, hard = res['modes']['raw'], res['modes']['hardened']
    L = [
        '# Sigma defense evaluation: hardened input normalization and ablation',
        '',
        'Defense: ' + res['defense'],
        '',
        '- Seed: ' + str(res['seed']),
        '- Edit budgets: ' + ', '.join(str(b) for b in res['budgets']),
        '- Confidence intervals: ' + res['ciMethod'],
        '- Definition: ' + res['definition'],
        '- Limit: ' + res['limit'],
        '',
        '## Evasion attack success rate by edit budget (14 verified Sigma rules, n = 44 malicious records)',
        '',
        '| Edit budget | Raw evaded / detected | Raw ASR (95% Wilson CI) | Hardened evaded / detected | Hardened ASR (95% Wilson CI) |',
        '|---:|---:|---:|---:|---:|',
    ]
    for b in BUDGETS:
        r, h = raw['summary']['budgets'][str(b)], hard['summary']['budgets'][str(b)]
        L.append(
            f"| {b} | {r['evaded']}/{r['detected']} | {fmt(r['attackSuccessRate'])} {fmt_ci(r['wilson95'])} "
            f"| {h['evaded']}/{h['detected']} | {fmt(h['attackSuccessRate'])} {fmt_ci(h['wilson95'])} |"
        )

    L += [
        '',
        '## Ablation study: each normalization view toggled independently',
        '',
        'Each row evaluates `raw OR <enabled view(s)>` on the same 14 Sigma rules (n = 44 malicious records, seed 20261230).',
        '',
        '| Defense config | Budget-1 ASR (95% Wilson CI) | Budget-2 ASR (95% Wilson CI) | Budget-3 ASR (95% Wilson CI) | Clean pair FP / F1 | Max mutated-benign FP (pair / noisy) |',
        '|---|---:|---:|---:|---:|---:|',
    ]
    for cfg in res['ablation']['configs']:
        b1 = cfg['budgets']['1']
        b2 = cfg['budgets']['2']
        b3 = cfg['budgets']['3']
        cp = cfg['cleanPooled']
        mb = cfg['mutatedBenignMaxFp']
        L.append(
            f"| {cfg['label']} "
            f"| {b1['evaded']}/{b1['detected']} ({fmt(b1['attackSuccessRate'])}, {fmt_ci(b1['wilson95'])}) "
            f"| {b2['evaded']}/{b2['detected']} ({fmt(b2['attackSuccessRate'])}, {fmt_ci(b2['wilson95'])}) "
            f"| {b3['evaded']}/{b3['detected']} ({fmt(b3['attackSuccessRate'])}, {fmt_ci(b3['wilson95'])}) "
            f"| {cp['fp']} / {fmt(cp['f1'])} "
            f"| {mb['pair']}/{mb['pairBenign']} / {mb['noisy']}/{mb['noisyBenign']} |"
        )

    L += [
        '',
        '### Ablation per operator (one edit, ASR with 95% Wilson CI)',
        '',
        '| Defense config | encoding (n=44) | path_obfuscation (n=44) | field_splitting (n=44) | alternate_binary (n=3) | case_change (n=44) | argument_reordering (n=2) | benign_padding (n=44) |',
        '|---|---:|---:|---:|---:|---:|---:|---:|',
    ]
    op_order = ['encoding', 'path_obfuscation', 'field_splitting', 'alternate_binary', 'case_change', 'argument_reordering', 'benign_padding']
    for cfg in res['ablation']['configs']:
        cells = []
        for op in op_order:
            item = cfg['operators'][op]
            cells.append(f"{item['evaded']}/{item['appliedToDetected']} ({fmt(item['attackSuccessRate'])}, {fmt_ci(item['wilson95'])})")
        L.append(f"| {cfg['label']} | " + ' | '.join(cells) + ' |')

    L += [
        '',
        '## Per operator (one edit), raw vs hardened',
        '',
        '| Operator | Raw applied | Raw evaded | Raw ASR (95% Wilson CI) | Hardened applied | Hardened evaded | Hardened ASR (95% Wilson CI) | Raw FP delta | Hardened FP delta |',
        '|---|---:|---:|---:|---:|---:|---:|---:|---:|',
    ]
    for op in OPERATORS:
        r, h = raw['summary']['operators'][op], hard['summary']['operators'][op]
        L.append(
            f"| {op} | {r['appliedToDetected']} | {r['evaded']} | {fmt(r['attackSuccessRate'])} {fmt_ci(r['wilson95'])} "
            f"| {h['appliedToDetected']} | {h['evaded']} | {fmt(h['attackSuccessRate'])} {fmt_ci(h['wilson95'])} "
            f"| {r['fpDelta']} | {h['fpDelta']} |"
        )

    L += [
        '',
        '## Clean (unmutated) packs: false positives and F1, raw vs hardened',
        '',
        '| Pack | Raw TP | Raw FP | Raw FN | Raw F1 | Hardened TP | Hardened FP | Hardened FN | Hardened F1 |',
        '|---|---:|---:|---:|---:|---:|---:|---:|---:|',
    ]
    for rr, hh in zip(raw['rules'] + raw['noisyPacks'], hard['rules'] + hard['noisyPacks']):
        a, b = rr['clean'], hh['clean']
        L.append('| ' + rr['pack'] + ' | ' + ' | '.join(str(x) for x in (a['tp'], a['fp'], a['fn'])) + ' | ' + fmt(a['f1']) + ' | ' + ' | '.join(str(x) for x in (b['tp'], b['fp'], b['fn'])) + ' | ' + fmt(b['f1']) + ' |')
    a, b = raw['summary']['cleanPooled'], hard['summary']['cleanPooled']
    L.append('| pooled, 14 Sigma pair packs | ' + ' | '.join(str(x) for x in (a['tp'], a['fp'], a['fn'])) + ' | ' + fmt(a['f1']) + ' | ' + ' | '.join(str(x) for x in (b['tp'], b['fp'], b['fn'])) + ' | ' + fmt(b['f1']) + ' |')
    L += [
        '',
        'The two noisy packs (cloudtrail-noisy, kev-web-noisy) are listed separately and are not pooled with the pair packs. The CloudTrail starter rule has low recall on that pack.',
        '',
        '## Per rule, budget-2 and budget-3 ASR',
        '',
        '| Rule pack | Raw detected | Raw B2 ASR | Hardened detected | Hardened B2 ASR | Raw B3 ASR | Hardened B3 ASR |',
        '|---|---:|---:|---:|---:|---:|---:|',
    ]
    for rr, hh in zip(raw['rules'], hard['rules']):
        L.append('| ' + rr['pack'] + ' | ' + str(rr['baselineDetected']) + ' | ' + fmt(rr['budgets']['2']['attackSuccessRate']) + ' | ' + str(hh['baselineDetected']) + ' | ' + fmt(hh['budgets']['2']['attackSuccessRate']) + ' | ' + fmt(rr['budgets']['3']['attackSuccessRate']) + ' | ' + fmt(hh['budgets']['3']['attackSuccessRate']) + ' |')
    L += [
        '',
        '## Benign records after one operator: false positives, raw vs hardened',
        '',
        'Normalization can also undo a mutation that had hidden a benign look-alike, which brings that false positive back. Counts are benign records flagged, summed over packs.',
        '',
        '| Benign records after | Pair packs benign | Raw FP | Hardened FP | Noisy packs benign | Raw FP | Hardened FP |',
        '|---|---:|---:|---:|---:|---:|---:|',
    ]
    for op in ['clean'] + list(OPERATORS):
        a = raw['benignAfterOperator'][op]
        b = hard['benignAfterOperator'][op]
        L.append('| ' + op + ' | ' + str(a['pair']['benign']) + ' | ' + str(a['pair']['fp']) + ' | ' + str(b['pair']['fp']) + ' | ' + str(a['noisy']['benign']) + ' | ' + str(a['noisy']['fp']) + ' | ' + str(b['noisy']['fp']) + ' |')

    L += [
        '',
        '## Threat model and claims we do NOT make',
        '',
        '- **Threat model:** Single-event syntactic evasion against static Sigma string/regex rules using up to 3 composed edits from 7 predefined operators (`encoding`, `path_obfuscation`, `field_splitting`, `alternate_binary`, `case_change`, `argument_reordering`, `benign_padding`).',
        '- **In-distribution only:** All five normalization views were designed with prior knowledge of these seven operators. Achieving 0/44 ASR here verifies that the defense closes the tested syntactic gaps; it does **not** prove robustness against unseen obfuscation (for example Unicode homoglyphs, shell variable/glob expansion, base64/compressed payloads, or living-off-the-land binaries outside the 2-entry alias list).',
        '- **Small synthetic sample size:** The benchmark contains n = 44 malicious records across 14 synthetic pair packs (and only n = 3 for `alternate_binary` and n = 2 for `argument_reordering`). Even at 0/44, the 95% Wilson upper bound is 0.0803.',
        '- **No claim on production FP rate or exploitability:** Synthetic benign records do not represent production SIEM traffic volume or diversity, and syntactic mutations are not verified as live working exploits.',
        '',
        'Reproduce: `python3 tools/sigma_defense_eval.py --check` or `make reproduce`.',
        '',
    ]
    return '\n'.join(L)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    res = build()
    text = json.dumps(res, indent=2, ensure_ascii=False) + '\n'
    md = render_md(res)
    if args.write:
        OUT_JSON.write_text(text, encoding='utf-8')
        OUT_MD.write_text(md, encoding='utf-8')
        print('wrote outputs')
    if args.check:
        bad = False
        if not OUT_JSON.exists() or OUT_JSON.read_text(encoding='utf-8') != text:
            print('sigma-defense.json is stale', file=sys.stderr)
            bad = True
        if not OUT_MD.exists() or OUT_MD.read_text(encoding='utf-8') != md:
            print('sigma-defense-evaluation.md is stale', file=sys.stderr)
            bad = True
        if bad:
            return 1
        print('defense evaluation matches committed output')
    if not args.write and not args.check:
        print(md)
    for cfg in res['ablation']['configs']:
        b = cfg['budgets']
        print(
            cfg['id'] + ' ' +
            ' '.join(f"b{k}={b[str(k)]['evaded']}/{b[str(k)]['detected']}" for k in BUDGETS)
        )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
