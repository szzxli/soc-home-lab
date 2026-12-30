#!/usr/bin/env bash
# Run the repository benchmarks and test suites, then print a results table.
# The only failure allowed is the known main-branch failure:
# tools/tests/test_benchmark.py::test_interleaved_detection_holds_and_no_fp
set -u
cd "$(dirname "$0")/.."
fail=0
known='tools/tests/test_benchmark.py::test_interleaved_detection_holds_and_no_fp'

echo '== evasion benchmark'
python3 tools/sigma_evasion_benchmark.py --check || fail=1

echo '== defense evaluation (raw vs hardened)'
python3 tools/sigma_defense_eval.py --check || fail=1

echo '== real public telemetry validation'
python3 tools/real_telemetry_eval.py --check || fail=1

echo '== log anomaly transfer study (BGL_2k.log)'
python3 labs/log-anomaly-transfer/scripts/run_transfer_eval.py --check || fail=1

echo '== telemetry benchmark packs'
python3 tools/build_telemetry_benchmark.py >/tmp/shl-bench-packs.json || fail=1

echo '== KEV verification'
python3 tools/verify_kev.py >/tmp/shl-verify-kev.txt 2>&1 || fail=1
tail -3 /tmp/shl-verify-kev.txt

for suite in \
  web/tests \
  tools/tests \
  02-python-ioc-analyzer/tests \
  04-rea-triage/tests \
  05-soc-skills/skills/intent-drift-ledger/tests \
  07-kev-hunting/tests \
  08-nodered-flow-audit/tests \
  09-pcap-forensics/tests \
  10-multi-agent-lab/tests \
  11-mcp-config-scan/tests \
  labs/fuzzing-re/tests \
  labs/traffic-lab/tests \
  labs/log-anomaly-transfer/tests
do
  echo "== $suite"
  out=$(python3 -m pytest -q -p no:cacheprovider "$suite" 2>&1) || true
  echo "$out" | tail -2
  unexpected=$(echo "$out" | grep '^FAILED ' | grep -v "$known" || true)
  if [ -n "$unexpected" ]; then
    echo "$unexpected"
    fail=1
  fi
done

echo
echo 'Results'
python3 - <<'PY'
import json
m = json.load(open('web/data/kev-epss-matrix.json'))['summary']
lat = json.load(open('web/data/kev-latency.json'))['summary']
atk = json.load(open('web/data/attack-gap-map.json'))['summary']
ev = json.load(open('web/data/sigma-evasion.json'))
print(f"KEV matrix verified pairs: {m['verifiedPair']}/{m['totalInKev']}")
rt = json.load(open('web/data/real-telemetry-validation.json'))['summary']
print(f"Real public telemetry validated rules: {rt['totalRealTelemetryValidatedRules']} ({rt['techniquesCoveredAfter']} ATT&CK techniques, pooled F1={rt['pooledF1']}, total verified pairs={rt['totalVerifiedDetectionPairsAfter']})")
print(f"Critical uncovered: {m['criticalUncovered']}")
print(f"Latency median days: {lat['medianLatencyDays']}")
print(f"ATT&CK verified techniques: {atk['verified']}/{atk['totalTracked']} ({atk['coveragePct']}%)")
s = ev['summary']
print(f"Evasion rules: {s['rules']}")
print(f"Evasion budget-{ev['editBudget']} ASR: {s['budgetEvaded']}/{s['baselineDetected']} ({s['budgetAttackSuccessRate']})")
df = json.load(open('web/data/sigma-defense.json'))
for b in df['budgets']:
    r = df['modes']['raw']['summary']['budgets'][str(b)]
    h = df['modes']['hardened']['summary']['budgets'][str(b)]
    print(f"Defense budget-{b} ASR raw {r['evaded']}/{r['detected']} ({r['attackSuccessRate']}) vs hardened {h['evaded']}/{h['detected']} ({h['attackSuccessRate']})")
rc = df['modes']['raw']['summary']['cleanPooled']
hc = df['modes']['hardened']['summary']['cleanPooled']
print(f"Defense clean pair packs FP/F1 raw {rc['fp']}/{rc['f1']} vs hardened {hc['fp']}/{hc['f1']}")
lt = json.load(open('labs/log-anomaly-transfer/results/transfer_results.json'))
lt_by = {c['id']: c for c in lt['configs']}
print(f"Log anomaly transfer (BGL_2k) clean recall {lt_by['hardened']['clean']['recall']} FPR {lt_by['hardened']['clean']['fpr']}; case_change FPR raw {lt_by['raw']['operators']['case_change']['benignFprAfter']} -> norm {lt_by['hardened']['operators']['case_change']['benignFprAfter']}; benign_padding ASR {lt_by['hardened']['operators']['benign_padding']['anomAsr']}")
for op, item in ev['operatorTotals'].items():
    print(f"  {op}: evaded {item['evaded']}/{item['appliedToDetected']} ASR {item['attackSuccessRate']} FP delta {item['fpDelta']}")
PY

if [ "$fail" -ne 0 ]; then
  echo 'reproduce: unexpected failure'
  exit 1
fi
echo 'reproduce: ok (known failure test_interleaved_detection_holds_and_no_fp may still be listed above)'
