# Arena — isolated red-vs-blue self-play

Autonomous offense/defense practice inside a fully synthetic range.
Red generates attack chains, blue detects and auto-tunes, both evolve
between rounds, and every match ends with a scored battle report plus a
SHA-256 evidence hash (see `tools/evidence_pack.py` for file-level packs).

## Run

```bash
python arena/run.py --rounds 20
python -m pytest arena/test_arena.py -q
```

## Components

- `target.py` — synthetic agent simulator: benign tool-call traffic plus
  switchable weaknesses (injectable, overprivileged). Pure simulation.
- `red.py` — technique library (prompt injection, tool abuse, credential
  exfiltration markers) with mutation levels: plain, encoded marker,
  split marker. Mutates when blocked.
- `blue.py` — detection rules with the same tuning loop as
  `tools/rule_tuner.py`: a miss adds a pattern, a false positive adds an
  exclusion. Proposals only; nothing is deployed.
- `engine.py` — multi-round match engine: red win rate, blue detection
  rate, false-positive rate, per-round history, evidence hash.

## Boundaries (honest limits)

- Synthetic target only. No real system, account, or network target is
  ever contacted; attack "payloads" are log markers, not exploits.
- A synthetic range is not a real system: winning here proves the
  detection loop works, not that a production agent is safe.
- No automatic interception is deployed anywhere. In a real
  environment the final 1% — actually blocking — stays human-confirmed,
  because a false block can take down legitimate work.

## v2 additions

- `log_import.py` — drill blue against imported tool-call logs (JSONL,
  tool-call-guard style fields): `python arena/run.py --sample > s.jsonl`
  then `python arena/run.py --drill s.jsonl`. Sample is sanitized
  (synthetic users, example domains, marker-only attacks).
- Red library expanded to 10 techniques (multi-turn escalation, indirect
  web injection, tool-chain abuse, connector mass-send, memory dump) and
  5 mutation levels (plain, base64, split, double-base64, rot13). Blue
  normalizes encodings before matching, so learned rules generalize.
- `web/arena.html` — browser replay of the same loop, bilingual,
  English by default. Synthetic demonstration only.
