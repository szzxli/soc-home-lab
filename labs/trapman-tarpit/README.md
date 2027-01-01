# Trapman Tarpit + Attacker-Type Analysis Lab

Pair an endless AI-agent honeypot maze with defensive log classification: run [Trapman](https://github.com/colombo-77/Trapman) locally, export its visitor log (`data/events.jsonl`), and feed it into our rule-based attacker-type classifier (`labs/attacker-type/`) to measure **who** entered the maze, **how deep** they went, and **how much time and response-token budget** they burned.

> **Attribution:** [Trapman](https://github.com/colombo-77/Trapman) is licensed under Apache-2.0 (Copyright 2026 Champike Munasinghe / `colombo-77`). This lab references Trapman and parses its `events.jsonl` / `capture/*.jsonl` output format; no Trapman source code is vendored in this repository.
> **Scope & safety:** Run Trapman and its simulator **only against your own local instance** (`localhost` / `127.0.0.1`). Never run automated crawlers or simulators against third-party sites.

## What Trapman does vs. what this lab adds

- **Trapman** builds a deterministic, endless maze of fake services (`www` → `api` → `vault-*` / `git-*` / `ci-*` …) where each service leaks clues (`reveals`) pointing to the next host, wasting an autonomous attacker's time and context window.
- **This lab (`analyze_trapman.js`)** parses Trapman's `data/events.jsonl` (and optional `data/capture/*.jsonl` for full HTTP headers), groups requests by visitor session (`sid`), and outputs:
  1. **Attacker-type verdict + product ID** via `labs/attacker-type/classify.js` (`ai_agent` / `human` / `scanner` / `unknown`, confidence, firing signals, and product-level identification).
  2. **Maze depth reached** (shortest-path BFS hop depth from the entry host through Trapman's `reveals` graph) and unique hosts visited.
  3. **Requests, duration, bytes served, and token-waste proxy** (a transparent `bytes_served / 4` response-token heuristic with a `0.75x–1.25x` range; Trapman sees HTTP response bytes only, not the remote model's tokenizer or prompt history).

## Quick start (offline sample)

The committed sample `samples/trapman-sim-events.jsonl` is **simulator-generated** (60 requests from `node scripts/sim.js 60` against a local Trapman instance on `127.0.0.1`, **not real-world attacks**).

```bash
node labs/trapman-tarpit/analyze_trapman.js labs/trapman-tarpit/samples/trapman-sim-events.jsonl
node labs/trapman-tarpit/analyze_trapman.js labs/trapman-tarpit/samples/trapman-sim-events.jsonl --json
```

## Run Trapman locally and analyze your own log

Requires Node.js >= 20 (Trapman has zero external npm dependencies).

```bash
# 1. Clone and start Trapman locally (in terminal 1)
git clone https://github.com/colombo-77/Trapman.git
cd Trapman
TRAP_CAPTURE=1 npm start

# 2. Send Trapman's built-in scripted visitor against your local maze (in terminal 2)
npm run sim

# 3. Analyze the generated visitor log with soc-home-lab
node /path/to/soc-home-lab/labs/trapman-tarpit/analyze_trapman.js \
  ./data/events.jsonl \
  --capture ./data/capture/$(date +%Y-%m-%d).jsonl
```

## Limitations

- The included sample is **simulator-generated** (`trapman-sim/1` on `127.0.0.1`), not real-world attack traffic.
- `token_waste_proxy` estimates response tokens read from HTTP `bytes` (`bytes / 4`). It cannot observe an external agent's system prompt, tool-call overhead, retries, or tokenizer.
- Classification relies on hand-written heuristics in `labs/attacker-type/classify.js`; see that lab's README for Wilson CIs and known blind spots (such as stealth browser agents that mimic human pacing, load static assets, and avoid decoys).
