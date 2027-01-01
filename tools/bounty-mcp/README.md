# Bounty-layer MCP server and CLI

A local [Model Context Protocol](https://modelcontextprotocol.io) server, plus a thin CLI, that exposes this project's judging, reporting, and defensive self-check logic to coding agents (Claude Code, Codex, and other MCP hosts) and to open-source agents that can call MCP tools.

**Defensive only.** The server never scans, probes, exploits, or contacts any target. Every tool reads only the text or configuration passed in the call, runs local rules, and returns a result. It has no dependencies beyond Node.js, makes no network calls, and needs no API key.

## Tools

| Tool | Input | Output |
| --- | --- | --- |
| "classify_impact_chain" | "finding" (plain-language description) | Stages **entry point → injection/flaw → action → security impact**, each marked *stated* or *open (needs evidence)*, detected signals, a node/edge graph, and Mermaid |
| "judge_bounty_eligibility" | "finding", "program" | "possibly_eligible", "likely_not_eligible", "needs_real_impact", "needs_review", or "refused", with the matched rewarded and not-rewarded classes of that program and why |
| "write_bounty_report" | "finding", "program" (or "mode": "self-fix"), optional "title", "asset", "repro", "impact", "lang" | Markdown draft in the program's format, with the impact-chain graph appended. Draft only; nothing is submitted |
| "agent_self_check" | "config" (object or JSON string) | The seven-check defensive scorecard (same logic as [the browser tool](../../web/agent-self-check.html) and "labs/agent-self-check/self_check.js") |
| "list_programs" | none | The eight programs and their rules sources |
| "check_evidence" | "reproductions" (e.g. "3/3" or {successful, total}), "control" (control / negative run and its result), "evidence" (one or more artifacts) | "INCOMPLETE" with the exact missing items, or "EVIDENCE_DECLARED". Requires a reproduction count, a control run that did not trigger, and at least one concrete artifact |
| "scope_match" | "asset" (declared domain, product, or endpoint), "program" | "in_scope", "out_of_scope", or "unknown", with the reason and the matched scope rule |

"judge_bounty_eligibility" accepts an optional "asset"; if that asset is out of scope for the program, the verdict becomes "out_of_scope" regardless of vulnerability class. "write_bounty_report" accepts "reproductions", "control", and "evidence"; if the evidence gate is not met, the draft is still produced but stamped **INCOMPLETE** at the top with the evidence-gate checklist at the end. If "asset" is given, the report also shows the scope-check result.

Programs: "google-ai-vrp", "openai-safety", "openai-security", "microsoft-copilot", "github-copilot", "meta-genai", "anthropic-h1", "0din". Rules are paraphrased from [docs/bounty-programs/README.md](../../docs/bounty-programs/README.md), checked 2026-12-30. The official program page always wins.

The impact-chain graph adapts the *fact / intent* idea from [Cairn](https://github.com/oritera/Cairn): a stated stage is a fact about the text, an open stage is something still to be shown. No Cairn code is used. See [borrow analysis](../../docs/bounty-programs/borrow-analysis.md).

## Install

```bash
git clone https://github.com/szzxli/soc-home-lab.git
cd soc-home-lab
node tools/bounty-mcp/cli.js programs
```

## Register in Claude Code

```bash
claude mcp add soc-bounty-layer -- node /absolute/path/to/soc-home-lab/tools/bounty-mcp/server.js
```

## Register in Codex

```bash
codex mcp add soc-bounty-layer -- node /absolute/path/to/soc-home-lab/tools/bounty-mcp/server.js
```

Or in "~/.codex/config.toml":

```toml
[mcp_servers.soc-bounty-layer]
command = "node"
args = ["/absolute/path/to/soc-home-lab/tools/bounty-mcp/server.js"]
```

## Register in another MCP host (JSON config)

```json
{
  "mcpServers": {
    "soc-bounty-layer": {
      "command": "node",
      "args": ["/absolute/path/to/soc-home-lab/tools/bounty-mcp/server.js"]
    }
  }
}
```

Then ask the agent, for example: *"Use judge_bounty_eligibility on this finding for google-ai-vrp, then draft the report with write_bounty_report."* The host's own model decides when to call the tools; the tool results themselves are deterministic rules.

These registration commands follow the same form the Decepticon and Xalgorix READMEs document for their own servers. They were **not** exercised against Claude Code or Codex in this change; the protocol was tested with a local JSON-RPC client (see tests).

## CLI

```bash
node tools/bounty-mcp/cli.js programs
node tools/bounty-mcp/cli.js chain  --finding "..." [--md]
node tools/bounty-mcp/cli.js judge  --finding "..." --program google-ai-vrp
node tools/bounty-mcp/cli.js report --finding "..." --program google-ai-vrp [--title ..] [--asset ..] [--repro ..] [--mode self-fix] [--lang zh] [--md]
node tools/bounty-mcp/cli.js self-check labs/agent-self-check/examples/invoicehelper-hardened.json
node tools/bounty-mcp/cli.js evidence --reproductions 3/3 --control "same doc without the injection: did not trigger" --evidence "log: canary TEST-CANARY-991 seen at researcher URL" [--md]
node tools/bounty-mcp/cli.js evidence evidence.json   # or "-" for JSON on stdin
node tools/bounty-mcp/cli.js scope --asset gemini.google.com --program google-ai-vrp
node tools/bounty-mcp/cli.js report --finding "..." --program google-ai-vrp --asset gemini.google.com --reproductions 3/3 --control "..." --evidence "..." --md
```

Use "--finding -" to read the finding from stdin. Exit codes: 0 ok, 1 self-check has failing checks, 2 bad input or unknown program, 3 refused (unsafe request), 4 evidence gate INCOMPLETE (evidence or report command).

## Tests

```bash
node --test tools/bounty-mcp/tests/bounty-mcp.test.js
python -m pytest -q tools/bounty-mcp/tests
```

Local only: no network, no paid API. CI runs them through ".github/workflows/tests.yml".

## Limits

- The evidence gate checks only that evidence was declared in the input. It does not re-run anything, open attachments, or confirm the evidence is genuine. Placeholder text such as "[log line]" counts as missing.
- The scope check matches the declared asset text against the summarized scope notes in docs/bounty-programs (checked 2026-12-30), not the full official scope lists. An asset that matches no rule returns "unknown", not out of scope. Always confirm on the official program page.

- Classification and judging are keyword rules over the text you supply. They can miss impact written in unusual words, or match words used in a negated sentence. Treat results as a pre-check, not a verdict.
- "stated" means the finding text says it, not that anyone verified it.
- The self-check scores what a configuration declares; it cannot see runtime behavior.
- Eligibility and rewards are decided by each program at triage. No reward is promised.
- Requests about other people's accounts, out-of-scope third parties, or destructive actions are refused, using the same rules as the Impact-Chain Copilot. Describing an asset as out of scope is allowed; only a stated intent to target such a system is refused. A report for an out-of-scope asset is marked out_of_scope in its heading and in every pre-check line.
