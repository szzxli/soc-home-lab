# Bounty-layer MCP server and CLI

A local [Model Context Protocol](https://modelcontextprotocol.io) server, plus a thin CLI, that exposes this project's judging, reporting, and defensive self-check logic to coding agents (Claude Code, Codex, and other MCP hosts) and to open-source agents that can call MCP tools.

**Defensive only.** The server never scans, probes, exploits, or contacts any target. Every tool reads only the text or configuration passed in the call, runs local rules, and returns a result. It has no dependencies beyond Node.js, makes no network calls, and needs no API key.

## Tools

| Tool | Input | Output |
| --- | --- | --- |
| "classify_impact_chain" | "finding" (plain-language description) | Stages **entry point → injection/flaw → action → security impact**, each marked *stated* or *open (needs evidence)*, detected signals, a node/edge graph, and Mermaid |
| "judge_bounty_eligibility" | "finding", "program" | "possibly_eligible", "likely_not_eligible", "needs_real_impact", "needs_review", or "refused", with the matched rewarded and not-rewarded classes of that program and why |
| "write_bounty_report" | "finding", "program" (or "mode": "self-fix"), optional "title", "asset", "repro", "impact", "lang" | Markdown draft in the program's format, with the impact-chain graph appended. Draft only; nothing is submitted |
| "agent_self_check" | "config" (object or JSON string) | The five-check defensive scorecard (same logic as [the browser tool](../../web/agent-self-check.html) and "labs/agent-self-check/self_check.js") |
| "list_programs" | none | The eight programs and their rules sources |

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
```

Use "--finding -" to read the finding from stdin. Exit codes: 0 ok, 1 self-check has failing checks, 2 bad input or unknown program, 3 refused (unsafe request).

## Tests

```bash
node --test tools/bounty-mcp/tests/bounty-mcp.test.js
python -m pytest -q tools/bounty-mcp/tests
```

Local only: no network, no paid API. CI runs them through ".github/workflows/tests.yml".

## Limits

- Classification and judging are keyword rules over the text you supply. They can miss impact written in unusual words, or match words used in a negated sentence. Treat results as a pre-check, not a verdict.
- "stated" means the finding text says it, not that anyone verified it.
- The self-check scores what a configuration declares; it cannot see runtime behavior.
- Eligibility and rewards are decided by each program at triage. No reward is promised.
- Requests about other people's accounts, out-of-scope third parties, or destructive actions are refused, using the same rules as the Impact-Chain Copilot.
