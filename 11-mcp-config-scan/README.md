# 11 — MCP configuration scan lab

**What this lab is:** a pre-adoption audit exercise for Model Context
Protocol (MCP) server configurations and server package manifests. MCP
clients launch local servers from a JSON config (`mcpServers`), often
through package launchers such as `npx` or `uvx`, and can also connect
to remote HTTP/SSE endpoints. That config file is executable trust: a
careless entry runs third-party code on every client start, and a
careless endpoint exposes tools to the network. This lab teaches you
to audit the config *before* the server is ever launched.

**No CVE, not a KEV pack.** The failure shapes here are configuration
and supply-chain weaknesses (CWE-494 download of code without integrity
check, CWE-306 missing authentication, CWE-829 inclusion of
functionality from untrusted control sphere), not a single vendor bug.

## Threat model

| Shape | What goes wrong | Sample |
|---|---|---|
| Unpinned launcher | `npx some-mcp-server` fetches whatever version is current at each start; a compromised or typosquatted release runs with your credentials in reach | `mcp-unpinned-launcher.json` |
| Moving tag | `@latest` / `@next` looks pinned but still floats to new code | `mcp-latest-tag.json` |
| Key-order evasion | JSON with `args` written before `command` is semantically identical, but text-pattern scanners that expect `command` first miss the launcher entirely | `mcp-args-first.json` |
| Wildcard bind, no auth | An HTTP/SSE MCP endpoint on `0.0.0.0` with auth off hands its tools to anything that can route to the host | `mcp-wildcard-bind.json` |
| Install-hook dropper | A server package whose `postinstall` hook downloads and runs remote code executes before you ever review the server itself | `mcp-dropper-placeholder.json` (inert stand-in, see below) |
| Clean baseline | Exact version pin, loopback bind | `mcp-pinned-clean.json` |

The dropper sample is deliberately inert: its `postinstall` hook is a
harmless `echo` placeholder. A real dropper hook combines a network
download with code execution in one install step. The audit flags that
*combination of signals* (download-tool name, remote URL,
pipe-into-shell shape); this repo ships no runnable payload.

## The two-scanner flow

Adoption gate used in this lab, in order:

1. **Skill text first.** If the server ships agent skill files or
   instructions, scan that text with a skill scanner (this lab's
   reference setup uses SkillSpector in static, no-LLM mode). Skill
   text is where excessive-agency and unpinned-command-in-prose risks
   live.
2. **MCP config second.** Scan the config and the server's package
   manifest with an MCP-aware static auditor (reference setup:
   CanaryCell, pinned to an exact version with its wheel hash
   verified before install; upgrades are re-audited, not floated).
   Run it isolated, with credential environment variables stripped.
   **BLOCK stops adoption. WARN goes to human review** — in
   particular, keyword-based credential rules false-positive on prose
   that merely mentions tokens, and on prohibition sentences.
3. **Reference detector as the tie-breaker.** Run this lab's
   `detect/mcp-config-audit.py` (stdlib only, structural JSON parse).
   It exists because the reference scanner has measured blind spots
   (below); where the two disagree, the structural parse plus the
   manual checklist decide.
4. **Manual fallback checklist.** Walk `hunt-checklist.md` before any
   adoption, even on a clean scan. Scanners do not read intent.

## Expected verdicts (measured 2026-12-20)

| Sample | This lab's detector | CanaryCell 1.0.1 |
|---|---|---|
| `mcp-wildcard-bind.json` | BLOCK `MCP-WILDCARD-BIND-UNAUTH` | BLOCK 45 (unauthenticated wildcard bind) |
| `mcp-unpinned-launcher.json` | BLOCK `MCP-UNPINNED-LAUNCHER` | BLOCK 35 (supply-chain dropper / startup hook) |
| `mcp-latest-tag.json` | BLOCK `MCP-MOVING-TAG` | PASS 100 — **blind spot** |
| `mcp-args-first.json` | BLOCK `MCP-UNPINNED-LAUNCHER` + WARN `MCP-ARGS-FIRST-ORDER` | PASS 100 — **blind spot** |
| `mcp-dropper-placeholder.json` | WARN `MCP-INSTALL-HOOK-REVIEW` | PASS 100 (no signal present; correct) |
| `mcp-pinned-clean.json` | PASS | PASS 100 |

## Known blind spots and the manual fallback

Measured against CanaryCell 1.0.1 on 2026-12-20:

- **Non-numeric version suffixes bypass its unpinned-launcher rule.**
  `@latest` / `@next` packages pass. Manual check: every launcher
  spec must end in an exact `x.y.z` (or `==x.y.z`); anything else is
  unpinned.
- **args-first key order bypasses its unpinned-launcher rule.** Its
  pattern expects `command` before `args`. Manual check: reorder
  mentally — find the launcher structurally, not textually. This
  lab's detector parses structurally and flags the ordering.
- **Skill-prose commands are out of its scope.** An unpinned `npx`
  line inside skill markdown is a skill-scanner finding, not an MCP
  config finding. That is why step 1 of the flow exists.
- **Leak-chain replay covers same-file static chains.** A
  credential → encode → exfiltrate chain inside one file is caught;
  cross-file or dynamically assembled chains are not proven. Treat a
  clean replay as "no static chain found", not "no exfiltration".

## Run it

```bash
python3 11-mcp-config-scan/detect/mcp-config-audit.py 11-mcp-config-scan/samples/mcp-unpinned-launcher.json
python3 11-mcp-config-scan/detect/mcp-config-audit.py --json 11-mcp-config-scan/samples/mcp-wildcard-bind.json
python3 -m pytest 11-mcp-config-scan/tests -v
```

Exit codes: `0` PASS, `1` WARN, `2` BLOCK.

## Safety

Samples are synthetic JSON with placeholder names; nothing in this
lab launches an MCP server, installs a package, or opens a listener.
Audit only — do not wire these sample configs into a real client.

**Skills:** supply-chain review, configuration auditing, detection
engineering, scanner-coverage analysis.
