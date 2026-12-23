# AI bug bounty method: agent and MCP security, tested in the open

This repo's labs and skills are built around one problem domain: what an AI
agent is allowed to do, what it must confirm first, and how tool calls and
MCP (Model Context Protocol) connections can be abused. Public bug bounty
programs now pay for exactly that class of finding. This page documents how
that work is approached here — the method, the target-selection rules, and
the discipline — so the process itself is checkable, the same way the labs
are.

**Honest scope up front:** as of this writing there are no paid bounty
results to report. This is a method page, not a results page. The goal is
a verifiable track record plus occasional rewards, not steady income;
published payout figures are program ceilings, not typical values, and most
attempts will not pay. When a finding is fixed and the vendor permits
disclosure, the sanitized detection content lands in this repo as a hunt
pack — that is the only part that becomes public.

## Target selection

1. **Paid coverage first.** Open-source framework hunting no longer pays
   the way it used to: huntr's open-source bounty stopped accepting
   reports on 2026-06-30, and Google's OSS VRP stopped intake on
   2026-10-01, both citing low-quality AI-generated reports. A finding in
   an uncovered codebase earns credit at best. So the first question for
   any target is whether a paid program covers the problem domain.
2. **Same shape as the lab work.** Preferred surfaces are agent/MCP
   permission and confirmation boundaries: third-party or indirect prompt
   injection that hijacks an agent, connector/MCP data exposure, missing
   or misleading confirmation UX for high-impact actions, and coding-agent
   permission-prompt bypasses. These are the boundaries the skills in
   [`05-soc-skills/`](./05-soc-skills/) are written to defend.
3. **New surfaces before crowded ones.** Recently launched agent features
   have thinner researcher coverage than mature web surfaces; duplicate
   rates climb fast, so timing is part of selection.

For the policy-level view — what programs accept or exclude, safe-harbor
basics, and a reproducible-report checklist — see the companion
[bounty scope guide](https://szzxli.github.io/soc-home-lab/web/ai-bug-bounty-scope.html)
in this repo's web pages. This page covers selection and method; that page
covers scope and reporting. Free no-login tools built on the same checked
data — a program matcher and a bilingual responsible-disclosure email
generator — live at
[bounty tools](https://szzxli.github.io/soc-home-lab/web/bounty-tools.html).

## Example target programs (public facts, checked 2026-12-22)

Amounts are the programs' published ranges/ceilings as of the check date;
always re-read the live program page before testing or submitting.

- **OpenAI Safety Bug Bounty** (agentic tools including MCP) — covers
  third-party injection hijacking an agent, connector/MCP data exposure,
  and confirmation-UX issues; P1 range $5,500–7,500.
  Program: <https://openai.com/index/safety-bug-bounty/> ·
  Submission: <https://bugcrowd.com/engagements/openai-safety>
- **Anthropic security bounty** — Claude Code permission-prompt bypasses,
  Desktop Extensions / claude.ai MCP servers, and API & SDKs are in scope;
  Core Critical up to $10,000. Note the MCP protocol repository itself is
  explicitly out of scope.
  Program: <https://hackerone.com/anthropic>
- **Google AI VRP** — indirect injection leading to unauthorized actions
  (S1, Flagship up to $20,000) or sensitive-data exfiltration (S2,
  Flagship up to $15,000).
  Rules: <https://bughunters.google.com/about/rules/google-friends/ai-vulnerability-reward-program-rules>

## Working method

- **Rehearse locally, verify on target.** Payloads are first exercised
  against a local mock agent/MCP setup to confirm the logic holds; only
  then are they tried, sparingly, against the real product. Trial and
  error belongs in the lab, not on someone else's service.
- **Hypothesis first, no blind spraying.** Each round starts from a
  written hypothesis tied to a specific boundary (a confirmation step, a
  connector permission, a trust gate) and a changelog or feature note —
  not from fuzzing a chat box.
- **Payload library, reused and grown.** Injection and hijack samples
  from this repo's detection content are adapted into test scenarios;
  every new finding, paid or not, is distilled back into the library so
  the next round starts cheaper.
- **Stop-loss per hypothesis.** Each hypothesis gets a capped number of
  attempts (on the order of 20 interactions). If it does not break, it is
  recorded and dropped; sinking a week into one dead end is how bounty
  work stops being worth it.
- **Learn from public disclosures.** Published, paid report summaries are
  the best syllabus: what class of impact was accepted, how reproduction
  was demonstrated, and where the scope line was drawn.

## Rules of engagement

- **Own accounts only.** Testing uses the researcher's own test accounts
  and data. No other users' accounts, tenants, or data, ever.
- **Safe harbor is read before testing.** Each program's scope, exclusions,
  and safe-harbor terms are read in full first; out-of-scope testing is
  not protected and does not happen.
- **No denial of service, no social engineering, no bulk automation.**
  Verification is manual-scale: a handful of constructed scenarios, not
  scanning traffic.
- **Reports must reproduce.** A finding is submitted only after local
  reproduction plus an independent re-run, with real impact demonstrated
  (someone else's data, permissions, or actions — not a quirk in one's
  own session) and a concrete fix suggestion. One report, one issue.
- **Confidential until fixed.** Nothing about an undisclosed finding —
  payloads included — is published here or anywhere else before the
  vendor fixes it and disclosure is permitted.

## How this connects to the rest of the repo

The loop is the same one described in [RUN_THE_LOOP.md](./RUN_THE_LOOP.md),
pointed at a live target instead of a synthetic sample:

**Pick a narrow boundary → rehearse locally → verify on target under
program rules → report and wait for the fix → publish the sanitized
detection content as a hunt pack with stated limitations.**

A paid result would be reported here with the program's permission; a
rejected or duplicate report still feeds the payload library and the
detection packs. Either way, the evidence standard does not change:
checkable artifacts, honest boundaries, no inflated claims.
