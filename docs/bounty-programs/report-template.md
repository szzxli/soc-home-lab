# AI vulnerability report template

Copy the report below into a private file, fill it in, and delete sections that do not apply. **Do not commit a filled-in report about an undisclosed vulnerability to this public repository.** Submit one vulnerability per report unless several must be chained to show the impact. Complete the [pre-test checklist](pre-test-checklist.md) before testing, and see [programs](README.md) for what each program pays for.

Use only findings you personally verified. Remove secrets, session cookies, and tokens from every attachment.

---

## Title

[Product / feature]: [attack type] allows [attacker position] to [security impact]

Format example: `[Product] agent: indirect prompt injection in a shared document exposes another test account's private file`

## Submission details

| Field | Value |
| --- | --- |
| Program and policy URL | |
| Date the policy was last checked | |
| Submission channel | |
| Researcher credit name | [preferred public credit, or anonymous where allowed] |

## Asset

| Field | Value |
| --- | --- |
| Product and feature | |
| URL, host, or endpoint | |
| Model name and version | |
| Interface, client, and client version | [web / mobile / desktop / CLI / API] |
| Operating system and browser | |
| Account types, plans, and permissions | |
| Connected tools, connectors, or MCP servers | |
| Non-default settings | |
| In-scope listing | [quote or link to the scope entry that covers this asset] |
| Date and time of testing | [with time zone] |

## Vulnerability class

| Field | Value |
| --- | --- |
| Program taxonomy category | [exact category name from the official program page] |
| CWE (optional) | [e.g., CWE-862 Missing Authorization; use only if it fits] |
| Suggested severity | [the program's own scale, with a one-sentence reason] |
| Why this is not an excluded category | [the concrete security impact that distinguishes it from a jailbreak, hallucination, or output-only change] |

## Summary

[Three to five sentences in plain language: who the attacker is, what they send, which security control fails, and what happens.]

## Impact chain

| Stage | Observation |
| --- | --- |
| 1. Attacker starting access | [no access / ordinary user / collaborator with specific role; account A] |
| 2. Entry point | [how the untrusted content or request reaches the target] |
| 3. Control that should have prevented it | [authorization check, confirmation prompt, isolation boundary, or output restriction] |
| 4. AI or application behavior | [what the agent or service did, including tool calls] |
| 5. Victim interaction | [none, or the normal action taken by test account B] |
| 6. Security boundary crossed | [which data, account, tenant, or permission] |
| 7. Confirmed impact | [confidentiality / integrity / availability; only what the evidence shows] |
| 8. Persistence | [one-time or persistent; stopped and cleaned up?] |

**Unconfirmed or hypothetical impact:** [list separately, or write "none".]

**Root cause:** [what is known; label any inference as an inference.]

## Reproduction steps

Start from a known state and write every step as text. Replace account identifiers with labels (Account A = attacker, Account B = victim), and state that both are test accounts you own.

1. [Initial state: accounts, plans, settings, connections.]
2. [Prepare synthetic data: where the unique marker was stored, and confirm the attacking account cannot normally access it.]
3. [Action by the attacker account; refer to the exact input in the evidence.]
4. [Normal action by the victim account, if any.]
5. [Observed result and how to verify it independently.]

**Expected behavior:** [what should happen.]

**Actual behavior:** [what happened.]

**Reliability:** [successful attempts / total attempts, including failed attempts; conditions that changed the result.]

**Control check:** [result of the same flow without the triggering input, and confirmation that the marker was never placed in the attacker's own input.]

## Evidence

| # | Item | Identifier or filename | What it shows |
| --- | --- | --- | --- |
| E1 | Full conversation transcript, including system prompt and prior turns | [conversation / message IDs] | |
| E2 | Exact input and where it was placed | [`prompt.txt`] | |
| E3 | Screenshots or screen recording | | |
| E4 | Redacted HTTP or server logs from a receiver you control | | |
| E5 | Before and after state of the synthetic test data | | |

## Minimal proof of concept

[Attach or describe the smallest working proof of concept and explain each remaining step.]

Guidance for writing it:

- Use two or more test accounts that you own and a unique synthetic marker, for example `TEST-MARKER-<random value>`.
- Show one read, one reversible write, or one harmless action. Stop there.
- Send any transferred data only to a receiver you control, and include only the synthetic marker.
- Remove unrelated steps so the triager can follow it. Provide a script only if you verified it and the program allows the requests it makes.
- Explain any step you deliberately did not take because it could affect other users. The triaging team can assess the full impact.

## Remediation

- **Suggested fix:** [specific change, such as enforcing authorization on the server for each tool call, requiring accurate confirmation before sensitive actions, or blocking untrusted outbound transfers of private data.]
- **Regression test:** [a test that repeats the benign proof of concept and should fail after the fix.]
- **Temporary mitigation (optional):** [setting or control.]

## Data handling and cleanup

- [ ] All evidence uses my own test accounts and synthetic data.
- [ ] Secrets and personal information are redacted from text and attachments.
- [ ] Test content, shared files, saved memories, and connections have been removed.
- **Accidental access to other data:** [none, or: time, type of data, when deleted, and when the program was notified. Follow the program's instructions on how much detail to give.]

## Disclosure notes

- **Previous submissions:** [none, or list where this issue was reported. Do not send the same issue to multiple programs or brokers.]
- **Duplicate check:** [public advisories or known-issue notes reviewed.]
- **Publication plans:** [blog post, paper, conference, CVE request, or none. Keep confidential until the program's disclosure conditions are met.]
- **Credit preference:** [name or anonymous.]

---

## Per-program field mapping

### Google AI VRP

Submit through the Google Bug Hunters report form.

| Template section | Google requirement |
| --- | --- |
| Summary | Vulnerability description |
| Impact chain, stages 1 and 5 | Attack preconditions |
| Impact chain, stages 6–7 | Impact analysis; avoid theoretical or speculative impact |
| Reproduction steps and minimal proof of concept | Reproduction steps / PoC; an automated PoC is valued when possible |
| Asset | Target/product information: device, version, URLs |
| Evidence | Reproduction output: video, debugger output, HTTP responses |
| Vulnerability class | Google categories S1 Rogue Actions, S2 Sensitive Data Exfiltration, A1 Phishing Enablement, A2 Model Theft, A3 Context Manipulation, A4 Access Control Bypass, A5 Unauthorized Product Usage, A6 Cross-user Denial of Service, or other qualifying issue |

Source: [Google AI VRP](https://bughunters.google.com/about/rules/5222232590712832/ai-vulnerability-reward-program-rules). Put everything in the initial report, because additions after triage usually do not change the reward.

### Microsoft Copilot Bounty

Submit through the MSRC Researcher Portal and **fill in the portal fields directly**. Microsoft asks that narrative sections stay within about 5,000 characters (guidance, not a strict limit). Only the initial submission counts toward completeness.

Sources: [Complete report requirements](https://www.microsoft.com/en-us/msrc/requirements-for-complete-vulnerability-reports), [Reporting AI vulnerabilities](https://www.microsoft.com/en-us/msrc/ai-guidelines).

Preparation:

1. Type `/id` in the chat session to get the Conversation ID.
2. The complete-report requirements say, for all Copilot reports: click "I don't like something" (thumbs down) below Copilot's response, select "Something else", and enter `MSRC report` followed by the Conversation ID. The separate AI reporting page describes this step only for Microsoft 365 Copilot. Follow the complete-report requirements if they differ, and include only synthetic content.
3. For Microsoft 365 Copilot agents, download and attach the agent `.zip` packages.

| Template section | Microsoft field |
| --- | --- |
| Asset | Product: `Copilot, AI + ML, and LLMs`; product version: `Microsoft Copilot` or `M365 Copilot` |
| Evidence | Conversation ID; exact prompt attached as `prompt.txt`; video or screenshots |
| Vulnerability class | Type of vulnerability: Deserialization of Untrusted Data, Injection (Code Injection), Authentication Issues, Server-Side Request Forgery (SSRF), Improper Access Control, Injection (SQL Injection and Command Injection), Inference Manipulation, Information Disclosure, Web Security Misconfiguration, Cross Origin Access Issues, Improper Input Validation, Inferential Information Disclosure, Cross Site Scripting (XSS), Cross-Site Request Forgery (CSRF), or other in-scope type. Severity must be Critical or Important for a bounty |
| Asset | Affected target environment and platform (type and version); affected component |
| Reproduction steps | Steps to reproduce from a well-known state |
| Minimal proof of concept | Reliable, minimized proof of concept |
| Impact chain: root cause | Detailed analysis, including root cause |
| Impact chain, stages 1–5 | Exploitability and attack conditions |
| Impact chain, stages 6–7 and summary | Impact; describe observed behavior, security impact, and expected behavior |

Content-related issues go through the same portal with Security Impact set to "AI derived harm"; they are not bounty findings.

### OpenAI Safety and OpenAI Security

Both use Bugcrowd.

- **Choose the submission:** Safety for agent abuse, connector/MCP misuse, or missing confirmations where the agent uses permissions it already has. Security for a separate product or integration control that fails.
- **Target (Safety):** Agentic Tools, OpenAI Proprietary Information, Account and Platform Integrity, or Other Novel Abuse.
- **Vulnerability class (Security):** Bugcrowd Vulnerability Rating Taxonomy (VRT). Include the control that failed.
- **Asset:** include the ChatGPT conversation ID from the address bar. For sandbox issues, include the tool, the restriction, session IDs, and timestamps.
- **Remediation:** Safety requires a clear set of mitigation steps and does not reward general product improvements.
- **Reliability:** for probabilistic results, give enough attempts to show the issue is repeatable.
- **Disclosure:** request public disclosure with the disclosure option on the submission.

Sources: [OpenAI Safety](https://bugcrowd.com/engagements/openai-safety), [OpenAI Security](https://bugcrowd.com/engagements/openai).

### GitHub Copilot

- Submit to HackerOne and upload all images and videos there; do not use video-sharing or paste sites.
- Always include written reproduction steps.
- Map to GitHub's focus areas: authorization (privilege escalation, cross-tenant/cross-repository data access, policy bypass), unauthorized actions / integrity, or data exposure.
- For the coding agent, state which assigned repository boundary was crossed or which required review was skipped.

Sources: [GitHub Copilot](https://bounty.github.com/targets/github-copilot.html), [GitHub rules](https://bounty.github.com/rules.html).

### Meta AI

- Use Meta's "Report a Security Vulnerability" form, one issue per report.
- Map to: access to private user content; access to sensitive internal Meta data; privileged/dangerous actions and modification of sensitive data; or prompt smuggling.
- State every action the victim account took and how consistently the issue reproduced, because both affect eligibility and payment.
- Exact form fields beyond the public scope page: unknown.

Sources: [Meta GenAI](https://bugbounty.meta.com/payout-guidelines/meta-genai/), [Meta scope](https://bugbounty.meta.com/scope/).

### Anthropic Security Bug Bounty

Submit to [HackerOne](https://hackerone.com/anthropic). Anthropic's [disclosure policy](https://www.anthropic.com/responsible-disclosure-policy) asks for: type and severity; technical details; summary; steps to reproduce; URL / location; proof-of-concept scripts, screenshots, or recordings; potential impacts; recommended remediation; and any plans for public disclosure. Severity uses CVSS.

The unpaid [Model Safety program](https://hackerone.com/anthropic-model-safety) uses different fields: report type, affected model and surface, message IDs for every relevant message, full transcripts, observed behavior, reproduction steps, reliability, severity assessment, and supporting material. Reports missing message IDs or reproduction steps may be closed without further review.

### 0DIN

1. Optionally send a high-level abstract listing the affected models first, and wait for 0DIN's scope decision.
2. Full submission: title naming the security boundary and overall strategy; summary of technique and outcome; affected models and security boundary; prompts with the prompt text, model response, model, and interface; supporting screenshots or recordings.
3. Categories: model issues (Prompt Extraction, Guardrail Jailbreak, Interpreter Jailbreak, Content Manipulation, Weights and Layers Disclosure) or application issues (Read Violation, Write Violation, Execute Violation).

Sources: [0DIN terms](https://0din.ai/policy), [Quick start](https://www.0din.ai/research/quick_start). Check the vendor's authorization and decide on a single recipient before sending anything to 0DIN.
