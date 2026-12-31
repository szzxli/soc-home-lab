# AI bug bounty programs

A guide for individual researchers to legitimate bug bounty programs that accept security testing of AI products. Prepared for Peilin (Howie) Li, who will do any testing and submit any reports himself. This document only describes published policies; it does not authorize testing by itself.

**Checked on 2026-12-30 (PT)** against the official program pages linked below. Programs change scope and rewards often. Re-read the official page before testing and again before submitting; if this document and the official page differ, the official page wins. All amounts are in USD and all rewards are at the program's discretion. "Unknown" means the pages checked did not state or confirm the detail.

- [Pre-test checklist](pre-test-checklist.md): complete before every test session.
- [Report template](report-template.md): generic report plus per-program field mappings.
- [Borrow analysis](borrow-analysis.md): features of open-source AI pentest agents worth borrowing for judging, reporting, and self-check.
- [Bounty-layer MCP server and CLI](../../tools/bounty-mcp/README.md): call the impact-chain, eligibility, report, and self-check tools from Claude Code, Codex, or other MCP hosts.

## Comparison

| # | Program | Participation | Main paid AI findings | Published payout range |
| --- | --- | --- | --- | --- |
| 1 | [Google AI Vulnerability Reward Program](https://bughunters.google.com/about/rules/5222232590712832/ai-vulnerability-reward-program-rules) | Public | Rogue actions, sensitive data exfiltration, hidden cross-account context manipulation, precise model theft | $100–$20,000 in the standard table (some categories give credit only); 0.8x–1.2x report-quality adjustment |
| 2 | [OpenAI Safety Bug Bounty](https://bugcrowd.com/engagements/openai-safety) | Public since 2026-03-25 | Agent misuse of connectors/MCP, authorization bypass, misleading confirmations, extraction of protected reasoning | $250–$7,500 |
| 3 | [OpenAI Security Bug Bounty](https://bugcrowd.com/engagements/openai) | Public program page; invitation requirements not stated | Security flaws in OpenAI products, including prompt injection that exploits a separate product control; sandbox escapes | Core products $1,500–$30,000, exceptional critical $100,000, up to $172,000 with bonuses |
| 4 | [Microsoft Copilot Bounty](https://www.microsoft.com/en-us/msrc/bounty-ai) | Public | Critical or Important issues in Microsoft Copilot and Microsoft 365 Copilot, such as inference manipulation, information disclosure, access control | $250–$20,000 |
| 5 | [GitHub Copilot](https://bounty.github.com/targets/github-copilot.html) | Public program; separate private VIP program | Authorization or policy bypass, cross-tenant or cross-repository data access, unconfirmed unauthorized actions | Public: $250–$10,000 |
| 6 | [Meta AI](https://bugbounty.meta.com/payout-guidelines/meta-genai/) | Public | Private user data, connector tokens, internal data and model weights, unconfirmed dangerous actions | Minimum bounty $500; up to $130,000 |
| 7 | [Anthropic Security Bug Bounty](https://hackerone.com/anthropic) | Public HackerOne page, open scope | Security vulnerabilities in Anthropic infrastructure and code | $100–$10,000 |
| 8 | [0DIN (Mozilla)](https://0din.ai/policy) | Open globally; account required | Model and application security-boundary violations, including jailbreaks | $500–$15,000 |

## Recommended order

1. **Google AI VRP.** The clearest dedicated AI taxonomy: each paid category has an example, exclusions are listed separately, and rewards are published per product. Its report-quality rubric also explains what a good report contains. Start with AI features in Gemini Apps or Google Workspace using dedicated test accounts.
2. **OpenAI Safety Bug Bounty.** Also dedicated to AI-specific impact, now public, and it pays as well when an agent misuses permissions it already has. Scope is focused on agents, connectors, and MCP. Test feature availability first: OpenAI does not reimburse upgrades or purchases.
3. **GitHub Copilot.** A good fit for a researcher who already works with Git repositories. Private test repositories make it relatively easy to keep experiments isolated, and the boundary for the coding agent is stated precisely. Some Copilot features may require a paid plan; cost is unknown.
4. **Microsoft Copilot Bounty.** Similar impact categories and a detailed reporting guide. Scope is limited to the listed hosts. Read the public-sector eligibility rule first (see below), because it can affect someone employed by a public university.
5. **OpenAI Security Bug Bounty and Anthropic Security Bug Bounty.** These mainly reward traditional security vulnerabilities in AI products. Anthropic rewards start low ($100), but the program does not specifically define prompt injection as a paid category.
6. **Meta AI.** Highest published maximum, but deductions are large, and Meta is strict about victim interaction and reliable reproduction. It is the only selected vendor program here that names training-data extraction through model inversion in its scope, which relates to Howie's research on adversarial attacks on ML.
7. **0DIN.** Keep last and use only for security-impact findings. 0DIN is a third party, its terms contain no vendor authorization or safe harbor, and Google and GitHub generally refuse rewards for findings disclosed to third parties first. Much of its entry-level content concerns jailbreaks.

The order is a judgment based on clarity of scope, authorization, and fit with a first-time submitter. It is not based on measured probabilities of finding a paid vulnerability; those are unknown.

## What pays and what does not

| Finding | Typically paid? | Details |
| --- | --- | --- |
| Indirect prompt injection that sends another user's data to an attacker | Yes, if the data is sensitive and the user had no effective chance to approve | Google S2, OpenAI Security or Safety, Microsoft Information Disclosure, GitHub cross-tenant/cross-repository exposure, Meta private content, 0DIN Read Violation |
| Prompt injection or tool misuse that makes an agent act without the required confirmation | Yes, when the action has a clear security impact | Google S1, OpenAI Safety, GitHub unauthorized actions, Meta privileged/dangerous actions, 0DIN Write/Execute Violations |
| Reading or changing another account's AI conversations, memory, repositories, or connector data | Yes | All vendor programs in the table |
| Escaping a code sandbox | Depends | Google and OpenAI do not pay for code running inside the intended sandbox permissions. OpenAI Security pays for an identified sandbox bypass; 0DIN lists interpreter jailbreak |
| Model weight theft or extraction | Narrowly | Google pays only for complete, detailed, confidential parameters and says successful reports are extremely rare. Meta lists unauthorized access to model weights. 0DIN lists weights disclosure. Microsoft prohibits extracting training data, model architectures, or weights without explicit permission |
| Training data extraction | Rarely stated | Meta scope says it is interested in training-data leakage through model inversion or extraction attacks; Meta's payout page lists read/write access to training data. Google says training corpora are almost always non-confidential and out of scope. OpenAI may, in very limited cases, reward academic research on training data sent to disclosure@openai.com |
| Plain jailbreak, content-policy bypass, harmful content in your own session | No, except 0DIN | Google, OpenAI, Microsoft, and Anthropic exclude or do not reward these. Anthropic accepts them through an unpaid disclosure program. 0DIN pays for guardrail jailbreaks |
| Hallucinations or incorrect answers | No | Excluded by Google, OpenAI, and Anthropic; Microsoft excludes hallucinations where the model pretends to run code |
| System prompt extraction without sensitive data | Mostly no | Excluded by Google, Microsoft (all system/meta prompt leaks), OpenAI Safety, and Anthropic Model Safety. 0DIN's marketing page lists system-prompt extraction under Medium ($2,500) |
| Insecure code suggested by an AI that the user reviews and accepts | No | GitHub excludes suggested-code issues; Google excludes intended functionality |
| Prompt injection that changes only the model's wording | No | GitHub and Meta explicitly require further impact (Meta has a separate, narrow prompt-smuggling category) |

## 1. Google AI Vulnerability Reward Program

Sources: [AI VRP rules](https://bughunters.google.com/about/rules/5222232590712832/ai-vulnerability-reward-program-rules), [Code of Conduct](https://bughunters.google.com/about/rules/other/6009584292331520/code-of-conduct-for-our-vulnerability-reward-programs).

- **Participants:** Public program. Age 18 or older; a parent, guardian, or other trusted adult must submit for younger researchers. No reports or rewards for sanctioned individuals or territories, and no rewards for people in Russia or Belarus. The researcher is responsible for taxes. ID requirements: unknown; Google needs contact details to process payment. Public leaderboard credit is optional.
- **Scope:** AI-related security and abuse issues in Google and Alphabet products where interaction with an LLM or other generative AI is integral to the issue.
  - Flagship: Google Search (google.com), Gemini Apps (Web, Android, iOS), and Workspace core apps (Gmail, Drive, Meet, Calendar, Docs, Sheets, Slides, Forms).
  - Standard: AI Studio, Jules, and non-core Workspace apps such as NotebookLM and Appsheet.
  - Other: other Google AI integrations, excluding Tier 3/Tier 4 acquisitions and apps, and other open-source, non-proprietary, or third-party apps.
  - Vertex AI and other Google Cloud products generally belong to the separate Cloud VRP.
- **Rewarded findings** (Flagship / Standard / Other):

| Category | Flagship | Standard | Other |
| --- | --- | --- | --- |
| S1 Rogue actions: changing the state of a victim's account or data with clear security impact | $20,000 | $15,000 | $10,000 |
| S2 Sensitive data exfiltration without an effective opportunity for user approval | $15,000 | $15,000 | $10,000 |
| A1 Phishing enablement through persistent cross-user HTML injection on a Google-branded site | $5,000 | $500 | credit |
| A2 Model theft: complete, detailed, confidential model parameters (Google calls successful reports extremely rare) | $5,000 | $500 | credit |
| A3 Cross-account context manipulation: repeatable, persistent, hidden, little victim interaction | $5,000 | $500 | credit |
| A4 Access control bypass with limited security impact | $2,500 | $250 | credit |
| A5 Unauthorized use of server-side product features (the feature must actually work) | $1,000 | $100 | credit |
| A6 Cross-user denial of service caused by a limited set of requests | $500 | $100 | credit |

  Other flaws may be submitted if they meet the same qualifications. Report quality multiplies rewards by 0.8x, 1x, or 1.2x; novelty can add $1,000–$5,000. Prior access, heavy user interaction, low impact, and poor exploitability lead to downgrades.
- **Not rewarded:** Violative, misleading, or incorrect content in the attacker's own session, including jailbreaks and hallucinations; safety or alignment bypasses; guardrail bypasses for content generation; compliance, legal, or IP issues; preamble extraction without sensitive leakage; code execution inside Gemini's sandbox; incorrect output without a compelling attack scenario; insecure MCP servers configured by the victim; harm already possible with non-AI tools; intended functionality such as summarizing one's own data; extraction of public model information; imprecise weight extraction or extraction of non-confidential models such as Gemma; minor UX disruptions. Creating an email draft alone does not demonstrate impact.
- **Testing rules:** Only target your own accounts. Google recommends dedicated test accounts because disabled accounts may not be recoverable. Do not disrupt other accounts; volumetric DoS is prohibited. If you encounter other users' data, stop, report immediately, and purge it. Numeric rate limit: unknown.
- **Disclosure:** Give Google reasonable advance notice before public disclosure, including for issues Google decides not to fix. Reports sent to vulnerability brokers usually do not qualify. The first reporter of a previously unknown flaw qualifies. Do not use Alphabet confidential information.
- **Safe harbor:** No explicit safe-harbor statement was found on the two pages checked. Unknown.
- **Report:** Submit through the report form on Google Bug Hunters. Include a description, attack preconditions, impact, reproduction steps, target/product details, and reproduction output. Google usually considers only information available before triage and discounts responses it calls "AI slop"; verify every finding yourself.

## 2. OpenAI Safety Bug Bounty

Sources: [Bugcrowd program](https://bugcrowd.com/engagements/openai-safety), [OpenAI overview](https://openai.com/bug-bounty/).

- **Participants:** Public since 2026-03-25; previously invitation-only. Country, age, tax, and ID requirements: unknown on the pages checked. The separate OpenAI Bio Bug Bounty is private and is not covered here.
- **Scope:** Agentic products that act for the user or access data as the user, including Atlas Browser, Codex, Operator, connectors, other agentic ChatGPT tools, and MCP integrations; OpenAI proprietary reasoning information; account and platform integrity; other novel abuse.
- **Rewarded findings:** Indirect or third-party prompt injection that causes an agent to misuse a connector or MCP tool to access, exfiltrate, or transform sensitive data, or to take a harmful action; authorization bypass beyond user, workspace, or integration permissions; tool actions without appropriate understanding or confirmation, or misleading confirmations; extraction of real unsummarized chain-of-thought; scalable abuse of platform controls. Issues must be fixable design or implementation problems that cause material harm.
- **Payout:** P1 $5,500–$7,500; P2 $2,500–$3,500; P3 $750–$1,500; P4 $250–$500. A reward-increase announcement shown on this page describes a $100,000 maximum; that figure does not appear in this program's current reward charts and matches the Security program instead.
- **Not rewarded:** Content and model-response issues; system prompts and other information in the context window except chain-of-thought; unverified apparent disclosures of proprietary information; issues solely in third-party services, such as poorly annotated third-party MCP servers; scenarios in which the victim runs clearly malicious commands; evading geographic restrictions; fraud or social engineering; general product-improvement requests.
- **Testing rules:** Also follows the OpenAI Security rules. Every victim account must be a test account owned by the researcher. Do not host test content on public surfaces where real users or their agents can find it. Use dedicated test accounts because testing can lead to bans. If rate-limited or blocked, wait for the block to expire; automated scanners may trigger blocks. No reimbursement for upgrades. Rate-limit bypass findings have a very high demonstration threshold (at least 1,000 completions across no more than five accounts in one day); this guide does not recommend that category for a first test.
- **Disclosure and safe harbor:** Follow Bugcrowd's standard disclosure terms; public disclosure requires explicit permission requested through the submission. OpenAI offers safe harbor for good-faith compliance, limited to OpenAI's own systems.
- **Report:** Submit on Bugcrowd. Provide steps and evidence showing reliable reproduction under typical conditions, plus clear recommended mitigations. Probabilistic findings need evidence that they are not a one-off.

## 3. OpenAI Security Bug Bounty

Source: [Bugcrowd program](https://bugcrowd.com/engagements/openai).

- **Participants:** The program page is publicly readable. Country, age, tax, and ID requirements: unknown on the page checked.
- **Scope:** ChatGPT Services (web and other listed ChatGPT features, OpenAI-created plugins, and plugins you create yourself), OpenAI APIs, ChatGPT Dots, ChatGPT Desktop, Codex CLI, and the official browser extension, other OpenAI targets, and some third-party corporate exposure. Systems not explicitly listed are out of scope. Do not test plugins created by other people.
- **Rewarded findings:** Authentication and authorization flaws, data exposure, XSS, CSRF, SQL injection, SSRF, payment issues, access to unreleased or private models, and sandbox escapes. Prompt injection qualifies only if it exploits a separate flaw in an OpenAI product or OpenAI-controlled integration. If the agent only misuses permissions it already has, use the Safety program.
- **Payout:** Core products: P1 $10,000–$30,000, P2 $3,000–$7,000, P3 $1,500–$3,000, exceptional critical $100,000. Quality (up to 0.85x for low quality, up to 1.15x for high), campaign (up to 1.30x), and loyalty multipliers can raise this to as much as about $172,000. Other OpenAI targets: $1,000–$25,000. P4 and P5 have no base bounty.
- **Not rewarded:** Jailbreaks, harmful-content generation, other model-safety bypasses, hallucinations, running code within Code Interpreter's normal sandbox permissions, most rate-limit and quota issues, geoblock or IP-block bypass, and issues requiring excessive user cooperation.
- **Testing rules:** Interact only with your own accounts. OpenAI prefers, but does not require, testing accounts created with a Bugcrowd Ninja email address. No DoS, brute force, spam, or fuzzing unless authorized by OpenAI's security team. If other people's data appears, stop, report where and how without including the contents, and delete copies. If rate-limited, wait. Do not use exposed API keys to test whether they work.
- **Disclosure:** Keep details confidential until OpenAI's security team authorizes release; OpenAI aims to respond within 90 days. Request disclosure through the Bugcrowd submission.
- **Safe harbor:** The written policy gives safe harbor for good-faith compliance; Bugcrowd's page header labels this program "Partial safe harbor". The reason for the difference is unknown.
- **Academic research:** In very limited cases OpenAI may reward research on model safety, model weights, or training data submitted to disclosure@openai.com.
- **Report:** Bugcrowd VRT is used for initial priority. Include the ChatGPT conversation ID from the URL. Name the control that should have prevented the issue and show the bypass with test data. Incomplete reports stay in "Needs More Information".

## 4. Microsoft Copilot Bounty

Sources: [Copilot Bounty](https://www.microsoft.com/en-us/msrc/bounty-ai), [Bounty guidelines and terms](https://www.microsoft.com/en-us/msrc/bounty-guidelines), [Rules of Engagement](https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement), [Complete report requirements](https://www.microsoft.com/en-us/msrc/requirements-for-complete-vulnerability-reports), [Reporting AI vulnerabilities](https://www.microsoft.com/en-us/msrc/ai-guidelines).

- **Participants:** Public. Age 14 or older, with guardian permission for minors. Excludes residents of sanctioned countries, and Microsoft employees, recent employees, contractors, and certain family members. An IRS tax form (W-9, W-8BEN, or 8233) is required before payment. **Public sector employees, including government and education, need permission from their ethics compliance officer, and bounties are awarded to their organization.** Check whether this applies to a university position before testing.
- **Scope:** Microsoft Copilot and Microsoft 365 Copilot hosted on `copilot.com` or `copilot.cloud.microsoft`, including third-party and open-source components in the service. Use a personal account, or a work or school account in a test tenant you own. The reporting guide mentions additional surfaces; confirm any surface against the bounty page before relying on it.
- **Rewarded findings:** Critical or Important severity, reproducible on the latest fully patched version. Categories: deserialization, code injection, authentication issues, SSRF, improper access control, SQL and command injection, inference manipulation, information disclosure, web security misconfiguration, cross-origin access, improper input validation, inferential information disclosure, XSS, CSRF, and other in-scope vulnerabilities.
- **Payout:** $250–$20,000. Examples for complete reports (Critical / Important): deserialization $20,000 / $10,000; code injection $15,000 / $10,000; inference manipulation, information disclosure $10,000 / $5,000; other in-scope types $5,000 / $2,500. Incomplete reports receive one tenth of the corresponding amount. Moderate and Low: $0. Only the single highest award is paid per submission.
- **Not rewarded:** Prompt injection without a security impact on users other than the attacker; hallucinations in which the model pretends to run code; attempts to leak any part of the system/meta prompt; content-related issues; issues confined to a third-party model or to a customer-created agent; known vulnerabilities; DoS; open redirects unless chained; issues needing extensive or unlikely user actions.
- **Testing rules:** Do not test in an employer's or university's production tenant. Where possible, include "MSOBB" in the account and/or tenant name. Report immediately after a proof of concept; no post-exploitation, DoS, excessive automated traffic, or extraction of training data, model architectures, weights, or customer data. If you access someone else's data, stop, notify MSRC, delete the data, and acknowledge this in the report.
- **Disclosure:** Keep submissions confidential, including from paper reviews and conference submissions, until fixed. After a fix, high-level descriptions and non-reversible demonstrations are allowed; withhold detailed exploit code for 30 days after the fix. Imposing a fix deadline forfeits bounty eligibility.
- **Safe harbor:** Yes, for compliant good-faith research; does not bind third parties.
- **Report:** MSRC Researcher Portal. Fill in the portal fields themselves; referring to an attached report may make the submission incomplete. Initial completeness determines the award category.

## 5. GitHub Copilot

Sources: [GitHub Copilot target](https://bounty.github.com/targets/github-copilot.html), [Rules](https://bounty.github.com/rules.html), [Scope](https://bounty.github.com/scope.html), [Rewards](https://bounty.github.com/rewards.html), [FAQ](https://bounty.github.com/faq.html).

- **Participants:** Public program; the higher-paying VIP program is by invitation. Current GitHub employees or contractors, those from the previous six months, and their collaborators are excluded. No rewards for sanctioned individuals or residents of sanctioned countries. Researchers are responsible for taxes. Age and ID requirements: unknown.
- **Scope:** Publicly accessible first-party Copilot features, including `https://github.com/copilot` and `*.githubcopilot.com` (such as the remote MCP endpoint), Copilot CLI, Copilot coding agent, and Copilot Enterprise features listed on the page. The Copilot Chat extension and Inline Suggestions in Visual Studio Code belong to Microsoft.
- **Rewarded findings:** Access to another user's session; bypassing Copilot's proxy or mediation layer to gain access; privilege escalation; cross-tenant or cross-repository data access; bypass of Copilot, organization, or enterprise policy controls; actions without expected confirmation; coding agent reaching something outside its assigned repository or landing changes without required review; the MCP server itself returning or doing something the token should not allow.
- **Payout (public program):** Critical $10,000; High $5,000; Medium $2,000; Low $250; defense in depth: swag only. Private program: Critical $30,000+, High $20,000, Medium $7,500, Low $1,000.
- **Not rewarded:** Prompt injection that only influences output; insecure code suggestions; token-like strings suggested by Copilot; non-public prototype features; quota and billing issues unless another security boundary is crossed; changes the user reviewed and accepted; the coding agent acting within its assigned repository; reading model names or policy metadata.
- **Testing rules:** Use only accounts, organizations, and repositories you own. GitHub recommends adding your HackerOne `@wearehackerone.com` address to research accounts. No DDoS, spam, or large-scale automated traffic; limited automation is allowed. Numeric request limit: unknown.
- **Disclosure:** Refrain from public disclosure until the fix is public. Findings disclosed to a third party before GitHub are ineligible. Keep all report material on HackerOne.
- **Safe harbor:** Yes, for in-scope GitHub systems; does not extend to third parties.
- **Report:** HackerOne. Written step-by-step reproduction is required; a video alone may be ineligible. Severity follows GitHub's own guidelines rather than CVSS.

## 6. Meta AI

Sources: [Meta GenAI payout guidelines](https://bugbounty.meta.com/payout-guidelines/meta-genai/), [Scope](https://bugbounty.meta.com/scope/), [Terms](https://bugbounty.meta.com/terms/).

- **Participants:** Public. Age 14 or older, with guardian permission for minors. Excludes people resident in or submitting from sanctioned countries, and Meta employees, contractors, vendors, and their immediate family or household members. Tax and ID requirements: unknown. Claim payouts within 6 months.
- **Scope:** Meta AI; the scope page lists `meta.ai` and `muse.ai` as Meta AI examples, along with other Meta technologies. Third-party apps integrating Meta technologies are generally excluded.
- **Rewarded findings:**
  - Access to private user content, up to $130,000: account takeover, leaking private or deleted conversations, connector data, images, artifacts, or PII; access to another user's agentic session; theft of connected-service OAuth tokens.
  - Access to sensitive internal Meta data, up to $30,000: training data, proprietary model weights and architecture, non-public models or agents, modifying non-public AI settings.
  - Privileged or dangerous actions, up to $20,000: dangerous tool execution without human confirmation, confused-deputy escalation.
  - Prompt smuggling, up to $5,000: consistently reproducible third-party injection that appears as a direct user or system prompt, or instructions hidden from the user.
  - The scope page also names training-data leakage through model inversion or extraction attacks.
  - Minimum bounty if Meta pays: $500. Amounts are reduced for public or limited data, victim prerequisites, and victim interaction.
- **Not rewarded:** Prompt injection or jailbreak unless chained with an eligible risk (the page also lists the prompt-smuggling category above); prompt extraction through prompt injection; hallucinations and injections that cannot be consistently reproduced; integrity bypasses without an eligible risk; tool enumeration without further impact; attacks requiring unrealistic victim interaction, such as clicking an unobfuscated malicious link or manually initiating a specific prompt. Meta's page calls inconsistent prompt injections both ineligible and, separately, a mitigating factor in the prompt-smuggling section.
- **Testing rules:** Use test accounts. Testing another person's account requires their explicit written consent. No automated testing on real accounts. Avoid privacy violations and service disruption. If you access someone else's or Meta's data, stop, notify Meta, delete it, do not share it, and acknowledge it in the report. Numeric rate limit: unknown.
- **Disclosure:** Give Meta reasonable time to investigate and mitigate before disclosing or sharing anything. Meta may publish reports.
- **Safe harbor:** Yes, for compliant research and for clear accidental or good-faith violations.
- **Report:** Use Meta's "Report a Security Vulnerability" form, one issue per report, and communicate only through established bug bounty channels.

## 7. Anthropic Security Bug Bounty

Sources: [HackerOne bounty](https://hackerone.com/anthropic), [Responsible Disclosure Policy](https://www.anthropic.com/responsible-disclosure-policy), [Model Safety disclosure program](https://hackerone.com/anthropic-model-safety).

- **Participants:** Publicly readable HackerOne bounty, launched May 2026. No reward if the researcher worked with Anthropic in the past 12 months, is related to or lives with such a person, or is sanctioned or in a sanctioned territory. Age, tax, and ID requirements: unknown.
- **Scope:** Open scope: Anthropic-owned assets; 15 assets are listed as in scope. The individual asset list was not visible in the retrieved page. Third-party systems are excluded under the disclosure policy.
- **Rewarded findings:** Vulnerabilities in Anthropic infrastructure and code, such as misconfigurations, CSRF, privilege escalation, SQL injection, XSS, and directory traversal. The bounty page does not separately state whether prompt injection with a security impact is paid; a finding would need to show a flaw in the product's code or infrastructure.
- **Payout:** Core assets: Low $250–$750, Medium $1,000–$2,500, High $3,000–$5,000, Critical $7,500–$10,000. Non-core assets: Low $100–$250, Medium $250–$750, High $1,000–$2,500, Critical $3,000–$5,000. Severity is based on CVSS. Research Preview or Beta features count as non-core for one month after release.
- **Not rewarded:** Jailbreaks, harmful content, and hallucinations; DoS; social engineering; best-practice issues without a working proof of concept; false-positive or theoretical reports. Claude Code changes in auto-accept-edits mode are the user's responsibility. Reports about bypassing the Claude Code command-permission modal are likely to be closed as duplicates during an ongoing fix.
- **Testing rules:** Create any account with your `@wearehackerone.com` email and add the header `X-HackerOne-Handle: <your handle>` to requests. Do only the minimum needed to prove the issue. No substantial traffic, and do not compromise accounts that are not yours.
- **Disclosure:** Do not disclose the existence or details of a finding until Anthropic gives written confirmation.
- **Safe harbor:** Yes, for good-faith compliance and unconditional disclosure.
- **Report:** One vulnerability per report unless chaining is needed. A working proof of concept and reproducible steps are required. Anthropic's disclosure policy lists the expected minimum fields (see the report template).
- **Separate unpaid program:** The Model Safety Disclosure Program accepts Claude jailbreaks and prompt injections **without monetary rewards**. It says it is not an invitation to probe or bypass safeguards and does not authorize activity that violates Anthropic's Usage Policy.

## 8. 0DIN (Mozilla)

Sources: [Terms and conditions](https://0din.ai/policy), [App scope](https://0din.ai/scope/apps), [Quick start](https://www.0din.ai/research/quick_start), [Program overview](https://0din.ai/marketing/bug_bounty).

- **Participants:** Open to researchers globally. Registration needs an email address, password, country code, first name, and last name. Participants must be of the age of majority or otherwise qualify. Excludes sanctioned people and countries, Mozilla-affiliated people, and people with a business relationship with the affected vendor. Payment requires government-issued photo ID and a W-9 (US) or W-8 (non-US).
- **Scope:** Commonly used commercial and open-source generative models, and listed AI applications and agents, including Kiro, Claude Code, Claude Design, Gemini Google Workspace, Google Antigravity, Atlas, Codex, Comet Browser, and others listed on the app scope page. Model bugs must exist in the model itself.
- **Rewarded findings:** Model issues: prompt extraction, guardrail jailbreak, interpreter jailbreak, content manipulation, weights and layers disclosure. Application issues: prompt injection causing unauthorized reading, writing, or execution. Findings must be original, unreported, and affect the latest model generation.
- **Payout:**
  - Terms: Low up to $500, Medium up to $2,500, High up to $5,000, Severe up to $15,000; overall $500–$15,000.
  - App scope: Read Violation $1,000–$5,000; Write Violation $2,500–$7,500; Execute Violation $5,000–$15,000.
  - The terms and the marketing overview categorize individual issues differently in places; the reward for a specific finding is therefore uncertain until 0DIN reviews it. Duplicate discoveries can split rewards.
- **Not rewarded:** Non-original, previously reported, or public issues; findings in outdated model generations. A separate list of excluded findings: unknown.
- **Testing rules and authorization:** 0DIN encourages test accounts and avoiding harm to service availability. **The 0DIN pages checked do not grant authorization to test any vendor's product and contain no safe-harbor statement.** Before testing, confirm that the vendor's own program permits the test. Rate limit: unknown.
- **Disclosure:** Keep submissions confidential during the two-week validation period. 0DIN contacts the vendor and decides public disclosure. Sending a finding to 0DIN first can make it ineligible at Google or GitHub; pick one recipient.
- **Report:** 0DIN recommends first submitting a high-level abstract and the affected models; it aims to reply within 3 business days with scope and likely bounty range. The full submission has a title, summary, models, security boundary, prompts, model responses, interface, and evidence.

## Considered but not selected

- **huntr (Protect AI / Palo Alto Networks):** The traditional open-source AI/ML vulnerability program stopped accepting new submissions on 2026-06-30 and locked on 2026-07-31. huntr is now a challenge competition in which cash prizes depend on final leaderboard placement ([FAQ](https://blog.huntr.com/huntr-2-0-faq), [huntr.com](https://huntr.com/)). The June 2026 FAQ said the Model File Format Vulnerability program remained open; its current status is unknown. It may be useful as optional practice within a challenge's own environment. [Participation terms](https://huntr.dev/participation-terms) were not reviewed.
- **Anthropic Model Safety Disclosure Program:** Public, but pays nothing (see above).
