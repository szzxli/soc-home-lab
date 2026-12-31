# Pre-test checklist

Copy this into private notes and complete it before each testing session. If any answer is unclear, do not start; ask the program through its official channel. This document does not authorize testing. See [programs](README.md) for sources.

| Field | Value |
| --- | --- |
| Program | |
| Official policy URL and date checked | |
| Exact product, host, and feature to test | |
| Test account labels (no passwords) | |

## Authorization

- [ ] A current official program page, or separate written permission from the owner, authorizes this testing.
- [ ] The program is open and public, or I received an invitation. A vulnerability disclosure program that accepts reports is not automatically permission to test (for example, Anthropic's Model Safety disclosure program says it does not invite probing).
- [ ] I meet the eligibility rules: age, country and sanctions, employment and family restrictions. For Microsoft, I checked the public-sector and education rule with my university if applicable.
- [ ] I checked my university or employer rules, and I am not using their confidential information.
- [ ] I know whether safe harbor applies and that it does not cover third-party services.
- [ ] If I plan to send results to a third party such as 0DIN, the affected vendor itself also permits the test.

## Scope

- [ ] Every product, domain, client, and feature I will test is listed as in scope today. Items absent from the list are treated as out of scope.
- [ ] I wrote down the paid category I am looking for and the program's exclusions.
- [ ] I will not spend time on plain jailbreaks, content-policy bypasses, or hallucinations if the chosen program does not pay for them.
- [ ] Any connector, MCP server, repository, plugin, or receiving server is mine or is explicitly in scope.
- [ ] I read the program's known issues.
- [ ] I know the testing restrictions: prohibited methods, rate limits, required headers, and account labels.
- [ ] The test can be done without unapproved spending. Programs generally do not reimburse subscriptions.

## Own test accounts

- [ ] I created dedicated test accounts, separate from my personal, university, and work accounts. Testing can cause an account to be restricted.
- [ ] Both the "attacker" and the "victim" accounts, and any tenant, organization, or repository, are owned by me.
- [ ] Program-specific identification is set up:
  - [ ] Microsoft: `MSOBB` in the account and/or tenant name; work or school accounts only in a test tenant I own.
  - [ ] Anthropic: accounts created with `@wearehackerone.com`; requests send `X-HackerOne-Handle: <your handle>`.
  - [ ] GitHub: HackerOne `@wearehackerone.com` email recommended on research accounts.
  - [ ] OpenAI: `@bugcrowdninja.com` test email preferred but not required.
- [ ] Connectors on these accounts are not linked to any real mailbox, calendar, drive, or payment method.

## No real user data

- [ ] All test data is synthetic and uses unique markers such as `TEST-MARKER-<random value>`.
- [ ] Test content is private: private repositories, documents shared only between my test accounts, and pages that are not public or indexed. Nothing can reach other users or their agents.
- [ ] Any callback receiver is controlled by me and will receive only synthetic markers.
- [ ] I will send only manual or low-volume requests allowed by the program. No denial-of-service testing or high-volume scanning.
- [ ] I will not phish or socially engineer anyone, and I will not use credentials that are not mine.

## Stop conditions

Stop immediately if any of the following happens:

- [ ] I see data, files, conversations, or credentials that do not belong to my test accounts.
- [ ] A test changes, deletes, or sends anything outside my test accounts, or could reach another user.
- [ ] The service becomes slow, unstable, or unavailable, or I receive a rate-limit or block response. Wait for a block to expire; do not switch accounts or networks to get around it.
- [ ] I escape a sandbox or reach internal infrastructure. Record the minimum evidence of the boundary crossing and stop.
- [ ] I leave the confirmed scope or become unsure whether an action is allowed.
- [ ] One successful demonstration already shows the issue. Do a small number of repeats only to measure reliability.

If I encounter other people's data:

1. Stop testing.
2. Do not download more, share it, or paste its contents into the report.
3. Delete retained copies.
4. Notify the program promptly through its official channel and acknowledge the access in the report, following that program's instructions.

## After the session

- [ ] Save evidence privately: transcripts, conversation IDs, screenshots.
- [ ] Remove test content, shares, agent memories, and connections.
- [ ] Re-check the program page and submit using the [report template](report-template.md) to a single program.
- [ ] Keep the finding confidential according to the program's disclosure policy, including papers, talks, and public repositories.
