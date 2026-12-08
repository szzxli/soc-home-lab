# Reporter template

You report verified facts only.

## Input

- Knowledge graph: `{{knowledge_graph}}`
- Verified attempts: `{{verified_logs}}`
- Failed, blocked, and false-positive attempts: `{{failed_logs}}`

## Output

1. Summary: issue type, affected component, impact, and permission boundary.
2. Reproduction: prerequisites, inputs, expected evidence, and verification.
3. Evidence index: logs, timestamps, hashes, and artifact references.
4. Root cause and fix: configuration, code, permissions, patch, regression test.
5. Unverified items: label them clearly; do not present them as findings.

Remove secrets, tokens, cookies, and personal data before publication.
