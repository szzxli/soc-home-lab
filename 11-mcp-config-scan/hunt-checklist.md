# Hunt checklist — MCP server pre-adoption audit

Walk this before wiring any new MCP server (local launcher or remote
endpoint) into a client. Any **BLOCK** item stops adoption until fixed
and re-scanned. Record the verdict, scanner versions, and date.

## 1. Launcher pinning

- [ ] Every `npx` / `uvx` / `pipx` / `bunx` entry names an exact
      version: `name@x.y.z` or `name==x.y.z`. No bare names.
- [ ] No moving tags: `@latest`, `@next`, `@beta`, `==latest` all
      count as unpinned, whatever the scanner said.
- [ ] Read the entry structurally: find `command` and `args` as JSON
      fields. If `args` is written before `command`, note it — some
      text-pattern scanners miss that ordering; re-scan after
      normalizing key order if your scanner is pattern-based.
- [ ] Package name checked character-by-character against the
      publisher's canonical name (typosquat check); publisher and
      repository match the project you intended.
- [ ] Lockfile or hash pinning present where the launcher supports it
      (`--require-hashes`, lockfile in the server repo); record the
      pinned version and hash in the adoption note.

## 2. Install hooks and startup hooks

- [ ] `preinstall` / `install` / `postinstall` / `prepare` scripts
      read in full. Any combination of download tool + remote URL +
      pipe-into-shell is a dropper pattern: BLOCK, do not install.
- [ ] Hooks that call local files: read those files too. A clean hook
      line can still invoke a dirty script.
- [ ] No hook present is the preferred state; a present-but-clean
      hook still gets a human read (WARN, not a pass).
- [ ] Server start-up does not fetch code at runtime (no
      self-update, no remote config that can inject commands).

## 3. Network exposure

- [ ] HTTP/SSE endpoints bind loopback (`127.0.0.1` / `::1`) unless
      remote access is a documented requirement.
- [ ] Wildcard bind (`0.0.0.0` / `::`) only with authentication
      enforced (OAuth 2.1 or bearer token) *and* verified by an
      unauthenticated probe returning 401/403.
- [ ] `auth: false`, missing auth fields, or auth that defaults off
      on a reachable endpoint: BLOCK.
- [ ] TLS on any non-loopback endpoint; no plain-HTTP tool access
      beyond loopback.

## 4. Credentials and environment

- [ ] `env` block contains no literal secrets; credentials come from
      the client's secret store or the OS keychain, referenced by
      name.
- [ ] The server's requested environment variables match its
      documented needs; unexplained credential variables are a
      review item.
- [ ] Filesystem/tool scope is the minimum the task needs (read-only
      where possible, scoped directories, no home-directory blanket).

## 5. Scanner pass (in order)

- [ ] Skill/instruction text scanned (static mode); findings triaged,
      false positives recorded with reasons.
- [ ] MCP config + package manifest scanned with the pinned MCP
      auditor; version and artifact hash recorded. BLOCK stops;
      WARN items each get a named human decision.
- [ ] Reference detector run (`detect/mcp-config-audit.py`); any
      disagreement with the MCP auditor resolved in favor of the
      structural parse and this checklist.
- [ ] Blind-spot sweep done by hand: non-numeric version suffixes,
      args-first ordering, prose-embedded launch commands,
      cross-file credential flows.

## 6. Adoption record

- [ ] Server name, pinned version, source, scan date, scanner
      versions, verdicts, and reviewer written down.
- [ ] Re-scan triggers noted: version bump, config edit, new tool
      surface, or scanner upgrade (scanner upgrades are re-audited
      before use, never floated).
