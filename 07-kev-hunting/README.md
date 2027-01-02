# 07 — kev-hunting

**Problem:** When CISA adds a vulnerability to the KEV catalog, federal agencies get a
hard deadline — but *your* network doesn't patch itself. The gap between "KEV published"
and "patch deployed" is the hunting window, and the public reporting usually contains
enough of the attack chain to hunt on.

**Case:** October 2026 KEV additions, plus the week of 10-12→10-18 additions
(9 new KEV entries). **2026-10-20 additions** (CISA catalog version 2026.10.21,
6 new entries) are covered below — headlined by the **Plex2Shell** RCE chain:

**New this week — full lab built:**
- **CVE-2026-96652 / 96654 / 96655 / 96656 — Plex2Shell** — Plex Media Server
  unauthenticated RCE chain (CVSS 4.3 / 6.5 / 4.3 / 7.2, CWE-918/84/918/73).
  Four stages, each handing the next its missing credential: (1) 96652 SSRF
  in `/player/timeline` — the endpoint checks only that an `X-Plex-Token`
  value is *present*, not valid, so any string works, effectively
  unauthenticated; (2) 96654 crafted `/searchOne` value forces loopback calls
  to internal plugin endpoints, exfiltrating the owner's admin token; (3)
  96655 second SSRF in `/video/:/transcode/universal` fetches a remote URI
  with the stolen token; (4) 96656 writes a shared object into the Plex
  `Codecs` directory via transcoder prefs → loaded without signature checks.
  Affected: builds before **1.43.3.10861** (fixed in that build; Plex warned
  2026-09-01, published CVEs 2026-10-19, public PoC 2026-10-16).
  BoredHackerBlog honeypot: in-the-wild from 2026-10-17 — three attack IPs
  (shown here as documentation-range stand-ins `203.0.113.101` /
  `203.0.113.102` / `203.0.113.103` for the publicly reported indicators),
  payloads from a fourth (stand-in `198.51.100.116`, XMRig), `myawesomeproxy` residential-proxy stage,
  `proxystream.st` outbound, process names `myawesomeproxy` /
  `mylovelyminer` / `x12345`. Plex's compromise signs: unfamiliar
  `.so`/`.dll` in `Codecs`, high CPU with nothing playing — if in doubt,
  **rebuild from clean install**, patch alone doesn't remove a planted codec.
  KEV: added **2026-10-20** (all four); federal due: **2026-10-23** (96654,
  96656) / **2026-11-03** (96652, 96655). Companion:
  [cve-2026-96652-plex2shell-rce-chain.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-96652-plex2shell-rce-chain.md)
  + `cve-2026-96652-plex2shell-detect.py` (validated TP=1 FP=0 on synthetic log)
  + `hunt-checklist-cve-2026-96652.md` + `samples/plex2shell-access.log`.
  Lab env: free — official `plexinc/pms-docker` image (isolated network, keep
  32400 off the internet).**
- **CVE-2026-85097** — Bricksforge (Bricks Builder add-on) unauthenticated RCE
  (CVSS 10.0/9.8, CWE-434). Polyglot GIF+PHP upload → crafted
  `temporaryFileUploads[].url` ending in `.php` → code execution. Patchstack:
  exploited in the wild since 2026-10-07; ~6,000 sites exposed; fixed in
  3.1.8.10 — **patch does not remove existing shells**. Not in CISA KEV.
  Companion: [cve-2026-85097-bricksforge-rce.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-85097-bricksforge-rce.md)
  + `cve-2026-85097-detect.py` (validated TP=1 FP=0 on synthetic log)
  + `samples/bricksforge-access.log`.
- **CVE-2026-104935** — Ivanti Connect Secure welcome.cgi auth bypass by
  X-DSCGI-PATH spoofing (CVSS 8.6, CWE-290) → unauthenticated RCE. UTA0576
  exploited it in the wild from 2026-10-03; bypass/RCE patched 2026-10-13 but
  the chained dsinvoked/DSCache **privesc is still unpatched** (2026-10-19).
  In-memory execution + log wiping → detection pivots to anomalous
  X-DSCGI-PATH values (needs header-enriched logging) + memory forensics.
  **In CISA KEV** (added 2026-10-13, federal due 2026-10-16).
  Companion: [cve-2026-104935-ivanti-connect-secure.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-104935-ivanti-connect-secure.md)
  + `cve-2026-104935-detect.py` (validated TP=1 FP=0 on synthetic log)
  + `hunt-checklist-cve-2026-104935.md` + `samples/ivanti-welcome-cgi.log`.
- **CVE-2026-110936** — Siemens Software Center DLL sideloading
  (CVSS v4 8.4, CWE-427). ClickFix lure → victim pastes a command →
  `msiexec.exe` runs `AllMyBasic.msi` → genuine, validly signed
  `SiemensSoftwareCenter.exe` (v3.5.8.7) executes from a user-writable
  folder and loads an attacker `archive.dll` from beside it — code runs
  under the trusted signed process (loader/RAT delivery). Exploited in
  the wild Oct 2026 (Romulus ClickFix platform); fixed in 4.0.9.8.
  **The exe is unmodified and properly signed, so detection is
  behavioral (path + parent + DLL provenance), never signature-based.**
  **Now in CISA KEV** (added 2026-10-20, federal due 2026-11-03). Companion:
  [cve-2026-110936-siemens-dll-sideloading.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-110936-siemens-dll-sideloading.md)
  + `cve-2026-110936-detect.py` (validated TP=1 FP=0 on synthetic log)
  + `hunt-checklist-cve-2026-110936.md` + `samples/siemens-sideload.log`.
- **CVE-2026-25243** — Redis RESTORE double-free (CVSS 8.8, CWE-415) →
  authenticated RCE. Crafted serialized payload corrupts the heap into an
  arbitrary read/write; final stage re-enables DEBUG in memory and abuses
  `DEBUG CRASH-AND-RECOVER` to run a shell command. Honeypots recorded the
  first in-the-wild attempts 2026-10-16/17 — scripted, timed, each run
  ending in a keyspace wipe (data + traces destroyed together). Needs auth
  + RESTORE permission, so detection is command-audit pattern analysis:
  non-allowlisted RESTORE, RESTORE bursts, any DEBUG, flush-after-RESTORE.
  Fixed in 6.2.22 / 7.2.14 / 7.4.9 / 8.2.6 / 8.4.3 / 8.6.3. Not in CISA KEV.
  Companion: [cve-2026-25243-redis-restore.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-25243-redis-restore.md)
  + `cve-2026-25243-detect.py` (validated TP=1 FP=0 on synthetic log)
  + `hunt-checklist-cve-2026-25243.md` + `samples/redis-restore-audit.log`.
- **Agent tool-execution endpoints without authentication** — one
  pattern, five CVEs published 2026-10-20 (all CVSS 9.8, CWE-306/1188):
  **CVE-2026-77936** Letta ≤ 0.16.8 (`POST /v1/tools/run`; shipped
  compose never enables `LETTA_SERVER_SECURE`, so every API route is
  unauthenticated) · **CVE-2026-75128** Langchain-Chatchat ≤ 0.3.1.3
  (`POST /tools/call` invokes the always-registered shell tool, no
  auth) · **CVE-2026-77932** DB-GPT ≤ 0.8.2 (`/api/v1/chat/react-agent`
  mock auth grants every caller admin; unsandboxed code/shell
  interpreter tools) · **CVE-2026-109442** piflow 2.0.0–2.0.1
  (`POST /chat`, `/chat/stream` unauthenticated → `exec_shell` via
  subprocess) · **CVE-2026-109437** Cognition < 0.13.0 (no auth on the
  REST/SSE API + sandbox defaults to local shell execution; fixed in
  0.13.0). The flaw is an absent control, not a malformed input — the
  exploiting request is the product's own API call with no credentials,
  so detection needs enriched proxy logs (credential presence + body
  excerpt) and keys on endpoint + no-auth + payload markers. None in
  CISA KEV yet. Companion:
  [agent-tool-unauth-rce.md](https://github.com/szzxli/soc-skills/blob/main/labs/agent-tool-unauth-rce.md)
  + `agent-tool-unauth-rce-detect.py` (validated TP=1 FP=0 on
  synthetic log) + `hunt-checklist-agent-tool-unauth-rce.md`
  + `samples/agent-tool-unauth-rce-access.log`.
- **M365 app-identity persistence (ConnectWise Cloud Backup incident,
  Oct 2026)** — pattern lab, no CVE: a SaaS backup application's M365
  API secret was stolen and used to enter customer tenants. In one
  tenant a second application (**ConnectWise Cloud Management - MS
  Teams**) **granted itself Global Administrator**, then **added new
  credentials to two other applications** — persistence that
  **survives disabling the abused apps**, so the fix is a census of
  every credential on every application, not a patch. ConnectWise
  suspended Cloud Backup, SaaS Security, and Cloud Management
  (2026-10-15 discovery). Detection is audit-log actor analysis:
  privileged role granted to a service principal, credentials added
  to a service principal, changes performed *by* an application,
  cross-application bursts, app sign-ins from new IPs. Not in CISA
  KEV (no CVE exists). Companion:
  [m365-app-identity-persistence.md](https://github.com/szzxli/soc-skills/blob/main/labs/m365-app-identity-persistence.md)
  + `m365-app-identity-persistence-detect.py` (validated TP=1 FP=0
  on synthetic log) + `hunt-checklist-m365-app-identity-persistence.md`
  + `samples/m365-app-identity-audit.log`.
- **CVE-2024-10441** — Synology DSM system plugin daemon RCE (CVSS 9.8,
  CWE-116). Improper encoding/escaping in the plugin daemon lets a remote
  attacker execute arbitrary code; reported from PWN2OWN 2024
  (ZDI-CAN-25403). Fixed in DSM 7.2.2-72806-1 / 7.2.1-69057-6 /
  7.2-64570-4 / 7.1.1-42962-7 / 6.2.4-25556-8 and BSM 1.1-65374.
  **In CISA KEV** (added **2026-11-18**, federal due **2026-11-21**,
  forensic triage Yes, known ransomware campaign use: Known). There is
  **no public request signature** — the vendor advisory and NVD describe
  the trigger as "unspecified vectors" — so detection pivots to audit-log
  behaviour: unauthenticated plugin-daemon API calls, unexpected daemon
  restarts, the daemon spawning a shell, unauthenticated persistence.
  Companion:
  [cve-2024-10441-synology-dsm-rce.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2024-10441-synology-dsm-rce.md)
  + `cve-2024-10441-synology-dsm-detect.py` (validated TP=4 FP=0 on
  synthetic log) + `hunt-checklist-cve-2024-10441.md`
  + `samples/synology-dsm.log`.
- **CVE-2026-80325 / CVE-2026-80326 — PingIDM** — identity-server
  permission flaws (CWE-732 / CWE-281): an authenticated user can use
  policy object validation to execute arbitrary scripts on the IDM server,
  and a lower-privileged user can bypass field-level access controls
  through managed object copying. Fixed in **8.1.2 / 8.0.3 / 7.5.4** plus
  the configuration update in Ping advisory SECADV202607 — upgrading an
  existing deployment without the configuration update is not the full
  fix. Catalog history: listed **2026-12-04** (federal due
  **2026-12-07**, forensic triage Yes), **removed in catalog
  2026.12.18** with no removal reason published — the flaws and
  the fix are unchanged, so the pack and detector stay. Detection
  is audit-log behaviour: low-privileged
  policy validation ending in script execution, restricted-field copies,
  self privilege grants, IDM shell children. Companion in this repo:
  `detect/pingidm-detect.py` (validated TP=6 hits FP=0 on synthetic log)
  + `hunt-checklist-cve-2026-80325.md` + `samples/pingidm-audit.log`.
- **CVE-2026-131530 — Cisco Secure Email Gateway** — Anti-Spam engine
  code injection (CWE-95) via a crafted email. Cisco publishes no header
  name. The customer indicator is three `System Security` sentences in
  `system_logs` (compromise found, scan did not complete, or no indicator).
  Anti-Spam engine before 3.13.3-118 is vulnerable; 3.13.3-118 and later
  is the fix. **In CISA KEV** (added **2026-12-09**, federal due
  **2026-12-12**, forensic triage Yes). Companion in this repo:
  `detect/cisco-esa-detect.py` + `detect/cisco-esa-compromise.yml`
  + `hunt-checklist-cve-2026-131530.md` + `samples/cisco-esa-system.log`.
- **ARTEX agentic attack framework traffic** — no CVE, no KEV entry: ARTEX
  is a framework, not a vulnerability. Go planner and worker agents with
  a web console (AntiFox is the same code renamed), reported in intrusions
  since August 2026 by Storm-0940, Storm-3358, VAPOR PANDA and criminal
  groups. Detection is four published markers in proxy logs: branded
  user agents (`artex-<role>/1.0`, `antifox-*/1.0`, `norma/0.4`,
  `spa-api-recon`), the `X-ARTX-KEY` header, unsigned `alg: none` JWT
  probes, and connections to the AntiFox recording-proxy port 8788.
  The upstream 572-indicator feed was not imported. Companion:
  [artex-agentic-attacks.md](https://github.com/szzxli/soc-skills/blob/main/labs/artex-agentic-attacks.md)
  + `artex-agentic-detect.py` (validated TP=9 hits FP=0 on synthetic
  log) + `hunt-checklist-artex-agentic-attacks.md`
  + `samples/artex-proxy.log`.

**Hunt packs with an in-repo reference detector ([`detect/`](./detect/), tests in [`tests/`](./tests/)):**
- **CVE-2026-102764** — BeyondTrust Remote Support (RS) authentication bypass
  (CVSS 9.3, CWE-290). The CISA KEV entry, NVD and BeyondTrust advisory BT26-05
  all name **Remote Support** as the affected product (all versions ≤ 26.2.3;
  BT26-05-RS patch). Mandiant/GTIG: suspected PRC-nexus **ARMORY CASTLE**
  (ex-UNC5221) exploited it as a zero-day from **late August 2026**. Chain:
  SAWFLY PHP web shell → root SUID shell → secrets-vault dump → passwordless sudo
  via boot script → BARECLAW SOCKS5-over-WebSocket via HAProxy → Jump Item role
  escalation → log deletion. **In CISA KEV** (added 2026-10-16, federal due
  2026-10-19). Reference detector: `detect/cve-2026-102764-detect.py` +
  `hunt-checklist.md` + `samples/appliance.log` + the exercises below.
- **CVE-2026-21589** — Atlassian `::` path traversal (CVSS 9.3, CWE-552).
  Unauthenticated file read on 8 products (Bitbucket, Confluence, Jira Software,
  Jira Service Management, Bamboo and Crowd Data Center, plus Crucible and
  Fisheye). **In CISA KEV** (added 2026-10-15, federal due 2026-10-18).
  watchTowr: `::` treated as path separator in Java normalization; honeypot hits
  within ~2h of disclosure; actively exploited in the wild (Previdian: 617
  attempts, 68 IPs, 21 countries). Companion: [cve-2026-21589-atlassian-traversal.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-21589-atlassian-traversal.md)
  + `detect/cve-2026-21589-log-detect.py` + `hunt-checklist-cve-2026-21589.md`
  + `samples/confluence-access.log`.
- **CVE-2026-110447** — Nextcloud Collabora Built-in CODE Server (`richdocumentscode`)
  OS command injection → unauthenticated RCE (CVSS 9.2, CWE-78). MITRE CVE text
  confirms in-the-wild exploitation Sept–Oct 2026 (PHP web shells). **In CISA
  KEV** (added 2026-10-23, federal due 2026-10-26). Precondition: bundled CODE server not running. Fix ≥ 26.4.303 or full
  removal — **disabling is not enough**. Companion:
  [cve-2026-110447-nextcloud-collabora-rce.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-110447-nextcloud-collabora-rce.md)
  + `detect/cve-2026-110447-detect.py` + `hunt-checklist-cve-2026-110447.md`
  + `samples/nextcloud-access.log`.

- **CVE-2026-119977** — WordPress Core TOCTOU race during full-package core
  upgrades (CVSS 3.1 8.1 High, CWE-367). Predictable, web-accessible staging
  paths under `wp-content/upgrade/` let an unauthenticated attacker reach the
  staged installer during the upgrade window. Affected: **4.7.0 through 7.1.3**;
  fixed in **7.1.4** plus branch backports (WordPress security release
  2026-10-28, reporter Umut Bayram). **In CISA KEV** (added 2026-11-03,
  federal due 2026-11-06, forensic triage Yes, ransomware use Unknown).
  Public reporting describes active probing / blocked requests; treat as
  attempted exploitation with a KEV listing, not a confirmed-takeover count.
  Detection: hunt `setup-config.php` / staged installer hits under
  `/wp-content/upgrade/` correlated with `wp-admin` upgrade activity; then
  forensic-triage any site that upgraded while unpatched. Companion in this
  repo: `detect/cve-2026-119977-detect.py` +
  `hunt-checklist-cve-2026-119977.md` +
  `samples/wordpress-upgrade-access.log`.
- **CVE-2026-123158** — OpenSSH `sshd` password authentication bypass
  (CISA KEV name: Unexpected Status Code or Return Value; CWE-394).
  NVD (MITRE description): OpenSSH before 10.6p2 on Linux, when musl libc
  is used without PAM. For some account configurations any password between
  256 and 1024 characters succeeds. CVSS 3.1 8.1
  (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`, MITRE, secondary on NVD).
  NVD `vulnStatus` was still `Received` on 2026-11-09, so that score is not
  an NVD-enriched primary score. OpenSSH 10.6p2 (released 2026-11-05) is the
  upstream workaround for Linux systems that use musl with PAM disabled.
  Alpine publishes backport packages on older version strings; match the
  distro package, not only the upstream version. The bypass has no separate
  sshd message. Alpine's hunt is `Accepted password for` an account whose
  password field is `*`. NVD and the Alpine advisory do not state the same
  password-length lower bound (256 characters vs 257 bytes); the log hunt
  does not use length. **In CISA KEV** (added 2026-11-09, federal due
  2026-11-12, forensic triage Yes, ransomware use Unknown). Companion in
  this repo: `detect/cve-2026-123158-detect.py` +
  `hunt-checklist-cve-2026-123158.md` + `samples/openssh-auth.log`.
- **CVE-2026-109618 / CVE-2026-109619 — PHP2Shell** — PHP unauthenticated RCE
  (CVSS 3.1 9.8 / 8.1; CVSS 4.0 9.2 for both, PHP security team; CWE-416 and
  friends). Two memory bugs in PHP itself: 109618, OOM handling leaves
  request memory uninitialized and the shutdown procedure reads it; 109619,
  request-owned global state survives into the next request on the same
  worker. Affects every PHP that serves web requests below **8.2.35 /
  8.3.36 / 8.4.27 / 8.5.12**; mod_php is the highest-risk SAPI (RCE
  confirmed over HTTP, before any application code runs), FPM is susceptible
  too, FrankenPHP likely, LSAPI conditional. The triggering request has no
  distinctive shape, so detection pivots to post-trigger behaviour: a PHP
  worker spawning a shell or a download tool, and new `.php` dropped by a
  web worker. **In CISA KEV** (added 2026-10-26, federal due 2026-10-29,
  forensic triage Yes, ransomware use Unknown). Companion in this repo:
  `detect/php2shell-detect.py` + `detect/php2shell-wazuh-rules.xml` (four
  Wazuh rules, structurally checked only — no Wazuh manager in this lab) +
  `hunt-checklist-php2shell.md` + `samples/php2shell-sysmon.log`.

- **Mitel MISA-2026-0015** — MiCollab / MiVoice Business: fifteen
  flaws, **eight in CISA KEV** (CVE-2026-146868 / 146888 / 146879 /
  146859 / 146857 / 155111 / 155112 / 155117, added 2026-12-18,
  federal due 2026-12-21; Mitel confirms active exploitation),
  **seven not in KEV** (CVE-2026-155121 / 155120 / 155119 / 155114 /
  155116 / 155115 / 155104 — three unauthenticated NuPoint command
  injections at 10.0/10.0/9.8; exploitation not confirmed). Patch:
  MiCollab 10.3 HF1 (10.3.0.105) / MiVB SVI R2.1.0.9-6
  (MISA-2026-0015 v3.0, 2026-12-17), KB000129466 hardening kept.
  Lupovis sensor reporting (2026-12-14): a second crew gets code
  execution through the AWV conference upload (`vcs_conf_schedule`,
  command in the file name; `upload_new_docs` with a `../slides/`
  traversal), then turns the appliance into a path to Active
  Directory. Reference detector: `detect/mitel-awv-upload-detect.py` +
  `hunt-checklist-mitel-misa-2026-0015.md` +
  `samples/mitel-awv-access.log`. The November five-flaw set
  (MISA-2026-0012) is tracked intel-only below; HF1 carries its
  remediations and the same hunts cover its upload surface.

- **CVE-2026-151937** — DrayTek DrayOS DNS response stack overflow
  (CWE-121, CVSS 10.0 VulDB / 9.3 CVSS 4.0). A crafted DNS response
  with source port 53 sent to the WAN interface executes code in the
  DrayOS guest on Vigor2962/2962P, 3910 and 3912/3912S up to
  firmware 4.4.6.3; fixed in 4.4.6.4. Public exploit and root-cause
  analysis since 2026-11-30; **not in KEV**, no in-the-wild
  exploitation reported as of 2026-12-15. Reference detector:
  `detect/cve-2026-151937-detect.py` +
  `hunt-checklist-cve-2026-151937.md` + `samples/draytek-dns.log`.
  Zeek users: `detect/zeek-dns-to-transactions.py` converts
  `dns.log` (+ `conn.log` for sizes) into the detector's format
  (samples: `samples/draytek-zeek-dns.log`,
  `samples/draytek-zeek-conn.log`).

**December 2026 hunt checklists (checklist-only packs):**
- [CVE-2026-140097 — Vite dev-server code execution](hunt-checklist-cve-2026-140097.md)
- [IIS, December 2026 — three flaws, one patch push](hunt-checklist-iis-december-2026.md)
- [CVE-2026-0342 — PAN-OS SAML signature verification](hunt-checklist-cve-2026-0342.md)
- [CVE-2026-136858 — TeamCity build-agent impersonation](hunt-checklist-cve-2026-136858.md)
- [CVE-2026-147577 — FortiAnalyzer / FortiManager auth](hunt-checklist-cve-2026-147577.md)
- [CVE-2026-145693 — Exchange Server OWA cross-site scripting](hunt-checklist-cve-2026-145693.md)
- [CVE-2026-145717 — F5 BIG-IP APM eval injection](hunt-checklist-cve-2026-145717.md)
- [CVE-2026-125690 — TeamViewer client RCE chain](hunt-checklist-cve-2026-125690.md)
- [SAP December 2026 Patch Day — two CVSS 10.0](hunt-checklist-sap-december-2026.md)
- [Incus container-escape cluster](hunt-checklist-incus-container-escape.md)
- [CVE-2026-141170 — Magnolia CMS template injection](hunt-checklist-cve-2026-141170.md)
- [Mailbird Next 4.38.2 installer tampering](hunt-checklist-mailbird-installer-tampering.md)
- [Mitel MISA-2026-0015 — MiCollab / MiVoice Business (HF1 patch; eight CVEs listed 2026-12-18)](hunt-checklist-mitel-misa-2026-0015.md)
- [CVE-2026-151937 — DrayTek DrayOS DNS response overflow](hunt-checklist-cve-2026-151937.md)
- [CVE-2026-123903 — VMware vCenter Server vmdir auth bypass](hunt-checklist-cve-2026-123903.md)
- [CVE-2026-142119 — ONLYOFFICE Workspace ViewState RCE](hunt-checklist-cve-2026-142119.md)
- [CVE-2026-141110 — Citrix NetScaler SVM auth bypass](hunt-checklist-cve-2026-141110.md)
- [Oracle December 2026 CSPU — unauthenticated 9.8 cluster](hunt-checklist-oracle-december-2026.md)
- [Xen December 2026 advisory batch — guest-to-host memory flaws](hunt-checklist-xen-december-2026.md)
- [CVE-2025-29927 — Next.js middleware authorization bypass](hunt-checklist-cve-2025-29927.md)
- [CVE-2026-58072 / CVE-2026-58073 — Veeam Service Provider Console](hunt-checklist-cve-2026-58072.md)
- [CVE-2026-41225 — F5 BIG-IP iControl REST](hunt-checklist-cve-2026-41225.md)
- [CVE-2026-142383 — FortiWeb GUI path traversal](hunt-checklist-cve-2026-142383.md)
- [CVE-2026-131524 + SSL VPN companions — Cisco Secure Firewall ASA and FTD](hunt-checklist-cve-2026-131524.md)
- [CVE-2026-120017 — SAP NetWeaver AS ABAP signature verification](hunt-checklist-cve-2026-120017.md)
- [CVE-2025-54249 — Adobe Experience Manager SSRF](hunt-checklist-cve-2025-54249.md)
- [CVE-2025-46337 — ADOdb PostgreSQL SQL injection](hunt-checklist-cve-2025-46337.md)
- [CVE-2025-4576 / CVE-2025-4388 / CVE-2024-25608 — Liferay Portal and DXP](hunt-checklist-cve-2025-4576.md)
- [CVE-2025-4123 — Grafana open redirect and XSS](hunt-checklist-cve-2025-4123.md)
- [CVE-2024-38474 — Apache HTTP Server mod_rewrite](hunt-checklist-cve-2024-38474.md)
- [CVE-2024-37152 — Argo CD unauthenticated settings](hunt-checklist-cve-2024-37152.md)
- [CVE-2024-3157 — Chromium compositing out-of-bounds write](hunt-checklist-cve-2024-3157.md)
- [CVE-2023-45648 — Apache Tomcat HTTP trailer parsing](hunt-checklist-cve-2023-45648.md)
- [CVE-2022-32793 / CVE-2022-26771 — Apple GPU Drivers and IOSurfaceAccelerator](hunt-checklist-cve-2022-32793.md)
- [CVE-2022-0342 — Zyxel firewall authentication bypass](hunt-checklist-cve-2022-0342.md)
- [CVE-2026-86934 — Claris FileMaker Server XML web publishing](hunt-checklist-cve-2026-86934.md)
- [CVE-2026-151084 — GitLab ExifTool image-upload code execution](hunt-checklist-cve-2026-151084.md)
- [DEUTZ SerDia updater supply-chain attack (no CVE)](hunt-checklist-deutz-serdia-supply-chain.md)
- [CVE-2026-151754 — Barracuda ESG log-file command injection (extends the Barracuda ESG pack)](hunt-checklist-barracuda-esg.md)
- [CVE-2026-154269 — Drupal core JSON:API missing authorization](hunt-checklist-cve-2026-154269.md)
- [CVE-2026-133146 — PingAM self-service registration privilege escalation](hunt-checklist-cve-2026-133146.md)
- [PHP December 2026 security release — five Critical flaws](hunt-checklist-php-december-2026.md)
- [PgBouncer 1.26.2 — ten CVEs: auth bypasses and cross-user SQL](hunt-checklist-pgbouncer-1262.md)
- [CVE-2026-145930 — Linux kTLS "Dirty Wrap" local root](hunt-checklist-cve-2026-145930.md)
- [CVE-2026-152070 / CVE-2026-152079 + HF5/HF6 companions — Acronis Backup cPanel & WHM plugin privilege escalation (9 CVEs)](hunt-checklist-acronis-cpanel-whm.md)
- [CVE-2026-152654 — SonicWall SMA 1000 management API authentication bypass](hunt-checklist-sonicwall-sma1000-152654.md)
- [CVE-2026-138442 — ServiceNow AI Platform sandbox escape (limited exploitation)](hunt-checklist-servicenow-138442.md)
- [VMware VMSA-2026-0012.1 — guest-to-host escapes and vCenter flaws (13 CVEs)](hunt-checklist-vmware-vmsa-2026-0012.md)
- [LXD December 2026 — restricted-project confinement escapes (31 CVEs)](hunt-checklist-lxd-december-2026.md)
- [CVE-2026-143945 — Node.js 26 JSON parser use-after-free](hunt-checklist-nodejs-143945.md)
- [CVE-2026-127227 — Keycloak identity-brokering authentication bypass](hunt-checklist-keycloak-127227.md)
- [Apache Traffic Server December 2026 — smuggling and ACL-bypass Important flaws](hunt-checklist-trafficserver-december-2026.md)
- [Tenable Identity Exposure AD Events Listener command injection — SYSTEM on the PDCe](hunt-checklist-tenable-119314.md)
- [CAPZ AzureClusterIdentity cross-namespace Azure credential access](hunt-checklist-capz-azureclusteridentity.md)
- [ConnectWise R1Soft backup agent authentication bypass](hunt-checklist-r1soft-155756.md)
- [DrayTek Vigor2960 mainfunction.cgi command injection batch](hunt-checklist-draytek-vigor2960.md)
- [Xen Orchestra xoa-updater unauthenticated update to root](hunt-checklist-xen-orchestra-91974.md)
- [Movable Type December 2026 — KEV Data API leak + installer-wizard command injection](hunt-checklist-movable-type-december-2026.md)
- [CVE-2026-128050 — Mirth Connect default credentials exploited for cloud/AI key harvesting](hunt-checklist-mirth-connect-128050.md)
- [Trellix HX zero-day — unauthenticated console takeover trio (CVE-2026-13403)](hunt-checklist-trellix-hx-december-2026.md)
- [Grafana SQL Expressions Viewer-to-RCE race (CVE-2026-142621)](hunt-checklist-grafana-142621.md)
- [Flowise public chatflow MCP token disclosure — decommission/migrate (CVE-2026-158234)](hunt-checklist-flowise-158234.md)
- [UI-TARS MCP servers bind all interfaces without auth — judge the listen address (CVE-2026-81735)](hunt-checklist-ui-tars-81735.md)
- [SGLang unauthenticated DoS — three-condition exposure (CVE-2026-158328)](hunt-checklist-sglang-158328.md)
- [xmlseclibs empty HMAC key — forged signatures pass (CVE-2026-160417)](hunt-checklist-xmlseclibs-160417.md)
- [Apache ActiveMQ unauthenticated RCE via WebSocket connector (CVE-2026-149118)](hunt-checklist-activemq-149118.md)
- [Rocket TE Web unauthenticated WebSocket TCP proxy (CVE-2026-155261)](hunt-checklist-rocket-rte-web-155261.md)
- [PaperCut NG/MF exploited chain — 8 CVEs, fix 26.0.8 / 25.0.15](hunt-checklist-papercut-ng-mf-december-2026.md)
- [HaloPSA Halo2Shell unauthenticated chain to SYSTEM (CVE-2026-160777)](hunt-checklist-halopsa-160777.md)
- [GLPI core + GenericObject plugin — session-file exposure and PHP code injection (CVE-2020-15175 / CVE-2026-52728)](hunt-checklist-glpi-december-2026.md)
- [Nu Html Checker web service unauthenticated RCE via request-supplied schemas (CVE-2026-161211)](hunt-checklist-nu-validator-161211.md)
- [CAREL boss supervisors predictable privileged credentials (CVE-2026-149358)](hunt-checklist-carel-boss-149358.md)
- [mailcow SOGo unauthenticated file read to every mailbox (CVE-2026-160795)](hunt-checklist-mailcow-sogo-160795.md)
- [Linux kernel ConfusedTCP remote memory corruption (CVE-2026-157840)](hunt-checklist-linux-confusedtcp-157840.md)
- [glibc OUTPUT_CHARSET local root in setuid programs (CVE-2026-136270)](hunt-checklist-glibc-output-charset-136270.md)
- [Icinga 2 unauthenticated certificate replacement and node takeover (CVE-2026-61550)](hunt-checklist-icinga2-cert-update-61550.md)

The in-repo detectors above ship with their samples; three of them (BeyondTrust, Atlassian, Nextcloud) also ship a **noisy** sample variant in [`samples/noisy/`](./samples/noisy/)
(thousands of lines, benign look-alikes, missing fields). Expected TP/FP numbers
are in [NOISY_DATA.md](../NOISY_DATA.md).

**Intel only (in CISA KEV, no lab):**
- **CVE-2026-106931** — EG Secure Solutions SiteGuard Server Edition OS
  command injection (CWE-78) → arbitrary OS commands as root/SYSTEM. No lab
  (commercial licensed WAF software, no free repro environment).
- **CVE-2026-0322** — Palo Alto Networks PAN-OS code injection (CVSS 8.6),
  authenticated mgmt-interface RCE as root. No lab (needs real firewall).
- **CVE-2026-96951** — Microsoft Windows Command Injection Vulnerability (CVSS 8.8),
  exploited zero-day; October Patch Tuesday fixed a record 1,413 CVEs. No lab
  (Windows + sample complexity).
- **CVE-2026-76519** — Cisco Secure Email Gateway relative path traversal. No lab
  (needs real appliance).
- **CVE-2026-105133 / CVE-2026-105134** — Ahsay AhsayCBS improper auth + command
  injection. No lab (niche backup product).
- **CVE-2025-61624** — Fortinet multiple-products path traversal. Palo Alto:
  **PEERSTITCH** campaign used FortiManager to expose 500+ firewalls, then this
  flaw to plant a memory-resident implant. No public PoC for either trigger as of
  2026-10-17.

- **CVE-2026-145693** — Microsoft Exchange Server Outlook on the web
  cross-site scripting (CWE-79). Checklist pack since 2026-12-14:
  [hunt-checklist-cve-2026-145693.md](hunt-checklist-cve-2026-145693.md)
  (mitigation-state verification per server; no request indicator
  exists, so the lab is EM Service / Health Checker discipline).
- **CVE-2026-139934** — Microsoft Azure API Management incorrect
  authorization (CWE-863). No lab (cloud-side issue: CISA's customer
  action is secret rotation and a check of systems those secrets reach,
  not an APIM log signature).
- **CVE-2026-87887** — Acronis Backup incorrect authorization in the
  cPanel & WHM plugin / Plesk extension (CWE-863). No lab (the vendor
  advisory publishes no request or log line; the customer check is a
  review of protection plans and unknown pre/post commands).
- **CVE-2026-52910** — Linux kernel BPF reuseport race. No lab (local
  kernel race; CISA publishes no customer log indicator).
- **CVE-2026-23871** — WhatsApp improper input validation. No lab
  (client-side IP disclosure when a crafted ad-reply renders; no customer
  server log in the CISA entry).
- **CVE-2026-145717** — F5 BIG-IP APM eval injection. Checklist pack
  since 2026-12-14:
  [hunt-checklist-cve-2026-145717.md](hunt-checklist-cve-2026-145717.md)
  (two-condition APM+VDI inventory plus appliance integrity; CISA
  publishes no request indicator).
- **CVE-2026-144435** — F5 AI Guardrails SSRF. No lab (only with a
  non-default setting and an admin login; no published request indicator
  in the CISA entry).
- **CVE-2026-142748** — .NET Framework code injection. Covered by the
  [IIS December 2026 checklist](hunt-checklist-iis-december-2026.md)
  (behavior hunting, since CISA describes a crafted HTTP path but
  does not publish it).
- **CVE-2026-133275 / CVE-2026-133303 / CVE-2026-133311 /
  CVE-2026-133323 / CVE-2026-133324** — Mitel MiCollab November
  five-flaw set (MISA-2026-0012: unrestricted upload, XML injection,
  weak authentication, OS command injection, not failing securely;
  added to KEV 2026-11-25). No separate lab: vendor patch available
  (KB000129195), and the
  [MISA-2026-0015 checklist](hunt-checklist-mitel-misa-2026-0015.md)
  plus `detect/mitel-awv-upload-detect.py` hunt the shared AWV
  upload surface.

KEV fields for the intel-only entries, checked against the official feed:

<!-- kev-verify-intel:begin (generated by tools/verify_kev.py --write; do not edit by hand) -->
Verified against CISA KEV on 2027-01-02 (catalog version 2026.12.31).

| CVE | KEV entry (vendor · product · name) | Added | Federal due | Why no lab | Sources |
|---|---|---|---|---|---|
| CVE-2026-106931 | EG Secure Solutions · SiteGuard Server Edition · EG Secure Solutions SiteGuard Server Edition OS Command Injection Vulnerability | 2026-10-20 | 2026-10-23 | Commercial licensed WAF, no free repro environment | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-106931) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-106931) · [EG Secure Solutions alert-202610-1](https://www.eg-secure.co.jp/siteguard/news/alert-202610-1) |
| CVE-2026-0322 | Palo Alto Networks · PAN-OS · Palo Alto Networks PAN-OS Code Injection Vulnerability | 2026-10-14 | 2026-10-17 | Needs a real firewall | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-0322) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0322) |
| CVE-2026-96951 | Microsoft · Windows · Microsoft Windows Command Injection Vulnerability | 2026-10-13 | 2026-10-16 | Windows + sample complexity | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-96951) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-96951) |
| CVE-2026-76519 | Cisco · Secure Email Gateway · Cisco Secure Email Gateway Relative Path Traversal Vulnerability | 2026-10-14 | 2026-10-17 | Needs a real appliance | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-76519) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76519) |
| CVE-2026-105133 | Ahsay · AhsayCBS · Ahsay AhsayCBS Improper Authentication Vulnerability | 2026-10-14 | 2026-10-17 | Niche backup product | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-105133) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-105133) |
| CVE-2026-105134 | Ahsay · AhsayCBS · Ahsay AhsayCBS Command Injection Vulnerability | 2026-10-14 | 2026-10-17 | Niche backup product | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-105134) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-105134) |
| CVE-2025-61624 | Fortinet · Multiple Products · Fortinet Multiple Products Path Traversal Vulnerability | 2026-10-16 | 2026-10-19 | No public PoC for either trigger as of 2026-10-17 | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2025-61624) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-61624) |
| CVE-2026-139934 | Microsoft · Azure API Management (APIM) · Microsoft Azure API Management Incorrect Authorization Vulnerability | 2026-12-04 | 2026-12-07 | Cloud-side issue: CISA's customer action is secret rotation and a check of systems those secrets reach, not an APIM log signature | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-139934) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-139934) · [Microsoft MSRC CVE-2026-139934](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-139934) |
| CVE-2026-87887 | Acronis · Acronis Backup · Acronis Acronis Backup Incorrect Authorization Vulnerability | 2026-12-03 | 2026-12-17 | Vendor advisory publishes no request or log line; the customer check is a review of protection plans and unknown pre/post commands | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-87887) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-87887) · [Acronis SEC-12645](https://security-advisory.acronis.com/advisories/SEC-12645) |
| CVE-2026-52910 | Linux · Kernel · Linux Kernel BPF Reuseport Race Condition Vulnerability | 2026-12-09 | 2026-12-12 | Local kernel race; CISA publishes no customer log indicator | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-52910) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-52910) · [Linux kernel commit 08264d5bba0b](https://git.kernel.org/stable/c/08264d5bba0bdd3a79bc2984fee09286aba0c4eb) |
| CVE-2026-23871 | Meta Platforms · WhatsApp · Meta Platforms WhatsApp Improper Input Validation Vulnerability | 2026-12-09 | 2026-12-23 | Client-side IP disclosure when a crafted ad-reply renders; no customer server log in the CISA entry | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-23871) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-23871) · [WhatsApp security advisories 2026](https://www.whatsapp.com/security/advisories/2026) |
| CVE-2026-144435 | F5 · AI Guardrails and Red Team · F5 AI Guardrails and Red Team Server-Side Request Forgery Vulnerability | 2026-12-09 | 2026-12-23 | SSRF only with a non-default setting and an admin login; no published request indicator in the CISA entry | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-144435) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-144435) · [F5 K000163962](https://my.f5.com/manage/s/article/K000163962) |
| CVE-2026-133275 | Mitel · MiCollab · Mitel MiCollab Unrestricted Upload of File with Dangerous Type Vulnerability | 2026-11-25 | 2026-11-28 | November 2026 five-flaw set (MISA-2026-0012); vendor patch available (KB000129195). No separate lab: the MISA-2026-0015 checklist's AWV hunts and the mitel-awv-upload detector cover the shared upload surface. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-133275) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133275) |
| CVE-2026-133303 | Mitel · MiCollab · Mitel MiCollab XML Injection Vulnerability | 2026-11-25 | 2026-11-28 | November 2026 five-flaw set (MISA-2026-0012); vendor patch available (KB000129195). No separate lab: the MISA-2026-0015 checklist's AWV hunts and the mitel-awv-upload detector cover the shared upload surface. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-133303) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133303) |
| CVE-2026-133311 | Mitel · MiCollab · Mitel MiCollab Weak Authentication Vulnerability | 2026-11-25 | 2026-12-09 | November 2026 five-flaw set (MISA-2026-0012); vendor patch available (KB000129195). No separate lab: the MISA-2026-0015 checklist's AWV hunts and the mitel-awv-upload detector cover the shared upload surface. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-133311) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133311) |
| CVE-2026-133323 | Mitel · MiCollab · Mitel MiCollab OS Command Injection Vulnerability | 2026-11-25 | 2026-11-28 | November 2026 five-flaw set (MISA-2026-0012); vendor patch available (KB000129195). No separate lab: the MISA-2026-0015 checklist's AWV hunts and the mitel-awv-upload detector cover the shared upload surface. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-133323) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133323) |
| CVE-2026-133324 | Mitel · MiCollab · Mitel MiCollab Not Failing Securely Vulnerability | 2026-11-25 | 2026-11-28 | November 2026 five-flaw set (MISA-2026-0012); vendor patch available (KB000129195). No separate lab: the MISA-2026-0015 checklist's AWV hunts and the mitel-awv-upload detector cover the shared upload surface. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-133324) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133324) |
| CVE-2026-98432 | **not in CISA KEV** | — | — | Kernel-version audit only: no log signature distinguishes exploitation, so the control is a patched-kernel inventory. Project Zero (2026-12-18) shows the race is reachable over one ordinary TCP connection without Multipath TCP, so disabling MPTCP is not a mitigation. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-98432) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-98432) · [Project Zero: Linux IP concurrency (2026-12-18)](https://projectzero.google/2026/12/linux-ip-concurrency.html) |
| CVE-2026-155221 | **not in CISA KEV** | — | — | ML model-loading surface: the lab value is a model-package provenance audit (bundled .java sources, JDK vs JRE, egress), recorded as intel until a detector exists. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-155221) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-155221) · [AWS Security Bulletin 2026-233 (DJL)](https://aws.amazon.com/security/security-bulletins/2026-233-aws/) |
| CVE-2026-155222 | **not in CISA KEV** | — | — | Same DJL bulletin as CVE-2026-155221; covered by the same model-package provenance audit, no separate lab. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-155222) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-155222) · [AWS Security Bulletin 2026-233 (DJL)](https://aws.amazon.com/security/security-bulletins/2026-233-aws/) |
| CVE-2026-155441 | **not in CISA KEV** | — | — | KDC version audit only: the flaw is a regression in krb5 1.22.4 fixed by 1.22.5, and no log signature distinguishes exploitation, so the control is confirming no KDC runs 1.22.4. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-155441) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-155441) · [MIT krb5 1.22.5 release notes](https://web.mit.edu/kerberos/krb5-1.22/krb5-1.22.5.html) |
| CVE-2026-156125 | **not in CISA KEV** | — | — | Config-dependent: exploitation needs login_remote_user_header_name set with an HTTP_ prefix; the control is a configuration audit and header-sanitization check, recorded as intel until a detector exists. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-156125) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-156125) · [Snipe-IT GHSA-hr9m-63rg-9v85](https://github.com/grokability/snipe-it/security/advisories/GHSA-hr9m-63rg-9v85) |
| CVE-2026-111799 | **not in CISA KEV** | — | — | Query-context audit: the fix (39.0.0) and the authorizeQueryContextParams allowlist are config controls; recorded as intel until a query-log detector exists. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-111799) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-111799) · [oss-security: Apache Druid CVE-2026-111799 (2026-12-18)](https://seclists.org/oss-sec/2026/q4/1246) |
| CVE-2026-154329 | **not in CISA KEV** | — | — | RBAC audit only: tenant service accounts bound to a cluster-wide metadata-reader role; the control is a binding review against the RHSA fixed builds, no separate lab. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-154329) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-154329) · [Red Hat CVE-2026-154329](https://access.redhat.com/security/cve/cve-2026-154329) |
| CVE-2026-154903 | **not in CISA KEV** | — | — | Operator RBAC audit only: tenant-loaded eBPF programs and node-scope Secret reads under OLM v0; the CNA record states no fixed version (fix UNVERIFIED), so this stays intel until Red Hat publishes one. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-154903) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-154903) · [Red Hat CVE-2026-154903](https://access.redhat.com/security/cve/cve-2026-154903) |
| CVE-2026-145459 | Apple · iOS and iPadOS · Apple iOS and iPadOS SQL Injection Vulnerability | 2026-12-22 | 2026-12-25 | Exploited mobile zero-day with a backup-path trigger; the control is a device version-inventory audit (update to iOS/iPadOS 27.3.1, prioritize plausibly targeted users), recorded as intel — no lab pack, no public PoC confirmed. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-145459) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-145459) · [Apple security release iOS 27.3.1 (2026-12-21)](https://support.apple.com/en-us/150281) |
| CVE-2026-156441 | Quantum · CatDV · Quantum CatDV Server Missing Authentication for Critical Function Vulnerability | 2026-12-23 | 2026-12-26 | Niche product, but unauthenticated administrator creation with confirmed exploitation has clear hunt value: upgrade to 10.8.1 and audit all accounts for unauthorized admins; recorded as intel rather than a full pack. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-156441) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-156441) · [CVE record CVE-2026-156441](https://www.cve.org/CVERecord?id=CVE-2026-156441) |
| CVE-2026-156442 | Quantum · CatDV · Quantum CatDV Server Improper Neutralization of Special Elements used in an SQL Command Vulnerability | 2026-12-23 | 2026-12-26 | Companion to CVE-2026-156441 in the same mandatory 10.8.1 security update; hunt value is the shared rogue-admin and credential-rotation audit, recorded as intel. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-156442) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-156442) · [CVE record CVE-2026-156442](https://www.cve.org/CVERecord?id=CVE-2026-156442) |
| CVE-2026-155101 | **not in CISA KEV** | — | — | Unauthenticated takeover of the management console in the default configuration has clear hunt value (upgrade to 8.0.29 / 9.0.3, enable invitation-only mode, audit password resets and new local accounts), but Ops Manager is a niche self-hosted console with no free repro lab here; recorded as intel rather than a full pack. Fix-version confusion in the first disclosure (fixed builds initially listed inside the affected range) was resolved by the 2026-12-24 CVE record update. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-155101) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-155101) · [CVE record CVE-2026-155101 (MongoDB CNA, updated 2026-12-24)](https://www.cve.org/CVERecord?id=CVE-2026-155101) |
| CVE-2026-159204 | **not in CISA KEV** | — | — | Authenticated, no exploitation in the record, but directly relevant to agent-workflow hosts: the detection lesson is the three-branch fix floor (2.50.19 / 3.7.5 / 3.8.1) and auditing who can create credentials and set custom base URLs. Recorded as intel; upgrade and rotate OPENAI_CUSTOM_HEADERS secrets if untrusted workflow authors had access. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-159204) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-159204) · [CVE record CVE-2026-159204 (VulnCheck CNA, 2026-12-24)](https://www.cve.org/CVERecord?id=CVE-2026-159204) |
| CVE-2026-159564 | **not in CISA KEV** | — | — | Read permission on one Kustomize application reaching command execution in the shared repo-server is a strong detection lesson (audit applications,get grants, --enable-helm, and repo-server egress/credentials), but a full pack needs a Kubernetes lab this repo does not ship; recorded as intel. Upgrade to 3.4.19 / 3.5.13 / 3.6.7; the 2.x line has no fix. CVE record published 2026-12-24. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-159564) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-159564) · [Argo CD advisory GHSA-43vj-mr2c-f2gw (2026-12-15)](https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw) |
| CVE-2026-159562 | **not in CISA KEV** | — | — | Repo-push access becoming repo-server command execution via .git symlinks pairs with CVE-2026-159564: same fix floor (3.4.19 / 3.5.13 / 3.6.7, no 2.x fix), same hunt (tracked-repo push rights, symlink commits, repo-server credential reach). Recorded as intel for the same Kubernetes-lab reason. CVE record published 2026-12-24. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-159562) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-159562) · [Argo CD advisory GHSA-32j2-vqvw-hj3m (2026-12-15)](https://github.com/argoproj/argo-cd/security/advisories/GHSA-32j2-vqvw-hj3m) |
| CVE-2026-126983 | **not in CISA KEV** | — | — | Signing is not encryption: AES-GMAC nonce reuse on multichannel session binds lets an on-path attacker forge signed SMB traffic. Samba fixed in 4.23.14 / 4.24.10 / 4.25.3; Windows affected versions and mitigations from Microsoft ADV260003 are UNVERIFIED against the primary advisory here (secondary reporting only, 2026-12-23/24). Recorded as intel; inventory AES-GMAC negotiation and SMB-over-RDMA before choosing a mitigation. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-126983) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-126983) · [CVE record CVE-2026-126983 (Red Hat CNA, 2026-12-11)](https://www.cve.org/CVERecord?id=CVE-2026-126983) |
| CVE-2026-158228 | **not in CISA KEV** | — | — | Permission to use a credential is not permission to see it: the reusable lesson is the credential-broker audit pattern (caller authenticated as the trusted holder; raw credential never leaves the broker; authorized non-gateway call must return 403), landed as a soc-skills card. Fixed in v0.3.0; upgrade all components and rotate reachable upstream credentials. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-158228) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-158228) · [Agent Mesh advisory GHSA-2g97-3v45-p9f4](https://github.com/google/agentmesh/security/advisories/GHSA-2g97-3v45-p9f4) |
| CVE-2026-157950 | **not in CISA KEV** | — | — | Guessable sequential stream IDs with no ownership validation: cross-user isolation is an independent check from authentication. No fix or affected ranges published, so the verdict is reject/mitigate (no multi-tenant serving from one instance, prefer stdio); pattern landed as a soc-skills card, recorded here as intel. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-157950) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-157950) · [Red Hat CVE page CVE-2026-157950](https://access.redhat.com/security/cve/cve-2026-157950) |
| CVE-2026-157949 | **not in CISA KEV** | — | — | Companion to CVE-2026-157950: shared pending-request map under incrementing IDs with no response-origin verification. Same reject/mitigate verdict and same soc-skills card; recorded as intel. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-157949) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-157949) · [Red Hat CVE page CVE-2026-157949](https://access.redhat.com/security/cve/cve-2026-157949) |
| CVE-2026-160115 | **not in CISA KEV** | — | — | Visibility is not execution: agent-session approve/respond/restart endpoints must require an execute role server-side, tested with a read-only account. Fixed in 2.27.0; pattern landed as a soc-skills card, recorded here as intel. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-160115) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-160115) · [CVE record CVE-2026-160115](https://www.cve.org/CVERecord?id=CVE-2026-160115) |
| CVE-2026-160086 | **not in CISA KEV** | — | — | Identity-provider auth bypass via nginx path normalization: upgrade to 2026.5.9 / 2026.8.7 and hunt crafted /outpost.goauthentik.io traversal paths in proxy logs. Recorded as intel; a full pack needs an authentik-plus-nginx lab this repo does not ship. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-160086) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-160086) · [authentik advisory GHSA-55mc-jpww-xm3p](https://github.com/goauthentik/authentik/security/advisories/GHSA-55mc-jpww-xm3p) |
| CVE-2026-160087 | **not in CISA KEV** | — | — | Companion to CVE-2026-160086, same fix floor (2026.5.9 / 2026.8.7): audit federated OIDC sources and tokens issued by username match. Recorded as intel for the same lab reason. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-160087) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-160087) · [authentik advisory GHSA-6v2c-352p-ghmw](https://github.com/goauthentik/authentik/security/advisories/GHSA-6v2c-352p-ghmw) |
| CVE-2026-103052 | **not in CISA KEV** | — | — | Token-provisioning service facing untrusted networks by design: verify every instance and Web Tier actually received 8.9 P4 / 8.8 P5 / 8.7 SP2 P8. Commercial appliance, no free repro environment; recorded as intel. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-103052) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-103052) · [RSA-2026-21 critical security update](https://community.rsa.com/s/article/RSA-2026-21-Critical-Security-Update-for-RSA-Authentication-Manager) |
| CVE-2026-160396 | **not in CISA KEV** | — | — | Auto-approval must be decided after shell expansion, not before: a malicious repo file name expanding to -O<command> bypassed the git grep flag check. Recorded as intel with a soc-skills card; no hunt pack (local coding-agent surface, fix floor 1.2.0). | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-160396) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-160396) · [Crush v1.2.0 release](https://github.com/charmbracelet/crush/releases/tag/v1.2.0) |
| CVE-2026-55802 | **not in CISA KEV** | — | — | Signature valid is not issuer valid: with multiple OIDC providers the iss claim was unchecked in STS web-identity flows. Recorded as intel; single-product storage surface, fix floor RELEASE.2026-05-28T20-50-32Z per CVE record. | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-55802) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-55802) · [MinIO advisory MSA-2026-003](https://dl.min.io/security/advisories/MSA-2026-003) |
| CVE-2026-90436 | Apache · Axis · Apache Axis Unsafe Reflection Vulnerability | 2026-11-18 | 2026-11-21 | A known, KEV-listed flaw in an end-of-life component sat in a credential-vault cloud service for 36 days after KEV listing until a 2026-12-24 breach copied customer data; every stored credential must be treated as exposed, including encrypted values. Recorded as intel with a soc-skills card; no hunt pack (vendor-hosted service, customer action is rotation and review). | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-90436) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-90436) · [Citrix notice of security incident: CEM cloud service](https://community.citrix.com/techzone-blogs/110_security-updates/notice-of-security-incident-citrix-endpoint-management-cloud-service-r1675/) |
<!-- kev-verify-intel:end -->

**What it is:** A threat-hunting lab built around the KEV-to-action pipeline: take a
fresh KEV entry, extract huntable artifacts from public reporting, write detection
heuristics, and document the hunt. Companion piece:
[cve-2026-102764-beyondtrust-auth-bypass.md](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-102764-beyondtrust-auth-bypass.md) (lab card with
the full writeup + NICE mapping).

**Skills:** Threat-intel consumption (KEV), IOC extraction, log hunting, detection
engineering, incident documentation.

> `samples/` contains **synthetic training logs only** — generated for this lab,
> no real attacker data, no real malware. The real implants are never included.

## Safety rules (read first)

1. Hunt in **your own lab/VM logs** or the provided synthetic samples. Never run
   "hunt queries" against systems you don't own.
2. No exploit code lives here and none should be written here — this lab is
   **detection only**. Do not go looking for a PoC to "test".
3. If you find a real indicator during the exercises, stop and treat it as a real
   incident (isolate, escalate) — don't continue the lab on a compromised box.

## Lab exercises (do them yourself, in order)

### Exercise 1 — Intel extraction (30 min)
Read the BeyondTrust advisory BT26-05 summary and the Mandiant reporting referenced
in the soc-skills lab card. Extract every **huntable artifact** into a table:
artifact → log source → example value. Aim for the 7 in `hunt-checklist.md`.
Write the table in `incident-report-template.md` §1.

### Exercise 2 — Write the hunt (45 min)
Using the synthetic `samples/appliance.log`, write a script (or extend
`../02-python-ioc-analyzer/`) that flags each artifact type and correlates:
**≥2 distinct artifact types on one host within 24h → incident**.
Compare your output with the reference implementation in
[cve-2026-102764-detect.py](https://github.com/szzxli/soc-skills/blob/main/labs/cve-2026-102764-detect.py) *after* yours runs.

### Exercise 3 — Tune against benign noise (30 min)
The samples include benign admin activity (scheduled haproxy reloads, routine
vault reads, scheduled log rotation). Tune your heuristics so none of them
become incidents — document every allowlist decision and *why* in the report §3.
A hunter who can't explain their allowlist can't defend their alerts.

**Harder version:** run the reference detector on `samples/noisy/appliance-noisy.log`
(six appliances, three days, ~2,600 lines). It raises one false incident and
misses one real one. Find both before you read [NOISY_DATA.md](../NOISY_DATA.md).

### Exercise 4 — Incident report (30 min)
Fill `incident-report-template.md` end to end as if Exercise 2's incident were
real: timeline, IoCs, severity call (justify P1), containment (isolate appliance,
rotate vault, rebuild from known-good), eradication, recovery, lessons learned.

## Detection notes

| Signal | Where | Why it matters |
|---|---|---|
| New `.php` under appliance web root | file integrity / syslog | SAWFLY web shell = initial persistence |
| setuid-root file outside pkg mgmt | EDR / auditd | Root SUID shell = privilege foothold |
| Vault read by unusual account | appliance audit log | Secrets theft precedes lateral movement |
| Boot script + sudoers changed together | file integrity | Passwordless sudo = reboot persistence |
| haproxy.cfg changed + new WS/SOCKS listener | config backup / netstat | BARECLAW = C2 channel |
| Jump Item role → Administrator | appliance audit log | Privilege escalation on the support plane |
| Log sequence gaps | SIEM | Actor deletes logs — absence is evidence |

## Resume bullet (copy-ready)

- Built a KEV-driven threat-hunting lab from the October 2026 CISA additions
  (BeyondTrust CVE-2026-102764 / Fortinet CVE-2025-61624): extracted 7 huntable
  artifacts from Mandiant/GTIG reporting, wrote a correlating hunt heuristic
  (≥2 artifact types / host / 24h), and documented the full incident workflow.
