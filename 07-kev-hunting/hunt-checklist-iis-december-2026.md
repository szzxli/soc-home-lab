# Hunt checklist — IIS, December 2026 (three flaws, one patch push)

Work top to bottom. Check the box when done, note what you found.
Detection and exposure review only — no exploit steps in this lab.

Three IIS/ASP.NET flaws landed within days of each other. One patch
push covers all three; the hunt and the machineKey decision differ
per flaw.

> **CISA KEV status**
> - **CVE-2026-105519** · Microsoft Windows/IIS · **in CISA KEV** ·
>   added 2026-12-10 (CISA alert read directly). Improper resolution
>   of path equivalence.
> - **CVE-2026-142748** · Microsoft .NET Framework · **in CISA KEV** ·
>   added 2026-12-09, federal due 2026-12-12 (catalog version
>   2026.12.10, verified 2026-12-11).
> - **CVE-2026-145705** (IIS2Bleed) · HTTP.sys · **not in KEV** as of
>   2026-12-11; honeypot probing reported, successful exploitation
>   not confirmed (**UNVERIFIED**, secondary reporting).
>
> **Sources:** [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-105519) · [NVD CVE-2026-105519](https://nvd.nist.gov/vuln/detail/CVE-2026-105519) · [NVD CVE-2026-142748](https://nvd.nist.gov/vuln/detail/CVE-2026-142748) · [NVD CVE-2026-145705](https://nvd.nist.gov/vuln/detail/CVE-2026-145705)
>
> Details beyond the KEV listings are secondary reporting and
> **UNVERIFIED** against Microsoft advisories. Check the MSRC pages
> before citing versions or KB numbers in a ticket.

## 1. Am I even in scope?
- [ ] Internet-facing IIS on supported Windows / Windows Server?
      Inventory every site, including forgotten classic ASP.NET apps.
- [ ] CVE-2026-105519 reportedly needs ASP.NET Forms authentication
      with configuration-based access restrictions (**UNVERIFIED**).
      Record which apps match; do not use a non-match to skip the
      patch.
- [ ] CVE-2026-145705 preconditions (**UNVERIFIED**): HTTP/2 or
      HTTP/3 enabled, `web.config` 8.3 short name present, explicit
      machineKey in config, `runAllManagedModulesForAllRequests`
      not true. Record per server — this drives §4.

## 2. Patch state
- [ ] 2026-12-08 Patch Tuesday updates applied (reported fix for
      CVE-2026-145705 and CVE-2026-142748 — **UNVERIFIED**).
- [ ] 2026-12-10 out-of-band updates applied (reported fix for
      CVE-2026-105519; KB5143579 / KB5143578 named in secondary
      reporting — **UNVERIFIED**, full KB table not checked).
- [ ] **Both** update sets installed, then a **full machine
      restart** — not just an app-pool recycle. Correction
      (2026-12-14): MSRC guidance revision 2.1 states the
      2026-12-10 out-of-band update does **not** include the
      2026-12-08 .NET update; an earlier version of this checklist
      said the opposite and was wrong. A server with only the
      out-of-band update is still exposed to CVE-2026-142748.
- [ ] Lesson to write into the change record: patching on Tuesday
      did not close the second flaw found in the same stack 48
      hours later. "Patched" needs a date and a flaw list.

## 3. Hunt the window before the patch
- [ ] CVE-2026-142748: CISA describes a crafted HTTP path but does
      not publish it — hunt behavior instead: IIS worker processes
      spawning shells or unexpected child processes, new files in
      web roots, web-shell-shaped requests.
- [ ] CVE-2026-105519: requests reaching Forms-auth-protected paths
      without a valid auth cookie, path-equivalence tricks
      (alternate encodings, trailing characters) against restricted
      locations (**UNVERIFIED** mechanism detail).
- [ ] CVE-2026-145705 (IIS2Bleed): Range-header requests for
      static files and `WEB~1.CON`-style 8.3 short names in IIS
      logs. Reported mechanism (**UNVERIFIED**): an HTTP.sys
      out-of-bounds read leaks `web.config` content including the
      machineKey — a leaked machineKey enables forged ViewState,
      so config-read behavior escalates straight to §4 rotation
      plus a hunt for ViewState-shaped POSTs that reached code
      execution.
- [ ] Scale context (**UNVERIFIED**): secondary reporting counted
      3,247 servers impacted by CVE-2026-142748 as of 2026-12-10,
      and 61 probing attempts against CVE-2026-145705 honeypots.
      Probing is not exploitation; do not report it as such.

## 3b. Assume compromise — ARTEX post-exploitation and ransomware

Added 2026-12-14 from Unit 42 first-party telemetry (read
directly) and Microsoft TI analysis via secondary reporting
(**UNVERIFIED** against the Microsoft original).

- [ ] Worker-process child processes: `w3wp` spawning
      `MSBuild.exe` or `vbc.exe` (inline C# compilation), shells,
      or downloaders — seconds after a suspicious request is the
      ransomware pattern (single request to encryption in
      seconds, 2026-12-12 "Sorry" ransomware case).
- [ ] ARTEX markers (**UNVERIFIED**, secondary): `echo artex-7421`
      style commands, `artex-` strings in logs or command lines;
      reported sequence finds the machineKey, queries databases,
      and probes Azure Arc endpoints within ~21 minutes of entry.
      Hunt the sequence, not just the string.
- [ ] Ransomware artifacts: `.sorry`, `.tmpab`, `.tmpac` files;
      a renamed `default.aspx` in WinSxS paths; a hidden local
      administrator named `nmsadm`; PHOENIX miner persistence via
      `preStartInitList.web`; favicon-beacon requests.
- [ ] Web-shell sweep across every web root (reported webshell
      activity against ~80 government entities is secondary
      reporting, **UNVERIFIED**; one agency confirmed an
      intrusion attempt, others unconfirmed — treat the campaign
      claim as a hunt prompt, not a fact about your servers).
- [ ] A probe that suddenly stops working can mean the server is
      already locked out, not that it is clean — check console
      and hypervisor state before concluding.
- [ ] Sophos reported a Weaxor ransomware family in the same
      window (secondary, **UNVERIFIED**) — one more reason §3b
      runs even when §3 looks quiet.
- [ ] Hardening: AppLocker/WDAC rules blocking `MSBuild.exe` and
      `vbc.exe` execution from the IIS worker identity; alert on
      any compiler spawn under `w3wp`.

## 4. machineKey decision (per server)
- [ ] If a server met the CVE-2026-145705 preconditions while
      exposed, or §3 shows config-read behavior, treat the
      ASP.NET machineKey as exposed: rotate it and expect session
      invalidation.
- [ ] If preconditions were absent and logs are clean, document
      that reasoning instead of rotating blindly — and keep the
      evidence.

## Correlation
- [ ] Protected-path access without auth + child process or new
      web-root file → incident (isolate, image, rotate keys)
- [ ] Short-name / Range probing alone → hostile recon; patch and
      keep logging
- [ ] Exposed, unpatched during the window, no logs → assume
      hostile until cleared
