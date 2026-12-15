# Hunt checklist — Incus container-escape cluster (CVE-2026-150313…150354, 150681…150685)

Work top to bottom. Check the box when done, note what you found.
Detection and exposure review only — no exploit steps in this lab.

> **Status**
> - 42 CVEs published 2026-12-11 by VulnCheck as CNA
>   (CVE-2026-150313–150354), plus a 2026-12-12 certificate-
>   trust cluster (CVE-2026-150681–150685). **Not in CISA
>   KEV**; no confirmed exploitation (secondary reporting).
>   Fixed in Incus 7.7.0 (released 2026-11-27; CVE numbers
>   landed 2026-12-11). LTS 6.0.8 coverage incomplete and
>   untagged at last report (secondary, **UNVERIFIED**).
>
> **Sources:** VulnCheck CNA records via secondary reporting —
> read the Incus 7.7.0 release notes and the CVE records
> directly before citing counts. Counts differ by source
> (42 vs 46 issues / 14 critical for 7.7.0) — **UNVERIFIED**
> until reconciled against the CNA records.

## 1. Am I even in scope?
- [ ] Any Incus host where a **restricted** (unprivileged,
      project-limited) client can create instances? The
      cluster's theme is restricted-client paths to host root:
      environment-variable handling (150314), liblxc config
      paths (150338), OIDC audience skip (150341), and more.
- [ ] Inventory hosts, versions, and which projects grant
      restricted access — including CI runners and shared dev
      clusters, the usual restricted-client populations.
- [ ] LTS 6.0.x hosts: record separately; their fix path is
      the incomplete one.

## 2. Fix the exposure
- [ ] Upgrade to 7.7.0 or later on every host with restricted
      clients. On LTS, restrict certificate issuance and
      project membership until 6.0.8 (or its successor) is
      tagged and verified.
- [ ] Until upgraded: revoke restricted-client access you
      cannot justify, and audit image sources — a hostile
      image is the delivery vehicle for several of these paths.
- [ ] Clustered hosts: upgrade all members; a mixed cluster
      keeps the weakest member's paths open.

## 3. Certificate-trust cluster (150681–150685)
Reported themes (secondary, **UNVERIFIED** per-CVE): forwarded-
header forgery, CA trust bypass, revocation failure.

- [ ] Inventory every client certificate and trust anchor;
      remove stale certs (revocation failure means "revoked"
      may not mean revoked — re-issue rather than trust the
      revocation list).
- [ ] Two-member cluster drill: can a request with forged
      forwarded headers impersonate the other member's client?
      Test in the lab, record the result.
- [ ] OIDC-configured hosts: verify audience validation is
      enforced after upgrade (150341).

## 4. Hunt the window before the upgrade
- [ ] Host logs: restricted-project instances touching host
      paths, unexpected mounts, or processes escaping their
      instance cgroup.
- [ ] Incus audit/operation log: instance creations from
      restricted clients with unusual config keys (environment
      variables, raw lxc config) in the window.
- [ ] New host-level artifacts from instance workloads:
      cron entries, SSH keys, kernel modules — any of these
      from a restricted instance is an incident.

## Correlation
- [ ] Restricted client + pre-7.7.0 host + any §4 hit →
      incident; treat the host as compromised, not the instance
- [ ] Upgraded and dated + certificate inventory clean →
      document and close
- [ ] LTS host with restricted clients and no verified fix →
      exposure stays open; keep the restrictions from §2
