# Hunt checklist — SAP December 2026 Patch Day (two CVSS 10.0)

Work top to bottom. Check the box when done, note what you found.
Detection and exposure review only — no exploit steps in this lab.

> **Status**
> - **CVE-2026-120171** · SAP Commerce Cloud (yForms) · CVSS
>   10.0 · **not in CISA KEV**
> - **CVE-2026-120164** · SAP Kyma · CVSS 10.0 · **not in CISA
>   KEV**
> - December 2026 Patch Day shipped 32 security notes,
>   including Note 3847861 and Note 3850693 for these two
>   (SAP Patch Day page read directly).
>
> **Sources:** SAP Security Patch Day, December 2026 ·
> [NVD CVE-2026-120171](https://nvd.nist.gov/vuln/detail/CVE-2026-120171) ·
> [NVD CVE-2026-120164](https://nvd.nist.gov/vuln/detail/CVE-2026-120164)
>
> The yForms flaw mechanism, the "no exploitation" status, and
> fixed build numbers are secondary reporting — **UNVERIFIED**;
> the notes sit behind SAP's support wall. This checklist is
> exposure inventory: which systems run the affected
> components, and can you prove the note is applied?

## 1. Am I even in scope?
- [ ] SAP Commerce Cloud storefronts using yForms (form
      handling in the storefront layer). Record which
      storefronts expose forms to unauthenticated shoppers.
- [ ] Kyma runtimes and gateways: enumerate every Kyma
      environment, including dev and partner-facing ones.
- [ ] Other December Patch Day notes: 32 shipped; list which
      apply to your landscape rather than tracking only the
      two 10.0s.

## 2. Prove the note is applied, per system
- [ ] For each in-scope system, record the applied note
      (3847861 / 3850693 as applicable) with date and the
      person who applied it. "Patch Day done" without a
      per-system note list is not evidence.
- [ ] Fixed build numbers are **UNVERIFIED** from public
      sources — read them from the notes themselves inside
      SAP support access; do not copy build numbers from
      secondary write-ups into tickets.
- [ ] Commerce storefronts behind a CDN or WAF: confirm the
      note, not the WAF rule, is the remediation of record.

## 3. Hunt the window before the note
- [ ] yForms: storefront access logs for form-submission
      anomalies — oversized or malformed form posts, form
      endpoints hit outside normal shopping flows
      (**UNVERIFIED** mechanism; hunt shape, not signatures).
- [ ] Kyma: gateway logs for requests reaching functions or
      APIs that should require authentication, and new
      function deployments nobody on the team made.
- [ ] SAP application logs: unexpected admin actions, new
      users, or transport imports in the window.

## 4. Blast radius
- [ ] A Commerce storefront compromise reaches customer data
      and payment flows; a Kyma gateway compromise reaches
      whatever the connected services trust. Scope the hunt
      to the data, not the CVE score.
- [ ] If §3 hits: preserve storefront and gateway logs before
      rotation, and involve the SAP basis team early — note
      application and forensic access live with them.

## Correlation
- [ ] In-scope system without a recorded note + anomalous
      form/gateway traffic → incident
- [ ] Note applied and dated per system + clean logs →
      document and close
- [ ] Note state unknown → treat as unpatched; SAP landscapes
      fail on inventory, not on patch availability
