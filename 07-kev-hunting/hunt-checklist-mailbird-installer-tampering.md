# Hunt checklist — Mailbird Next 4.38.2 installer tampering

Work top to bottom. Check the box when done, note what you found.
Detection and exposure review only — no exploit steps in this lab.

> **Status**
> - Mailbird Next **4.38.2** official x64 installer/update
>   packages were tampered with; genuine and malicious builds
>   circulated under the **same version number**. Version
>   **4.39.1** detects and removes the tampered build (vendor
>   notice read directly). Indicator domain:
>   `bleakmidnight[.]com`. Tampered-package SHA-256 begins
>   `67d979…` and ends `…91a` (full hash in the vendor
>   notice — copy it from there, not from secondary posts).
>   Payload analysis (Mythic RAT) is secondary reporting —
>   **UNVERIFIED**.
>
> **Sources:** Mailbird vendor notice (read directly)
>
> Same-version tampering defeats every "are we on the latest
> version?" check. The only trustworthy questions are hash
> and behavior.

## 1. Am I even in scope?
- [ ] Any endpoint that installed or updated Mailbird Next
      4.38.2 (x64) during the tamper window — including via
      the in-app updater, which is how most copies arrived.
- [ ] Inventory by installer hash, not version string: collect
      the SHA-256 of the installed package or cached installer
      per endpoint and compare against the vendor notice.

## 2. Remove and verify
- [ ] Update every in-scope endpoint to 4.39.1 or later, then
      confirm the removal detection ran — "updated" without
      the detection result is half a record.
- [ ] Hash-pin the known-good 4.39.1 installer in your
      software deployment tooling; block the tampered hash at
      the endpoint agent.
- [ ] Endpoints that cannot update: uninstall Mailbird until
      they can; a mail client with a tampered build holds
      mailbox credentials.

## 3. Hunt the window
- [ ] DNS/proxy/endpoint telemetry for `bleakmidnight[.]com`
      across **all** processes, not just browsers — a mail
      client's traffic will not appear in browser logs.
- [ ] Mailbird process lineage: child processes, injected
      threads, or outbound connections outside mail protocols
      (IMAP/SMTP/HTTPS to known providers).
- [ ] Persistence: new autostart entries, scheduled tasks, or
      services created around the 4.38.2 install time.
- [ ] Mailbox-side effects: new forwarding rules, delegate
      grants, or sent mail the user did not write — check at
      the provider, not only on the endpoint.

## 4. Credential decision
- [ ] A mail client sees mailbox passwords or OAuth tokens and
      the mail itself. If the tampered hash ran on an
      endpoint, rotate mailbox credentials and revoke refresh
      tokens from a clean device — even if 4.39.1 reports a
      clean removal. Removal is not proof nothing was taken.
- [ ] If the hash is the genuine build and §3 is clean,
      document that reasoning per endpoint instead of
      rotating blindly.

## Correlation
- [ ] Tampered hash + indicator domain or child process →
      incident; reimage and rotate
- [ ] Tampered hash, no other hits → rotate credentials,
      keep the endpoint under watch
- [ ] Genuine hash verified + 4.39.1 installed → document and
      close
