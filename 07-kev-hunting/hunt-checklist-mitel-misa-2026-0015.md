# Hunt checklist — Mitel MISA-2026-0015 (MiCollab / MiVoice Business active exploitation)

Work top to bottom. Check the box when done, note what you found.
Detection and exposure review only — no exploit steps in this lab.

> **Status**
> - **MISA-2026-0015** · Mitel MiCollab and MiVoice Business
>   (SVI) · **actively exploited, no patch, no CVE number**
>   assigned at sync time. The November patched release
>   10.3.0.18 is **inside** the affected range for this flaw —
>   being current on November's fixes does not close it. Do
>   not merge this with November's five Mitel flaws; it is a
>   separate issue.
> - Vendor hardening guidance: KB000129466 (rev 2.0,
>   2026-12-10). November patch reference: KB000129195.
> - A second actor reported by Lupovis via secondary
>   reporting (**UNVERIFIED**).
>
> **Sources:** Mitel advisory MISA-2026-0015 via THN (read
> directly) and a second read of the advisory; KB000129466

## 1. Am I even in scope?
- [ ] MiCollab or MiVoice Business (SVI) appliances? Record
      versions — then ignore the version as a safety signal:
      the affected range includes the current patched build.
- [ ] Is the AWV (web) interface reachable from anything
      beyond the voice-admin network? Ports 80/443 exposure
      is the scope question that matters.

## 2. Harden first (there is no patch)
- [ ] Apply KB000129466 hardening in full; record each step
      with a date. Treat the KB as the remediation of record
      until a fix ships.
- [ ] AWV ports 80/443 unreachable from untrusted networks:
      firewall or ACL them to admin jump hosts only. Verify
      from outside the voice VLAN, not from the config alone.
- [ ] If AWV must stay reachable: put it behind the VPN and
      set a calendar date to revisit when Mitel ships a fix.

## 3. Hunt the window (upload-path artifacts)
Reported hunt set from the advisory coverage:

- [ ] New or unexpected files under
      `/home/e-smith/awc/slides/` — the AWV upload path.
- [ ] Chisel (tunneling tool) binaries or processes on the
      appliance.
- [ ] `/tmp/r2.sh` or similar fresh scripts in `/tmp`.
- [ ] Appliance-initiated connections to domain controllers:
      Kerberos requests with pre-authentication disabled
      patterns from the appliance's address — a phone system
      has no business spraying Kerberos at a DC.
- [ ] New local accounts, changed admin passwords, or
      configuration exports outside change windows.

## 4. Blast radius
- [ ] A voice appliance compromise reaches call metadata,
      voicemail, and — via the Kerberos pattern above — a
      path toward domain credentials. Any §3 hit escalates
      to the identity team, not just the voice team.
- [ ] Rotate appliance admin credentials and any SIP/trunk
      secrets if §3 hits; review DC logs for the appliance's
      source address across the full window.

## Correlation
- [ ] AWV reachable + any §3 artifact → incident
- [ ] AWV restricted + KB applied and dated + clean hunt →
      document and close, with a revisit date for the fix
- [ ] AWV reachable, hunt clean → exposure remains; the
      hardening, not the hunt, is what closes it
