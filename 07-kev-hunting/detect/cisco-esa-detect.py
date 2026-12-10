#!/usr/bin/env python3
"""Cisco Secure Email Gateway detector: flag the CVE-2026-131530 indicators
Cisco published for system_logs.

Detection / forensic-triage practice only — no exploit code, no header
payloads. Cisco has not published which SMTP headers carry the crafted
message, so this detector does not look for a header name.

Background (see ../hunt-checklist-cve-2026-131530.md): an unauthenticated
sender can hide code in certain SMTP headers. The Anti-Spam engine, before
3.13.3-118, can then run commands as root. Cisco's indicator of compromise
is a "System Security" line in system_logs, not a header string.

Log format (one event per line, see ../samples/cisco-esa-system.log):
  <ISO-8601 UTC ts> <appliance> <message>

Signals (per appliance):
  COMPROMISE_INDICATOR   message contains the published sentence
                         "System Security: Suspected compromise indicator
                         was found."
  SCAN_INCOMPLETE        message contains the published sentence
                         "System Security: Security scan did not complete."
The published clean sentence ("No compromise indicator was found.") never
fires. Ordinary mail-log lines never fire. A version string never fires:
the version check is a scope step in the checklist, not a log IOC.

Verdicts per appliance:
  INCIDENT     any COMPROMISE_INDICATOR line
  SUSPICIOUS   any SCAN_INCOMPLETE line, and no compromise line
Lines that are not events are skipped and counted.

Usage: python3 cisco-esa-detect.py <system.log>
"""
import sys
from datetime import datetime

COMPROMISE = "System Security: Suspected compromise indicator was found."
INCOMPLETE = "System Security: Security scan did not complete."
TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _parse_ts(ts):
    try:
        return datetime.strptime(ts, TIME_FMT)
    except (ValueError, TypeError):
        return None


def analyze(path, stats=None):
    """Return {appliance: {"verdict": str, "hits": [(lineno, ts, kind, detail)]}}.

    If *stats* is a dict it receives counters: lines, skipped_malformed.
    """
    hits = {}
    stats = stats if stats is not None else {}
    stats.update(lines=0, skipped_malformed=0)
    with open(path, errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            stats["lines"] += 1
            parts = line.split(None, 2)
            if len(parts) < 3:
                stats["skipped_malformed"] += 1
                continue
            ts = _parse_ts(parts[0])
            host = parts[1]
            message = parts[2].strip()
            kind = None
            detail = ""
            if COMPROMISE in message:
                kind = "COMPROMISE_INDICATOR"
                detail = "vendor compromise indicator in system_logs"
            elif INCOMPLETE in message:
                kind = "SCAN_INCOMPLETE"
                detail = "vendor security scan did not complete"
            if kind:
                hits.setdefault(host, []).append((n, ts, kind, detail))
    result = {}
    for host, hs in hits.items():
        kinds = {h[2] for h in hs}
        verdict = "INCIDENT" if "COMPROMISE_INDICATOR" in kinds else "SUSPICIOUS"
        result[host] = {"verdict": verdict, "hits": hs}
    return result


def main(path):
    stats = {}
    res = analyze(path, stats)
    if not res:
        print("no findings")
    for host, r in sorted(res.items()):
        print(f"[{r['verdict']}] {host} ({len(r['hits'])} hits):")
        for n, ts, kind, detail in r["hits"]:
            print(f"  L{n} {ts} {kind:<22} {detail[:110]}")
    if stats["skipped_malformed"]:
        print(f"note: {stats['skipped_malformed']} malformed line(s) skipped")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/dev/stdin")
