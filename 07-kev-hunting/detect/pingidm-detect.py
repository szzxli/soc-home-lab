#!/usr/bin/env python3
"""PingIDM detector: flag the CVE-2026-80325 / CVE-2026-80326 hunt signals
in a normalized PingIDM audit log and correlate them per IDM server.

Detection / forensic-triage practice only — no exploit code, no payloads.

Background (see ../hunt-checklist-cve-2026-80325.md): CVE-2026-80325 lets an
authenticated user use policy object validation to execute arbitrary scripts
on the IDM server; CVE-2026-80326 lets a lower-privileged user bypass
field-level access controls through managed object copying. Detection keys
on documented behaviour, not request shapes.

Log format (one event per line, see ../samples/pingidm-audit.log):
  <ISO-8601 UTC ts> <IDM host> <EVENT> key=value ...

Signals (all per IDM host):
  POLICY_SCRIPT_EXEC     POLICY_VALIDATE by role=low-priv with
                         result=script-executed. Admin validation and
                         validation with no script execution never fire.
  FIELD_CONTROL_BYPASS   MANAGED_OBJECT_COPY by role=low-priv touching
                         fields=restricted with result=success. Public-field
                         copies and admin copies never fire.
  SELF_PRIVILEGE_GRANT   PRIVILEGE_GRANT where actor == target. An admin
                         granting another user never fires.
  IDM_SHELL_CHILD        IDM_CHILD whose process is a shell or a network
                         tool (/bin/sh, /bin/bash, curl, wget, nc).
Verdicts per IDM host (signals within 60 minutes of each other):
  INCIDENT       IDM_SHELL_CHILD on its own, or two distinct signal kinds
                 on the same host within 60 minutes
  SUSPICIOUS     any signal kind on the host, without that correlation
Benign by design: admin policy validation, public-field copies, and admins
granting other users never match. Lines that are not events are skipped
and counted.

Usage: python3 pingidm-detect.py <pingidm-audit.log>
"""
import re
import sys
from datetime import datetime, timedelta

SHELL_TOOLS = re.compile(r"(^|/)(sh|bash|dash|zsh|curl|wget|nc|ncat|socat)$")
TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"
WINDOW = timedelta(minutes=60)


def _parse_ts(ts):
    try:
        return datetime.strptime(ts, TIME_FMT)
    except (ValueError, TypeError):
        return None


def _field(line, name):
    m = re.search(rf"(?:^|\s){name}=(\S+)", line)
    return m.group(1) if m else ""


def analyze(path, stats=None):
    """Return {host: {"verdict": str, "hits": [(lineno, ts, kind, detail)]}}.

    If *stats* is a dict it receives counters: lines, skipped_malformed.
    """
    hits = {}  # host -> list of (lineno, datetime|None, kind, detail)
    stats = stats if stats is not None else {}
    stats.update(lines=0, skipped_malformed=0)
    with open(path, errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            stats["lines"] += 1
            parts = line.split()
            if len(parts) < 3:
                stats["skipped_malformed"] += 1
                continue
            ts = _parse_ts(parts[0])
            host = parts[1]
            event = parts[2]
            actor = _field(line, "actor")
            role = _field(line, "role")
            kind = None
            detail = ""
            if (event == "POLICY_VALIDATE" and role == "low-priv"
                    and _field(line, "result") == "script-executed"):
                kind = "POLICY_SCRIPT_EXEC"
                detail = f"low-privileged policy validation executed a script: {actor}"
            elif (event == "MANAGED_OBJECT_COPY" and role == "low-priv"
                    and _field(line, "fields") == "restricted"
                    and _field(line, "result") == "success"):
                kind = "FIELD_CONTROL_BYPASS"
                detail = f"low-privileged copy touched restricted fields: {actor}"
            elif event == "PRIVILEGE_GRANT" and actor and actor == _field(line, "target"):
                kind = "SELF_PRIVILEGE_GRANT"
                detail = f"actor granted privileges to themselves: {actor}"
            elif event == "IDM_CHILD":
                proc = _field(line, "process")
                if proc and SHELL_TOOLS.search(proc):
                    kind = "IDM_SHELL_CHILD"
                    detail = f"IDM server spawned shell/network tool: {proc}"
            if kind:
                hits.setdefault(host, []).append((n, ts, kind, detail))
    result = {}
    for host, hs in hits.items():
        kinds = {h[2] for h in hs}
        correlated = "IDM_SHELL_CHILD" in kinds
        if not correlated and len(kinds) >= 2:
            for i in hs:
                for o in hs:
                    if i[2] == o[2]:
                        continue
                    if i[1] is not None and o[1] is not None:
                        if abs(o[1] - i[1]) <= WINDOW:
                            correlated = True
                            break
                    else:
                        # Untimestamped signals on the same host still count.
                        correlated = True
                        break
                if correlated:
                    break
        verdict = "INCIDENT" if correlated else "SUSPICIOUS"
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
