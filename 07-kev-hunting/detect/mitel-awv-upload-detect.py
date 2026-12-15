#!/usr/bin/env python3
"""Mitel MiCollab AWV upload hunt (MISA-2026-0015): flag AWV conference-upload
exploitation patterns in a web access log and correlate per source IP.
Detection only.

Signals (see ../hunt-checklist-mitel-misa-2026-0015.md; Lupovis sensor
reporting, Dec 2026):
  UPLOAD_POST        POST to /awcuser/cgi-bin/vcs_conf_schedule or
                     /awcuser/cgi-bin/upload_new_docs (the AWV upload surface)
  INJECTION_PROBE    URI/query carrying $(, ${PWD, a backtick, ../ or a
                     sleep-timing probe against an AWV CGI
  NUPOINT_INJECT     NuPoint DWR RecordingUtils.installRecordingFile call
  ADMIN_COOKIE_GUESS burst of >=5 vcs_admin requests from one source
  SHELL_FETCH        GET of a script file under /awc/slides/ (or any .php
                     under /awc/)
  VERSION_PROBE      GET /ucs/micollab/version.json
Verdicts per IP:
  INCIDENT   upload POST (or injection probe) followed by a shell fetch
  SUSPICIOUS injection probe, NuPoint inject, or admin cookie guessing
  RECON      version probe or a lone upload POST
Allowlist: approved scanner / voice-admin IPs (document in report).
Limitation: a standard access log does not carry multipart file names, so
the filename-carried command ($( ... ) in the upload name, ../slides/
traversal) needs WAF or full-request capture to see directly. This detector
covers the URI-visible signals and the upload -> shell-fetch correlation.
The URI is percent-decoded once before matching.

Usage: python3 mitel-awv-upload-detect.py <access.log>
"""
import re
import sys
from urllib.parse import unquote

ALLOWLIST_IPS = {"10.0.5.8"}  # approved weekly vuln scanner
LOG = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) ')
UPLOAD = re.compile(r"^/awcuser/cgi-bin/(vcs_conf_schedule|upload_new_docs)$", re.I)
AWV_CGI = re.compile(r"^/awcuser/cgi-bin/", re.I)
INJECT = re.compile(r"(\$\(|%24%28|\$\{PWD|`|\.\./|sleep\s*\d)", re.I)
SHELL = re.compile(r"^/awc/(slides/[^/]+\.(php|sh|out|log)|[^/]+\.php)$", re.I)
VERSION = re.compile(r"^/ucs/micollab/version\.json$", re.I)
ADMIN = re.compile(r"^/awcuser/cgi-bin/vcs_admin", re.I)
NUPOINT = re.compile(r"RecordingUtils\.installRecordingFile", re.I)
ADMIN_BURST = 5


def analyze(path, stats=None):
    """Return {ip: {"verdict": str, "hits": [(lineno, ts, kind, status, uri)]}}.

    If *stats* is a dict it receives counters: lines, skipped_malformed.
    """
    hits, admin_counts = {}, {}
    stats = stats if stats is not None else {}
    stats.update(lines=0, skipped_malformed=0)
    with open(path, errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            stats["lines"] += 1
            m = LOG.match(line)
            if not m:
                stats["skipped_malformed"] += 1
                continue
            ip, ts, method, uri, status = m.groups()
            if ip in ALLOWLIST_IPS:
                continue
            decoded = unquote(uri)
            req_path = decoded.split("?", 1)[0].split("#", 1)[0]
            kind = None
            if NUPOINT.search(decoded):
                kind = "NUPOINT_INJECT"
            elif SHELL.search(req_path):
                kind = "SHELL_FETCH"
            elif AWV_CGI.search(req_path) and INJECT.search(decoded):
                kind = "INJECTION_PROBE"
            elif method == "POST" and UPLOAD.search(req_path):
                kind = "UPLOAD_POST"
            elif VERSION.search(req_path):
                kind = "VERSION_PROBE"
            elif ADMIN.search(req_path):
                admin_counts[ip] = admin_counts.get(ip, 0) + 1
                if admin_counts[ip] >= ADMIN_BURST:
                    kind = "ADMIN_COOKIE_GUESS"
            if kind:
                hits.setdefault(ip, []).append((n, ts, kind, status, uri))
    out = {}
    for ip, ip_hits in hits.items():
        kinds = {h[2] for h in ip_hits}
        if "SHELL_FETCH" in kinds and kinds & {"UPLOAD_POST", "INJECTION_PROBE"}:
            verdict = "INCIDENT"
        elif kinds & {"INJECTION_PROBE", "NUPOINT_INJECT", "ADMIN_COOKIE_GUESS"}:
            verdict = "SUSPICIOUS"
        else:
            verdict = "RECON"
        out[ip] = {"verdict": verdict, "hits": ip_hits}
    return out


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    stats = {}
    result = analyze(argv[1], stats)
    for ip in sorted(result):
        r = result[ip]
        print(f"{ip}: {r['verdict']}")
        for n, ts, kind, status, uri in r["hits"]:
            print(f"  line {n} [{ts}] {kind} {status} {uri}")
    print(f"lines={stats['lines']} skipped_malformed={stats['skipped_malformed']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
