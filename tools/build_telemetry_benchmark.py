#!/usr/bin/env python3
"""Build ground-truth labeled noisy telemetry replay packs for the browser Sigma FP Benchmark.

Reads 02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json +
sample_cloudtrail_noisy.truth.json and combines them with a synthetic KEV web-exploit
+ benign-noise replay pack into web/data/telemetry-benchmarks.json.

Usage: python3 tools/build_telemetry_benchmark.py --write
Stdlib only. Deterministic output.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CT_NOISY = ROOT / "02-python-ioc-analyzer" / "sample_data" / "sample_cloudtrail_noisy.json"
CT_TRUTH = ROOT / "02-python-ioc-analyzer" / "sample_data" / "sample_cloudtrail_noisy.truth.json"
OUT_JSON = ROOT / "web" / "data" / "telemetry-benchmarks.json"


def build_cloudtrail_pack() -> dict:
    raw = json.loads(CT_NOISY.read_text(encoding="utf-8"))
    records = raw.get("Records", raw) if isinstance(raw, dict) else raw
    truth = json.loads(CT_TRUTH.read_text(encoding="utf-8"))
    mal_ips = set(truth.get("malicious_ips", []))
    mal_actors = set(truth.get("malicious_actors", []))
    look_alikes = truth.get("look_alikes", {})

    labeled = []
    skipped_malformed = 0
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            skipped_malformed += 1
            continue
        ip = str(rec.get("sourceIPAddress", ""))
        actor = str((rec.get("userIdentity") or {}).get("userName", ""))
        is_mal = (ip in mal_ips) or (actor in mal_actors)
        reason = ""
        if is_mal:
            parts = []
            if ip in mal_ips:
                parts.append(f"malicious IP {ip}")
            if actor in mal_actors:
                parts.append(f"compromised actor {actor}")
            reason = " + ".join(parts)
        else:
            for k, desc in look_alikes.items():
                if k in ip or k in actor:
                    reason = f"benign look-alike: {desc}"
                    break
            if not reason:
                reason = "normal baseline activity"

        row = dict(rec)
        row["_id"] = f"ct-{idx + 1:03d}"
        row["_label"] = "malicious" if is_mal else "benign"
        row["_reason"] = reason
        labeled.append(row)

    # Keep all malicious records, all benign look-alike / high-risk-event records, plus 180 deterministic baseline records for fast browser loading
    mal_rows = [r for r in labeled if r["_label"] == "malicious"]
    interesting_benign = [
        r for r in labeled
        if r["_label"] == "benign" and (
            r["_reason"].startswith("benign look-alike")
            or r.get("eventName") in ("StopLogging", "AttachUserPolicy", "AttachRolePolicy", "CreateAccessKey", "RunInstances", "ConsoleLogin")
        )
    ]
    seen_ids = {r["_id"] for r in mal_rows} | {r["_id"] for r in interesting_benign}
    baseline_benign = [r for r in labeled if r["_id"] not in seen_ids][:180]
    labeled = mal_rows + interesting_benign + baseline_benign
    labeled.sort(key=lambda r: r["_id"])
    mal_count = len(mal_rows)
    return {
        "id": "cloudtrail-noisy",
        "title": "AWS CloudTrail Noisy Attack Replay",
        "description": (
            "Real noisy synthetic CloudTrail dataset from 02-python-ioc-analyzer with "
            "malicious brute-force, privilege escalation, and StopLogging attacks interleaved "
            "with benign look-alikes (KeyRotationLambda, terraform-ci, AutoScaling, shared office NAT)."
        ),
        "source": "02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json",
        "totalRecords": len(labeled),
        "skippedMalformed": skipped_malformed,
        "maliciousCount": mal_count,
        "benignCount": len(labeled) - mal_count,
        "starterYaml": """title: High-Risk CloudTrail IAM & Logging Tampering (Tunable)
id: custom-cloudtrail-tampering
level: high
detection:
  selection_events:
    eventName:
      - StopLogging
      - AttachUserPolicy
      - CreateAccessKey
      - RunInstances
  filter_autoscaling:
    sourceIPAddress:
      - autoscaling.amazonaws.com
  filter_assumed_roles:
    userIdentity.arn|contains:
      - KeyRotationLambda
      - terraform-ci
  condition: selection_events and not filter_autoscaling and not filter_assumed_roles
""",
        "records": labeled,
    }


def build_kev_web_pack() -> dict:
    records = [
        # 6 malicious KEV-style web exploit events
        {"_id": "web-001", "_label": "malicious", "_reason": "CVE-2026-21589 Atlassian :: path traversal", "cs-method": "GET", "cs-uri-stem": "/s/123/_/;/WEB-INF/web.xml", "cs-uri-query": "path=::/etc/passwd", "sc-status": 200, "cs-user-agent": "python-requests/2.31.0", "c-ip": "203.0.113.71"},
        {"_id": "web-002", "_label": "malicious", "_reason": "CVE-2026-110447 Nextcloud CODE SSRF probe", "cs-method": "POST", "cs-uri-stem": "/apps/richdocumentscode/proxy.php", "cs-uri-query": "req=http://169.254.169.254/latest/meta-data/", "sc-status": 200, "cs-user-agent": "curl/8.5.0", "c-ip": "203.0.113.72"},
        {"_id": "web-003", "_label": "malicious", "_reason": "Node-RED unauth POST /flows exec injection", "cs-method": "POST", "cs-uri-stem": "/flows", "cs-uri-query": "type=exec&cmd=id>/tmp/pwn", "sc-status": 200, "cs-user-agent": "Go-http-client/1.1", "c-ip": "198.51.100.91"},
        {"_id": "web-004", "_label": "malicious", "_reason": "PHP webshell upload to public uploads dir", "cs-method": "POST", "cs-uri-stem": "/uploads/cache_shell.php", "cs-uri-query": "cmd=whoami", "sc-status": 200, "cs-user-agent": "python-urllib/3.12", "c-ip": "203.0.113.73"},
        {"_id": "web-005", "_label": "malicious", "_reason": "Path traversal targeting /etc/shadow", "cs-method": "GET", "cs-uri-stem": "/cgi-bin/../../etc/shadow", "cs-uri-query": "download=1", "sc-status": 200, "cs-user-agent": "curl/8.4.0", "c-ip": "203.0.113.74"},
        {"_id": "web-006", "_label": "malicious", "_reason": "Edge appliance admin API command injection", "cs-method": "POST", "cs-uri-stem": "/api/v1/system/ping", "cs-uri-query": "host=127.0.0.1;cat+/etc/passwd", "sc-status": 500, "cs-user-agent": "Mozilla/5.0 (compatible; ExpBot/1.0)", "c-ip": "198.51.100.92"},
        # 18 realistic benign look-alike / noise records
        {"_id": "web-007", "_label": "benign", "_reason": "benign look-alike: internal HealthCheck hitting /flows", "cs-method": "GET", "cs-uri-stem": "/flows", "cs-uri-query": "health=1", "sc-status": 200, "cs-user-agent": "HealthCheck/2.1", "c-ip": "10.0.0.5"},
        {"_id": "web-008", "_label": "benign", "_reason": "benign look-alike: 404 internet background scanner", "cs-method": "GET", "cs-uri-stem": "/../../etc/passwd", "cs-uri-query": "", "sc-status": 404, "cs-user-agent": "Masscan/1.3", "c-ip": "192.0.2.88"},
        {"_id": "web-009", "_label": "benign", "_reason": "benign look-alike: normal admin reading /api/v1/system/ping", "cs-method": "GET", "cs-uri-stem": "/api/v1/system/ping", "cs-uri-query": "host=8.8.8.8", "sc-status": 200, "cs-user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X)", "c-ip": "10.0.1.12"},
        {"_id": "web-010", "_label": "benign", "_reason": "benign look-alike: Nextcloud normal document preview", "cs-method": "GET", "cs-uri-stem": "/apps/richdocumentscode/proxy.php", "cs-uri-query": "status=1", "sc-status": 200, "cs-user-agent": "Mozilla/5.0 (Windows NT 10.0)", "c-ip": "10.0.2.15"},
        {"_id": "web-011", "_label": "benign", "_reason": "benign look-alike: CI deploy script curling /health", "cs-method": "GET", "cs-uri-stem": "/health", "cs-uri-query": "", "sc-status": 200, "cs-user-agent": "curl/8.5.0", "c-ip": "10.0.0.20"},
        {"_id": "web-012", "_label": "benign", "_reason": "benign look-alike: Monitoring bot checking /uploads/logo.png", "cs-method": "GET", "cs-uri-stem": "/uploads/logo.png", "cs-uri-query": "", "sc-status": 200, "cs-user-agent": "UptimeRobot/2.0", "c-ip": "192.0.2.10"},
        {"_id": "web-013", "_label": "benign", "_reason": "benign look-alike: blocked 403 webshell probe", "cs-method": "POST", "cs-uri-stem": "/uploads/test.php", "cs-uri-query": "cmd=id", "sc-status": 403, "cs-user-agent": "python-requests/2.31.0", "c-ip": "192.0.2.99"},
        {"_id": "web-014", "_label": "benign", "_reason": "normal homepage visit", "cs-method": "GET", "cs-uri-stem": "/", "cs-uri-query": "", "sc-status": 200, "cs-user-agent": "Mozilla/5.0 (X11; Linux x86_64)", "c-ip": "198.51.100.14"},
        {"_id": "web-015", "_label": "benign", "_reason": "normal docs search with 'cmd' word in query", "cs-method": "GET", "cs-uri-stem": "/docs/search", "cs-uri-query": "q=cmd+reference", "sc-status": 200, "cs-user-agent": "Mozilla/5.0 (Windows NT 10.0)", "c-ip": "198.51.100.18"},
        {"_id": "web-016", "_label": "benign", "_reason": "normal login POST", "cs-method": "POST", "cs-uri-stem": "/login", "cs-uri-query": "next=/dashboard", "sc-status": 302, "cs-user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS)", "c-ip": "198.51.100.22"},
        {"_id": "web-017", "_label": "benign", "_reason": "normal static JS fetch", "cs-method": "GET", "cs-uri-stem": "/assets/app.js", "cs-uri-query": "v=20261230", "sc-status": 200, "cs-user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X)", "c-ip": "198.51.100.25"},
        {"_id": "web-018", "_label": "benign", "_reason": "normal API GET users", "cs-method": "GET", "cs-uri-stem": "/api/v1/users", "cs-uri-query": "limit=25", "sc-status": 200, "cs-user-agent": "Mozilla/5.0 (Windows NT 10.0)", "c-ip": "10.0.1.33"},
        {"_id": "web-019", "_label": "benign", "_reason": "normal robots.txt crawler", "cs-method": "GET", "cs-uri-stem": "/robots.txt", "cs-uri-query": "", "sc-status": 200, "cs-user-agent": "Googlebot/2.1", "c-ip": "192.0.2.50"},
        {"_id": "web-020", "_label": "benign", "_reason": "normal metrics scrape", "cs-method": "GET", "cs-uri-stem": "/metrics", "cs-uri-query": "", "sc-status": 200, "cs-user-agent": "Prometheus/2.54.0", "c-ip": "10.0.0.9"},
        {"_id": "web-021", "_label": "benign", "_reason": "benign 404 favicon", "cs-method": "GET", "cs-uri-stem": "/favicon.ico", "cs-uri-query": "", "sc-status": 404, "cs-user-agent": "Mozilla/5.0 (Windows NT 10.0)", "c-ip": "198.51.100.31"},
        {"_id": "web-022", "_label": "benign", "_reason": "benign look-alike: internal backup script using python-requests", "cs-method": "GET", "cs-uri-stem": "/api/v1/backups/status", "cs-uri-query": "", "sc-status": 200, "cs-user-agent": "python-requests/2.31.0", "c-ip": "10.0.0.44"},
        {"_id": "web-023", "_label": "benign", "_reason": "normal CSS fetch", "cs-method": "GET", "cs-uri-stem": "/css/style.css", "cs-uri-query": "", "sc-status": 200, "cs-user-agent": "Mozilla/5.0 (X11; Linux x86_64)", "c-ip": "198.51.100.39"},
        {"_id": "web-024", "_label": "benign", "_reason": "benign look-alike: 400 malformed proxy query", "cs-method": "POST", "cs-uri-stem": "/apps/richdocumentscode/proxy.php", "cs-uri-query": "req=invalid", "sc-status": 400, "cs-user-agent": "Mozilla/5.0", "c-ip": "10.0.2.19"},
    ]
    mal_count = sum(1 for r in records if r["_label"] == "malicious")
    return {
        "id": "kev-web-noisy",
        "title": "KEV Web-Exploit + Benign Noise Replay",
        "description": (
            "6 realistic KEV web exploitation patterns (Atlassian traversal, Nextcloud SSRF, "
            "Node-RED /flows exec, PHP webshell, edge command injection) interleaved with 18 "
            "benign look-alikes (HealthCheck, 403/404 blocked probes, CI curl, Prometheus)."
        ),
        "source": "tools/build_telemetry_benchmark.py (deterministic synthetic pack)",
        "totalRecords": len(records),
        "maliciousCount": mal_count,
        "benignCount": len(records) - mal_count,
        "starterYaml": """title: KEV Web Exploit Successful Response (Tunable)
id: custom-kev-web-exploit
level: high
detection:
  selection_status:
    sc-status:
      - 200
      - 500
  selection_traversal:
    cs-uri-stem|contains:
      - "/../"
      - "/WEB-INF/"
  selection_ssrf:
    cs-uri-query|contains:
      - "169.254.169.254"
      - "/etc/passwd"
      - "cmd="
  selection_flows_post:
    cs-method: POST
    cs-uri-stem: /flows
  filter_healthcheck:
    cs-user-agent|startswith:
      - "HealthCheck/"
  condition: selection_status and (selection_traversal or selection_ssrf or selection_flows_post) and not filter_healthcheck
""",
        "records": records,
    }



PAIR_PACKS = [
    ("pair-php2shell", "KEV pair: PHP2Shell Sysmon process creation (CVE-2026-109618 / CVE-2026-109619)",
     "php2shell-sysmon-sigma.yml", "php2shell-sysmon.jsonl",
     "Synthetic Sysmon-for-Linux events from the php2shell lab. Positives: a PHP web worker spawning a shell or curl. "
     "Benign look-alike: a legitimate application shell-out (pdftotext) from the worker, which this process-creation rule flags (1 FP by design; triage the command line)."),
    ("pair-zyxel-2022-0342", "KEV pair: Zyxel CGI authentication bypass (CVE-2022-0342)",
     "cve-2022-0342-zyxel-sigma.yml", "cve-2022-0342-zyxel.jsonl",
     "Synthetic Zyxel web logs. Positives: POST /cgi-bin/zysh-cgi (CISA Sigma 261471 request branch). "
     "Benign look-alikes: GET of the same CGI, login POST, config export POST."),
    ("pair-nemesiis-2026-142748", "KEV pair: NemesIIS ASP.NET path (CVE-2026-142748)",
     "cve-2026-142748-nemesiis-sigma.yml", "cve-2026-142748-nemesiis.jsonl",
     "Synthetic IIS logs. Positives: dot-directory segment with three or more dots plus a Unicode double quote (Corelight Suspicious_Path). "
     "Benign look-alikes: three-dot folder without quote, quote without dots, cookieless session URL, plain ../ probe."),
    ("pair-nextjs-2025-29927", "KEV pair: Next.js middleware bypass (CVE-2025-29927)",
     "cve-2025-29927-nextjs-sigma.yml", "cve-2025-29927-nextjs.jsonl",
     "Synthetic proxy logs that record request headers. Positives: external requests carrying x-middleware-subrequest (Vercel advisory workaround). "
     "Benign look-alikes: /admin without the header, 'middleware' in the URL path, another x-middleware-* header."),
    ("pair-grafana-2025-4123", "KEV pair: Grafana open redirect (CVE-2025-4123)",
     "cve-2025-4123-grafana-sigma.yml", "cve-2025-4123-grafana.jsonl",
     "Synthetic Grafana access logs. Positives: /public/ or /render/public/ with a backslash and parent-directory segments (discoverer write-up and Exploit-DB). "
     "Benign look-alikes: normal /public/ assets, .. without a backslash."),
    ("pair-iis-2026-105519", "KEV pair: IIS cookieless path equivalence (CVE-2026-105519)",
     "cve-2026-105519-iis-sigma.yml", "cve-2026-105519-iis.jsonl",
     "Synthetic IIS request lines. Positives: cookieless-style segment followed by /.. or backslash-.. immediately before ? (Microsoft Azure WAF rule CVE2026105519). "
     "Benign look-alikes: legitimate cookieless URLs, ..? without a cookieless segment."),
    ("pair-ivanti-2026-104935", "KEV pair: Ivanti Connect Secure X-DSCGI-PATH (CVE-2026-104935)",
     "cve-2026-104935-ivanti-sigma.yml", "cve-2026-104935-ivanti.jsonl",
     "Synthetic header-enriched ICS logs. Positives: welcome.cgi with X-DSCGI-PATH naming wu.cgi or /home/runtime/tmp/ (Volexity). "
     "Benign look-alikes: welcome.cgi without that header."),
    ("pair-ahsay-2026-105134", "KEV pair: AhsayCBS UpdateReceivers.do (CVE-2026-105134)",
     "cve-2026-105134-ahsay-sigma.yml", "cve-2026-105134-ahsay.jsonl",
     "Synthetic AhsayCBS access logs. Positives: requests to UpdateReceivers.do (Huntress). "
     "Benign look-alikes: other /api/json/ actions."),
    ("pair-ahsay-2026-105133", "KEV pair: AhsayCBS FromServlet bypass (CVE-2026-105133)",
     "cve-2026-105133-ahsay-sigma.yml", "cve-2026-105133-ahsay.jsonl",
     "Synthetic request-body logs. Positives: /*/api/json/*.do carrying FromServlet (Horizon3). "
     "Benign look-alikes: API calls without that field."),
    ("pair-vcenter-2026-123903", "KEV pair: vCenter failed SASL bind (CVE-2026-123903)",
     "cve-2026-123903-vcenter-sigma.yml", "cve-2026-123903-vcenter.jsonl",
     "Synthetic vmdird log lines. Positives: SASLSessionStep: sasl error or Method: SASL (log patterns quoted by Ostorlab). "
     "Benign look-alikes: successful binds and failed simple binds."),
    ("pair-movabletype-2026-125615", "KEV pair: Movable Type mt-wizard.cgi (CVE-2026-125615)",
     "cve-2026-125615-movabletype-sigma.yml", "cve-2026-125615-movabletype.jsonl",
     "Synthetic Movable Type access logs. Positives: requests to mt-wizard.cgi (Ostorlab; installer should not be reachable after setup). "
     "Benign look-alikes: mt.cgi and pages whose name merely contains wizard."),
    ("pair-exchange-2026-42897", "KEV pair: Exchange OWA stored XSS (CVE-2026-42897)",
     "cve-2026-42897-exchange-sigma.yml", "cve-2026-42897-exchange.jsonl",
     "Synthetic message bodies. Positives: data:image img with onload/onerror, a Base64 fragment, and eval(/atob(/Function( (Sublime Security rule). "
     "Benign look-alikes: inline images without script reassembly."),
    ("pair-iis2bleed-2026-145705", "KEV pair: iis2bleed Range header (CVE-2026-145705)",
     "cve-2026-145705-iis2bleed-sigma.yml", "cve-2026-145705-iis2bleed.jsonl",
     "Synthetic IIS logs with the Range header recorded. Positives: two open-ended byte ranges (Elastic Security Labs). "
     "Benign look-alikes: single ranges and closed ranges. The rule does not compare offsets."),
    ("pair-fortiweb-2026-142383", "KEV pair: FortiWeb GUI path confusion (CVE-2026-142383)",
     "cve-2026-142383-fortiweb-sigma.yml", "cve-2026-142383-fortiweb.jsonl",
     "Synthetic FortiWeb management logs. Positives: /cgi-bin/fwbcgi with %3f or /../ (public PoC detection note). "
     "Benign look-alikes: normal API calls and direct fwbcgi without those strings."),
]


def build_pair_packs() -> list[dict]:
    packs = []
    base = ROOT / "07-kev-hunting"
    for pid, title, rule, data, desc in PAIR_PACKS:
        rows = [json.loads(l) for l in (base / "samples" / "pairs" / data).read_text(encoding="utf-8").splitlines() if l.strip()]
        mal = sum(1 for r in rows if r["_label"] == "malicious")
        packs.append({
            "id": pid,
            "title": title,
            "description": desc,
            "source": f"07-kev-hunting/samples/pairs/{data}",
            "rule": f"07-kev-hunting/detect/{rule}",
            "totalRecords": len(rows),
            "maliciousCount": mal,
            "benignCount": len(rows) - mal,
            "starterYaml": (base / "detect" / rule).read_text(encoding="utf-8"),
            "records": rows,
        })
    return packs


def build_all() -> dict:
    return {
        "schemaVersion": "1.0",
        "packs": [build_cloudtrail_pack(), build_kev_web_pack()] + build_pair_packs(),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    payload = build_all()
    if args.write:
        OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
        OUT_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        for p in payload["packs"]:
            print(f"Pack {p['id']}: total={p['totalRecords']}, malicious={p['maliciousCount']}, benign={p['benignCount']}")
    else:
        print(json.dumps([{k: p[k] for k in ("id", "totalRecords", "maliciousCount", "benignCount")} for p in payload["packs"]], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
