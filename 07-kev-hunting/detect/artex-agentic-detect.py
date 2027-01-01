#!/usr/bin/env python3
"""ARTEX detector: flag agentic attack framework traffic in a proxy log and
correlate it per source address.

Detection / hunting practice only — no exploit code, no scanning for
exposed consoles.

Background (see ../hunt-checklist-artex-agentic-attacks.md): ARTEX is a Go
planner-and-worker agentic attack framework (AntiFox is the same code
renamed) reported in intrusions since August 2026. There is no CVE for the
framework itself, so there is no CISA KEV entry. This is a small slice of
the published markers for that framework — the 572-indicator feed was not
imported. A single line can carry more than one marker (for example a
branded user agent and a framework key header on the same request), so one
line may produce several hits.

Log format (one event per line, see ../samples/artex-proxy.log):
  <ISO-8601 UTC ts> <proxy> <src IP> <METHOD> <URI> ua="..." headers="..." dstport=...

Signals (all per source address):
  ARTEX_UA            User agent starting "artex-" (artex-pentest/1.0, the
                      per-role form artex-<role>/1.0, artex-auth-pentest
                      per the FBI PSA), "antifox-"
                      (antifox-enrich/1.0, antifox-selfupdate), "norma/0.4",
                      or "spa-api-recon". A careful operator can change
                      these, so absence of a marker does not clear a host.
  ARTEX_KEY_HEADER    Request carrying an X-ARTX-KEY header. Legitimate
                      traffic to your applications does not send it.
  UNSIGNED_JWT_PROBE  URI carrying an unsigned-JWT marker: a base64
                      {"alg":"none"} header (eyJhbGciOiJub25l) or an
                      alg/none pair in the query string. Normal JWTs are
                      signed; an alg:none token is a probe, not a credential.
  ARTEX_FILENAME      URI path or file name carrying an artex/artx token
                      (FBI PSA indicator). Weak alone; supporting marker
                      next to a branded user agent.
  CONSOLE_PORT        Connection to destination port 8788, the AntiFox
                      unauthenticated recording proxy. Weak on its own —
                      port 8788 is not reserved — so it only ever counts as
                      a supporting marker, never as an incident by itself.
Behavior habits (per source address, from the habit list on
https://stopartex.com/ttps, updated 1 Jan 2027; a match is a hunt lead, not
proof, because other AI tools share some of these habits):
  BURST_THEN_PAUSE      At least two cycles of 2-14 requests 0.5-1.5 s apart,
                        each followed by a pause of 25-31 s (Unit 42,
                        11 Nov 2026). Gap bounds around "about a second" are
                        this lab's choice.
  NOT_FOUND_CALIBRATION A path or query with a made-up name starting "zz" or
                        containing "nonexistent", followed within 10 s by at
                        least two other requests (Unit 42, 30 Oct 2026;
                        Datadog; Wiz). The 10 s window is this lab's choice.
  STEP_NUMBER_TOKEN     Rising intent-style IDs i<3-6 digits> in paths, queries
                        or user agents, or an artex/artx name token (Wiz,
                        25 Nov 2026; AWS, 18 Dec 2026). A single ID is listed
                        but is weak alone.
  WRITE_THEN_DELETE     PUT/POST/PATCH followed by DELETE of the same path in
                        under 1 s (Google Threat Intelligence, 30 Oct 2026:
                        tiny test blob written and deleted in ~330-400 ms).
  WRITE_THEN_READBACK   A write followed by a GET of the same path within 2 s
                        (Unit 42, 30 Oct 2026: read-back within one to two
                        seconds).
  NEAR_IDENTICAL_RETRY  Three or more failing requests (status >= 400) to
                        near-identical targets, each within 10 s of the last
                        (Google Threat Intelligence; FBI, 13 Nov 2026).
                        Needs a status field; skipped when the log has none.
  DUPLICATE_REQUESTS    The same write method and URI at least twice, each pair
                        within 1 s, at least two such pairs (FBI, 13 Nov 2026:
                        sub-agents generating duplicate requests).
Behavior habits never raise a verdict to INCIDENT by themselves.
Verdicts per source address (signals within 60 minutes of each other):
  INCIDENT       ARTEX_UA plus any other signal kind on the same source
                 within 60 minutes
  SUSPICIOUS     any signal kind on the source, without that correlation
  BEHAVIOR       only behavior habits, no marker signal, and at least one
                 strong habit (calibration probe, write-then-delete, rising
                 step IDs) or two supporting habits
  BEHAVIOR_WEAK  a single supporting habit only (common in ordinary use)
Benign by design: normal browser traffic, authenticated API calls, and
ordinary destination ports never match. Lines that are not events are
skipped and counted.

Usage: python3 artex-agentic-detect.py <proxy.log>
"""
import re
import sys
from datetime import datetime, timedelta

UA_PATTERNS = (
    re.compile(r"artex-[a-z0-9_-]+/1\.0", re.I),
    re.compile(r"antifox-[a-z0-9_-]+/1\.0", re.I),
    re.compile(r"norma/0\.4", re.I),
    re.compile(r"spa-api-recon", re.I),
    re.compile(r"artex-auth-pentest", re.I),
)
FILENAME_PATTERN = re.compile(r"(?<![a-z0-9])(?:artex|artx)(?![a-z0-9])", re.I)
JWT_PATTERNS = (
    re.compile(r"eyJhbGciOiJub25l", re.I),          # base64 of {"alg":"none"
    re.compile(r"alg%22%3A%22none", re.I),          # URL-encoded "alg":"none"
    re.compile(r'alg["\']?\s*[:=]\s*["\']?none', re.I),
)
TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"

# Behavior-habit settings. Published bounds are cited in the docstring;
# "lab" marks this lab's own operational choice.
SHORT_GAP = (0.5, 1.5)     # lab: "about a second apart"
PAUSE = (25.0, 31.0)      # Unit 42
BURST_MAX = 14            # Unit 42
FOLLOW_S = 10.0           # lab: "within seconds"
DELETE_S = 1.0            # lab: under 1 s
READBACK_S = 2.0          # Unit 42
RETRY_S = 10.0            # lab
DUP_S = 1.0               # lab
STEP_TOKEN = re.compile(r"(?:^|[^a-z0-9])i(\d{3,6})(?![0-9])", re.I)
NAME_PREFIX = re.compile(r"(?:^|[^a-z])(artex|artx)", re.I)
CALIBRATION = re.compile(r"(?:^|[/_\-.@=])zz|(?:nonexistent|notexist|no[-_]such)", re.I)
WRITE_METHODS = {"PUT", "POST", "PATCH"}
STATIC_ASSET = re.compile(r"\.(css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|map)$", re.I)
BEHAVIOR_KINDS = {"BURST_THEN_PAUSE", "NOT_FOUND_CALIBRATION", "STEP_NUMBER_TOKEN",
                  "WRITE_THEN_DELETE", "WRITE_THEN_READBACK", "NEAR_IDENTICAL_RETRY",
                  "DUPLICATE_REQUESTS"}
WINDOW = timedelta(minutes=60)


def _parse_ts(ts):
    for fmt in (TIME_FMT, "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            return datetime.strptime(ts, fmt)
        except (ValueError, TypeError):
            continue
    return None


def _edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _behavior_hits(events):
    """events: list of dicts (n, t seconds, method, uri, status, ua) for one source,
    sorted by time. Returns [(lineno, kind, detail)]."""
    out = []
    n = len(events)
    by_line = {e["n"]: e["dt"] for e in events}
    # burst-then-pause
    cycles = []
    i = 0
    while i < n - 1:
        j = i
        while j < n - 1 and SHORT_GAP[0] <= events[j + 1]["t"] - events[j]["t"] <= SHORT_GAP[1]:
            j += 1
        size = j - i + 1
        if j < n - 1:
            pause = events[j + 1]["t"] - events[j]["t"]
            if 2 <= size <= BURST_MAX and PAUSE[0] <= pause <= PAUSE[1]:
                cycles.append((events[j]["n"], f"{size} requests ~1 s apart, then a {pause:.1f} s pause"))
                i = j + 1
                continue
        i = j if j > i else i + 1
    if len(cycles) >= 2:
        out.append((cycles[0][0], "BURST_THEN_PAUSE",
                    f"{len(cycles)} burst-then-pause cycles: " + "; ".join(c[1] for c in cycles[:3])))
    # not-found calibration
    for i, e in enumerate(events):
        if not CALIBRATION.search(e["uri"]):
            continue
        later = sum(1 for k in range(i + 1, n)
                    if events[k]["t"] - e["t"] <= FOLLOW_S
                    and not CALIBRATION.search(events[k]["uri"]) and events[k]["uri"] != e["uri"])
        if later >= 2:
            out.append((e["n"], "NOT_FOUND_CALIBRATION",
                        f"made-up name {e['uri'][:60]!r}, then {later} other requests within {FOLLOW_S:.0f} s"))
    # step-number tokens
    ids = []
    for e in events:
        for m in STEP_TOKEN.finditer(e["uri"] + " " + e["ua"]):
            v = int(m.group(1))
            if not ids or ids[-1][1] != v:
                ids.append((e["n"], v))
    distinct = []
    for _, v in ids:
        if v not in distinct:
            distinct.append(v)
    if len(distinct) >= 2 and all(b > a for a, b in zip(distinct, distinct[1:])):
        out.append((ids[0][0], "STEP_NUMBER_TOKEN",
                    "rising intent-style IDs: " + ", ".join(f"i{v}" for v in distinct[:6])))
    elif distinct:
        out.append((ids[0][0], "STEP_NUMBER_TOKEN",
                    "intent-style ID(s), not rising: " + ", ".join(f"i{v}" for v in distinct[:6])))
    # write-then-delete / read-back
    for i, e in enumerate(events):
        if e["method"] not in WRITE_METHODS:
            continue
        for k in range(i + 1, n):
            o = events[k]
            dt = o["t"] - e["t"]
            if dt > READBACK_S:
                break
            if o["path"] != e["path"]:
                continue
            if o["method"] == "DELETE" and dt < DELETE_S:
                out.append((e["n"], "WRITE_THEN_DELETE",
                            f"{e['method']} then DELETE {e['path'][:50]} after {dt:.2f} s"))
            if o["method"] == "GET" and (o["status"] is None or o["status"] < 400):
                out.append((e["n"], "WRITE_THEN_READBACK",
                            f"{e['method']} then GET {e['path'][:50]} after {dt:.2f} s"))
    # near-identical retries after errors
    i = 0
    while i < n:
        if events[i]["status"] is None or events[i]["status"] < 400:
            i += 1
            continue
        chain = [events[i]["uri"]]
        k = i
        while k < n - 1:
            m = k + 1
            while (m < n and events[m]["t"] - events[k]["t"] <= RETRY_S
                   and not (events[m]["status"] is not None and events[m]["status"] >= 400)):
                m += 1
            if (m >= n or events[m]["t"] - events[k]["t"] > RETRY_S
                    or events[m]["status"] is None or events[m]["status"] < 400):
                break
            a, b = events[k]["uri"], events[m]["uri"]
            d = _edit_distance(a, b)
            if d == 0 or d > max(2, int(0.3 * max(len(a), len(b)))):
                break
            chain.append(b)
            k = m
        if len(chain) >= 3:
            out.append((events[i]["n"], "NEAR_IDENTICAL_RETRY",
                        "near-identical failing requests: " + " -> ".join(c[:40] for c in chain[:4])))
        i = k + 1
    # duplicate requests
    dups = []
    for i, e in enumerate(events):
        if e["method"] == "GET":  # reloads / double-clicks are ordinary browser use
            continue
        for k in range(i + 1, n):
            if events[k]["t"] - e["t"] > DUP_S:
                break
            if events[k]["method"] == e["method"] and events[k]["uri"] == e["uri"]:
                dups.append(e)
                break
    if len(dups) >= 2:
        out.append((dups[0]["n"], "DUPLICATE_REQUESTS",
                    f"{len(dups)} duplicated requests within {DUP_S:.0f} s, e.g. {dups[0]['method']} {dups[0]['uri'][:50]}"))
    return [(ln, by_line[ln], kind, detail) for ln, kind, detail in out]


def analyze(path, stats=None):
    """Return {src: {"verdict": str, "hits": [(lineno, ts, kind, detail)]}}.

    If *stats* is a dict it receives counters: lines, skipped_malformed.
    """
    hits = {}  # src -> list of (lineno, datetime|None, kind, detail)
    events = {}  # src -> list of parsed events for behavior habits
    stats = stats if stats is not None else {}
    stats.update(lines=0, skipped_malformed=0)
    with open(path, errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            stats["lines"] += 1
            parts = line.split()
            if len(parts) < 5:
                stats["skipped_malformed"] += 1
                continue
            ts = _parse_ts(parts[0])
            src = parts[2]
            uri = parts[4]
            ua_m = re.search(r'ua="([^"]*)"', line)
            ua = ua_m.group(1) if ua_m else ""
            hdr_m = re.search(r'headers="([^"]*)"', line)
            headers = hdr_m.group(1) if hdr_m else ""
            port_m = re.search(r"dstport=(\d+)", line)
            port = port_m.group(1) if port_m else ""
            status_m = re.search(r"status=(\d{3})", line)
            if ts is not None:
                events.setdefault(src, []).append({
                    "n": n, "t": ts.timestamp() if ts.tzinfo else (ts - datetime(1970, 1, 1)).total_seconds(),
                    "dt": ts, "method": parts[3].upper(), "uri": uri, "path": uri.split("?", 1)[0],
                    "status": int(status_m.group(1)) if status_m else None, "ua": ua,
                })
            found = []
            if any(p.search(ua) for p in UA_PATTERNS):
                found.append(("ARTEX_UA", f"branded user agent: {ua[:60]!r}"))
            if "x-artx-key" in headers.lower():
                found.append(("ARTEX_KEY_HEADER", "request carries X-ARTX-KEY header"))
            if any(p.search(uri) for p in JWT_PATTERNS):
                found.append(("UNSIGNED_JWT_PROBE", "URI carries unsigned alg:none JWT marker"))
            if FILENAME_PATTERN.search(uri):
                found.append(("ARTEX_FILENAME",
                              f"URI carries artex/artx file-name token: {uri[:60]!r}"))
            if port == "8788":
                found.append(("CONSOLE_PORT", "connection to destination port 8788 (AntiFox recording proxy)"))
            for kind, detail in found:
                hits.setdefault(src, []).append((n, ts, kind, detail))
    for src, evs in events.items():
        evs.sort(key=lambda e: (e["t"], e["n"]))
        for lineno, ts, kind, detail in _behavior_hits(evs):
            hits.setdefault(src, []).append((lineno, ts, kind, detail))
    result = {}
    for src, hs in hits.items():
        kinds = {h[2] for h in hs}
        marker_kinds = kinds - BEHAVIOR_KINDS
        correlated = False
        if "ARTEX_UA" in kinds and len(kinds) >= 2:
            uas = [h for h in hs if h[2] == "ARTEX_UA"]
            others = [h for h in hs if h[2] != "ARTEX_UA"]
            for u in uas:
                for o in others:
                    if u[1] is not None and o[1] is not None:
                        if abs(o[1] - u[1]) <= WINDOW:
                            correlated = True
                            break
                    else:
                        correlated = True
                        break
                if correlated:
                    break
        if correlated:
            verdict = "INCIDENT"
        elif marker_kinds:
            verdict = "SUSPICIOUS"
        else:
            strong = {h[2] for h in hs if h[2] in ("NOT_FOUND_CALIBRATION", "WRITE_THEN_DELETE")}
            strong |= {h[2] for h in hs if h[2] == "STEP_NUMBER_TOKEN" and "rising" in h[3] and "not rising" not in h[3]}
            supporting = {h[2] for h in hs if h[2] in BEHAVIOR_KINDS} - strong
            verdict = "BEHAVIOR" if (strong or len(supporting) >= 2) else "BEHAVIOR_WEAK"
        result[src] = {"verdict": verdict, "hits": hs}
    return result


def main(path):
    stats = {}
    res = analyze(path, stats)
    if not res:
        print("no findings")
    for src, r in sorted(res.items()):
        print(f"[{r['verdict']}] {src} ({len(r['hits'])} hits):")
        for n, ts, kind, detail in sorted(r["hits"], key=lambda h: h[0]):
            print(f"  L{n} {ts} {kind:<20} {detail[:110]}")
    if stats["skipped_malformed"]:
        print(f"note: {stats['skipped_malformed']} malformed line(s) skipped")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/dev/stdin")
