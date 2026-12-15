#!/usr/bin/env python3
"""Convert Zeek dns.log into the transaction format read by
cve-2026-151937-detect.py. Detection support only.

Zeek logs one dns.log line per transaction, pairing a query with its
response. The DrayTek detector wants one line per packet direction:

  ts src_ip src_port dst_ip dst_port proto qr qname qtype resp_bytes

Mapping:
  - Normal transaction (id.resp_p == 53): emit the query (Q) at ts and,
    when Zeek saw a response (rcode present), the response (R) at
    ts + rtt.
  - Unsolicited shape (id.orig_p == 53, id.resp_p != 53): the first
    packet Zeek saw was a response, so no query exists to pair. Emit a
    single R line. A response that arrives at a destination port its
    query did not use lands here too: Zeek cannot pair it, so on the
    Zeek path it reads as UNSOLICITED_RESPONSE where a packet log
    would say PORT_MISMATCH.

Response size: dns.log carries no byte count. Pass conn.log as the
second argument to fill resp_bytes from the matching uid
(resp_ip_bytes, or orig_ip_bytes for the unsolicited shape). Those are
wire bytes including IP/UDP headers, so they overstate the DNS payload
slightly; treat the detector's 1232-byte line as approximate on this
path. Without conn.log, resp_bytes is 0 and OVERSIZED_RESPONSE cannot
fire -- the spoofing signals still work.

Input may be Zeek TSV (with #fields header) or Zeek JSON lines, for
both logs. Output is sorted by time, queries before responses within
the same second, so the detector sees each query before its response.

Usage:
  python3 zeek-dns-to-transactions.py dns.log [conn.log] > dns-tx.log
  python3 cve-2026-151937-detect.py dns-tx.log
"""
import json
import sys
from datetime import datetime, timezone


def _rows(path):
    """Yield dicts from a Zeek TSV or JSON-lines log."""
    fields = None
    with open(path, errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.split("\t")[1:] if "\t" in line else line.split()[1:]
                continue
            if line.lstrip().startswith("{"):
                try:
                    yield json.loads(line)
                except ValueError:
                    continue
                continue
            if fields is None:
                continue
            parts = line.split("\t")
            if len(parts) != len(fields):
                continue
            yield dict(zip(fields, parts))


def _get(row, *names):
    for name in names:
        val = row.get(name)
        if val not in (None, "", "-"):
            return val
    return None


def _num(val, cast=float):
    try:
        return cast(val)
    except (TypeError, ValueError):
        return None


def _iso(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _conn_sizes(path):
    """Map uid -> (orig_ip_bytes, resp_ip_bytes) from conn.log."""
    sizes = {}
    if not path:
        return sizes
    for row in _rows(path):
        uid = _get(row, "uid")
        if uid is None:
            continue
        orig = _num(_get(row, "orig_ip_bytes", "orig_bytes"), int)
        resp = _num(_get(row, "resp_ip_bytes", "resp_bytes"), int)
        sizes[uid] = (orig or 0, resp or 0)
    return sizes


def convert(dns_path, conn_path=None):
    """Return detector-format lines for a Zeek dns.log."""
    sizes = _conn_sizes(conn_path)
    events = []  # (epoch, qr_order, line)
    for row in _rows(dns_path):
        ts = _num(_get(row, "ts"))
        orig_h = _get(row, "id.orig_h")
        orig_p = _num(_get(row, "id.orig_p"), int)
        resp_h = _get(row, "id.resp_h")
        resp_p = _num(_get(row, "id.resp_p"), int)
        if None in (ts, orig_h, orig_p, resp_h, resp_p):
            continue
        proto = (_get(row, "proto") or "udp").lower()
        qname = _get(row, "query") or "-"
        qtype = _get(row, "qtype_name") or "-"
        orig_bytes, resp_bytes = sizes.get(_get(row, "uid") or "", (0, 0))
        if orig_p == 53 and resp_p != 53:
            line = (f"{_iso(ts)} {orig_h} 53 {resp_h} {resp_p} {proto} "
                    f"R {qname} {qtype} {orig_bytes}")
            events.append((ts, 1, line))
            continue
        qline = (f"{_iso(ts)} {orig_h} {orig_p} {resp_h} {resp_p} "
                 f"{proto} Q {qname} {qtype} 0")
        events.append((ts, 0, qline))
        if _get(row, "rcode_name") is None and _get(row, "answers") is None:
            continue  # query Zeek never saw answered
        rtt = _num(_get(row, "rtt")) or 0.0
        rts = ts + rtt
        rline = (f"{_iso(rts)} {resp_h} {resp_p} {orig_h} {orig_p} "
                 f"{proto} R {qname} {qtype} {resp_bytes}")
        events.append((rts, 1, rline))
    events.sort(key=lambda e: (e[0], e[1]))
    return [line for _ts, _qr, line in events]


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__)
        return 2
    for line in convert(argv[1], argv[2] if len(argv) == 3 else None):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
