#!/usr/bin/env python3
"""Generate deterministic valid seed corpus files for tlv_log_parser."""
import os
import struct

CORPUS_DIR = os.path.join(os.path.dirname(__file__), "..", "corpus")
os.makedirs(CORPUS_DIR, exist_ok=True)

def tlv(rtype: int, payload: bytes) -> bytes:
    return struct.pack(">BH", rtype, len(payload)) + payload

def packet(records: list[bytes]) -> bytes:
    return b"TLOG" + struct.pack(">BH", 1, len(records)) + b"".join(records)

seeds = {
    "seed_hostname.tlog": packet([tlv(0x01, b"web-sensor-01.local")]),
    "seed_message.tlog": packet([tlv(0x02, b"Accepted publickey for analyst")]),
    "seed_tags.tlog": packet([tlv(0x03, struct.pack(">H", 2) + b"auth" + b"prod")]),
    "seed_kv.tlog": packet([tlv(0x04, struct.pack(">BH", 3, 5) + b"env" + b"stage")]),
    "seed_full.tlog": packet([
        tlv(0x01, b"edge-fw-02"),
        tlv(0x02, b"TLS handshake complete"),
        tlv(0x03, struct.pack(">H", 1) + b"net"),
        tlv(0x04, struct.pack(">BH", 4, 3) + b"role" + b"ids"),
    ]),
}

for name, data in seeds.items():
    with open(os.path.join(CORPUS_DIR, name), "wb") as f:
        f.write(data)
print(f"Wrote {len(seeds)} seed files to {CORPUS_DIR}")
