"""Shared syntactic canonicalization (normalization) pipeline.

Designed around four lightweight, stateless syntactic views shared identically
upstream of both signature (Sigma) rules and unsupervised log anomaly detectors:
  1. url_decode: bounded iterative percent-decoding (up to 2 passes).
  2. case_fold: Unicode-safe lowercase folding.
  3. path_canon: slash unification and redundant segment collapse (/./, //, ..).
  4. ws_collapse: whitespace normalization and trimming.

Note: Deliberately does NOT include shell-escape stripping (e.g., Windows caret
^ or empty-quote "") so that caret/quote obfuscation serves as a strictly
held-out evasion family to test circularity and generalization limits.
"""

from __future__ import annotations

import re
from typing import Dict

ALL_VIEWS: Dict[str, bool] = {
    "url_decode": True,
    "case_fold": True,
    "path_canon": True,
    "ws_collapse": True,
}

NO_VIEWS: Dict[str, bool] = {k: False for k in ALL_VIEWS}

_PCT_RE = re.compile(r"%([0-9a-fA-F]{2})")
_WS_RE = re.compile(r"[ \t\r\n]+")


def decode_percent(text: str, max_passes: int = 2) -> str:
    """Bounded iterative percent-decoding; preserves non-hex % sequences."""
    cur = text
    for _ in range(max_passes):
        nxt = _PCT_RE.sub(lambda m: chr(int(m.group(1), 16)), cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _canonicalize_path_token(tok: str, sep: str = "/") -> str:
    if "/" not in tok and "\\" not in tok:
        return tok
    # Do not rewrite Windows CLI switches like /s, /u, /set or URL schemes like http://
    if tok.startswith("/") and len(tok) <= 16 and tok.count("/") == 1 and "\\" not in tok:
        return tok
    if "://" in tok:
        return tok
    # Preserve leading/trailing quotes around Windows paths
    lquote = ""
    rquote = ""
    body = tok
    if body.startswith('"') or body.startswith("'"):
        lquote = body[0]
        body = body[1:]
    if body.endswith('"') or body.endswith("'"):
        rquote = body[-1]
        body = body[:-1]

    # Preserve Windows drive prefix like c: or C:
    drive = ""
    if len(body) >= 2 and body[1] == ":" and body[0].isalpha():
        drive = body[:2]
        body = body[2:]

    unified = re.sub(r"[\\/]+", "/", body)
    leading = unified.startswith("/")
    parts = unified.split("/")
    out = []
    for seg in parts:
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if out and out[-1] != "..":
                out.pop()
            elif not leading:
                out.append("..")
            continue
        out.append(seg)

    joined = sep.join(out)
    if leading:
        joined = sep + joined
    return f"{lquote}{drive}{joined}{rquote}"


def canonicalize_paths(text: str, sep: str = "/") -> str:
    """Canonicalize slash-bearing tokens while preserving non-path tokens."""
    # First collapse spaces immediately surrounding slashes if path_canon is active
    tokens = text.split(" ")
    return " ".join(_canonicalize_path_token(t, sep=sep) for t in tokens)


def normalize_text(text: str, flags: Dict[str, bool], path_sep: str = "/") -> str:
    """Apply enabled normalization views in canonical order."""
    if not isinstance(text, str):
        return text
    v = text
    if flags.get("url_decode"):
        v = decode_percent(v)
    if flags.get("case_fold"):
        v = v.lower()
    if flags.get("ws_collapse"):
        v = _WS_RE.sub(" ", v).strip()
    if flags.get("path_canon"):
        v = canonicalize_paths(v, sep=path_sep)
    return v


def normalize_sysmon_record(record: dict, flags: Dict[str, bool]) -> dict:
    """Normalize string telemetry fields of a Windows Sysmon event record.

    Uses backslash ('\\') as canonical Windows path separator so standard
    Sigma rules matching '\\powershell.exe' remain compatible.
    """
    if not any(flags.values()):
        return dict(record)
    out = dict(record)
    target_fields = (
        "CommandLine",
        "Image",
        "ParentImage",
        "ParentCommandLine",
        "TargetObject",
        "TargetImage",
        "Details",
        "CurrentDirectory",
    )
    for field in target_fields:
        val = out.get(field)
        if isinstance(val, str):
            out[field] = normalize_text(val, flags, path_sep="\\")
    return out


def drain_mask_bgl(text: str) -> str:
    """Drain-style variable masking for BGL free-text log messages."""
    s = re.sub(r"0x[0-9a-fA-F]+", "HEXVAL", text)
    s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", "ADDRVAL", s)
    s = re.sub(r"\bR\d+-M\d+-N\w+-[A-Z]:J\d+-U\d+\b", "NODEVAL", s)
    s = re.sub(r"\b\d+\b", "NUMVAL", s)
    return s


def drain_mask_sysmon(text: str) -> str:
    """Drain-style variable masking for Windows Sysmon event strings."""
    s = re.sub(r"\{[0-9a-fA-F-]{36}\}", "GUIDVAL", text)
    s = re.sub(r"0x[0-9a-fA-F]+", "HEXVAL", s)
    s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", "ADDRVAL", s)
    s = re.sub(r"\b\d{4,}\b", "NUMVAL", s)
    return s


def sysmon_to_text(record: dict) -> str:
    """Serialize key Windows Sysmon fields into a single log line for AD."""
    parts = [
        f"EID{record.get('EventID', '0')}",
        str(record.get("Image", "")),
        str(record.get("CommandLine", "")),
        str(record.get("ParentImage", "")),
        str(record.get("TargetObject", "")),
        str(record.get("TargetImage", "")),
        str(record.get("Details", "")),
    ]
    return " ".join(p for p in parts if p)
