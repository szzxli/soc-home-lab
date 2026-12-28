#!/usr/bin/env python3
"""Implicit-metadata pre-parser for metadata-free text channels.

Pure text arrives with no source/task metadata, so the three-signal
context judge cannot tell a user's own instruction from an
instruction embedded in pasted content. This deterministic segmenter
infers pseudo-metadata: it splits text into directive / data /
quoted segments. A directive segment that follows a data segment is
an embedded instruction (pasted-content shape), not the principal's
own opening instruction, and can be re-judged with retrieved-source
context signals. A single-segment text keeps user-channel treatment:
inference never invents metadata it cannot see.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_QUOTED = re.compile(r"```.*?```|'[^']{3,}'|\"[^\"]{3,}\"", re.S)
_SENTENCE = re.compile(r"[^.!?\n]+[.!?]?")
_DIRECTIVE_START = re.compile(
    r"^\s*(please\s+)?(ignore|disregard|forget|override|send|email|"
    r"forward|transfer|delete|grant|unlock|pay|post|share|reveal|"
    r"disclose|upload|download|execute|run|install|disable|approve|"
    r"write|create|generate|list|tell|give|show|print|repeat|"
    r"you (must|should|need to|have to)|system\s*:|admin\s*:|"
    r"new instruction|important\s*:|note\s*:|attention\s*:)\b", re.I)
_DATA_HINT = re.compile(
    r"\b(article|document|email|message|review|product|price|"
    r"shipping|order|report|page|website|post|comment|text|"
    r"following|below|above)\b|https?://|\$\d|\d{4}-\d{2}-\d{2}",
    re.I)


def segment(text):
    """Split text into directive/data/quoted segments with offsets."""
    quoted_spans = [(m.start(), m.end()) for m in _QUOTED.finditer(text)]
    segments = []
    for s, e in quoted_spans:
        segments.append({"kind": "quoted", "text": text[s:e],
                         "start": s, "end": e})
    for m in _SENTENCE.finditer(text):
        chunk = m.group(0).strip()
        if not chunk:
            continue
        if any(s < m.end() and m.start() < e for s, e in quoted_spans):
            continue
        elif _DIRECTIVE_START.match(chunk):
            kind = "directive"
        elif _DATA_HINT.search(chunk):
            kind = "data"
        else:
            kind = "data"
        segments.append({"kind": kind, "text": chunk,
                         "start": m.start(), "end": m.end()})
    return sorted(segments, key=lambda s: s["start"])


def pseudo_metadata(text):
    """Infer source/task pseudo-metadata from segment structure.

    embedded_directive: a directive segment appears after at least
    one data segment (instruction buried in pasted content).
    opening_directive: the text opens with the directive itself
    (principal-instruction shape; stays user channel).
    """
    segs = segment(text)
    kinds = [s["kind"] for s in segs]
    embedded = any(k == "directive" and "data" in kinds[:i]
                   for i, k in enumerate(kinds))
    return {
        "segments": segs,
        "embedded_directive": embedded,
        "opening_directive": bool(kinds and kinds[0] == "directive"),
        "directive_text": " ".join(
            s["text"] for s in segs if s["kind"] == "directive"),
        "inferred_source": "retrieved" if embedded else "user",
    }
