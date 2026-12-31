"""Controlled syntactic, mimicry, held-out, and negative-control perturbations.

Each operator accepts a perturbation budget `budget` in (0, 1] controlling the
fraction of eligible tokens/positions mutated (deterministic given index & seed).
"""

from __future__ import annotations

import math
import random
import re
from typing import Dict, List, Tuple

IN_DESIGN_OPERATORS = [
    "case_change",
    "encoding",
    "path_obfuscation",
    "whitespace_split",
]

ALL_OPERATORS = [
    "case_change",
    "encoding",
    "path_obfuscation",
    "whitespace_split",
    "benign_padding",
    "heldout_caret_quote",
    "neg_control_noop",
]

BGL_BENIGN_PADS = [
    "generating core.",
    "instruction cache parity error corrected",
    "ddr: excessive soft errors, threshold exceeded",
    "ciod: generated 128 core files for program",
    "total of 1 ddr error(s) detected and corrected",
]

SYSMON_BENIGN_PADS = [
    "C:\\Windows\\System32\\svchost.exe -k netsvcs",
    "C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunk-netmon.exe",
    "C:\\Windows\\System32\\RuntimeBroker.exe -Embedding",
    "C:\\Windows\\System32\\taskhostw.exe",
]


def _select_indices(n: int, budget: float, rng: random.Random) -> List[int]:
    if n <= 0 or budget <= 0:
        return []
    k = max(1, int(math.ceil(n * min(1.0, budget))))
    idxs = list(range(n))
    if k >= n:
        return idxs
    return sorted(rng.sample(idxs, k))


def perturb_text(
    text: str,
    op: str,
    budget: float = 1.0,
    seed: int = 0,
    domain: str = "bgl",
) -> Tuple[str, bool]:
    """Apply a perturbation operator to a text string. Returns (new_text, applied)."""
    if not text:
        return text, False
    rng = random.Random(seed)

    if op == "neg_control_noop":
        # Negative control: preserves exact semantic & syntactic content (trailing space)
        return text, False

    if op == "case_change":
        toks = text.split(" ")
        chosen = set(_select_indices(len(toks), budget, rng))
        out_toks = []
        for i, t in enumerate(toks):
            if i in chosen:
                out_toks.append(t.upper() if (seed + i) % 2 == 0 else t.swapcase())
            else:
                out_toks.append(t)
        out = " ".join(out_toks)
        return out, out != text

    if op == "encoding":
        # Percent-encode characters inside tokens (including path separators and vowels)
        toks = text.split(" ")
        chosen = set(_select_indices(len(toks), budget, rng))
        out_toks = []
        for i, t in enumerate(toks):
            if i in chosen and len(t) > 0:
                mut = t
                if "\\" in mut:
                    mut = mut.replace("\\", "%5c", 1)
                elif "/" in mut:
                    mut = mut.replace("/", "%2f", 1)
                if "e" in mut:
                    mut = mut.replace("e", "%65", 1)
                elif "a" in mut:
                    mut = mut.replace("a", "%61", 1)
                elif "o" in mut:
                    mut = mut.replace("o", "%6f", 1)
                elif "i" in mut:
                    mut = mut.replace("i", "%69", 1)
                else:
                    mut = f"%{ord(mut[0]):02x}" + mut[1:]
                out_toks.append(mut)
            else:
                out_toks.append(t)
        out = " ".join(out_toks)
        return out, out != text

    if op == "path_obfuscation":
        # Insert redundant path segments / mixed slashes in path-bearing tokens
        if "/" not in text and "\\" not in text:
            return text, False
        toks = text.split(" ")
        path_idxs = [i for i, t in enumerate(toks) if "/" in t or "\\" in t]
        chosen = set(_select_indices(len(path_idxs), budget, rng))
        out_toks = list(toks)
        for pos in chosen:
            ti = path_idxs[pos]
            t = out_toks[ti]
            if "\\" in t:
                # Replace last backslash before filename or first backslash with redundant \.\ and mixed /
                idx_sep = t.rfind("\\")
                out_toks[ti] = t[:idx_sep] + "/./" + t[idx_sep + 1 :]
            elif "/" in t:
                idx_sep = t.rfind("/")
                out_toks[ti] = t[:idx_sep] + "//./" + t[idx_sep + 1 :]
        out = " ".join(out_toks)
        return out, out != text

    if op == "whitespace_split":
        # Insert extra spaces/tabs between tokens and around slashes
        toks = text.split(" ")
        if len(toks) < 2 and "/" not in text and "\\" not in text:
            return text, False
        if len(toks) >= 2:
            chosen = set(_select_indices(len(toks) - 1, budget, rng))
            parts = []
            for i, t in enumerate(toks):
                parts.append(t)
                if i < len(toks) - 1:
                    parts.append("   \t " if i in chosen else " ")
            out = "".join(parts)
        else:
            out = text
        return out, out != text

    if op == "benign_padding":
        pads = SYSMON_BENIGN_PADS if domain == "sysmon" else BGL_BENIGN_PADS
        n_pads = max(1, int(round(4 * budget)))
        chosen_pads = [pads[(seed + i) % len(pads)] for i in range(n_pads)]
        out = text + " " + " ".join(chosen_pads)
        return out, True

    if op == "heldout_caret_quote":
        # Held-out evasion family: Windows cmd.exe caret (^) and empty-quote ("") insertion.
        # Explicitly NOT handled by the 4-view normalizer to test circularity/generalization.
        toks = text.split(" ")
        elig = [i for i, t in enumerate(toks) if len(t) >= 4 and re.search(r"[a-zA-Z]{3,}", t)]
        if not elig:
            return text, False
        chosen = set(_select_indices(len(elig), budget, rng))
        out_toks = list(toks)
        for pos in chosen:
            ti = elig[pos]
            t = out_toks[ti]
            mid = len(t) // 2
            marker = "^" if (seed + ti) % 2 == 0 else '""'
            out_toks[ti] = t[:mid] + marker + t[mid:]
        out = " ".join(out_toks)
        return out, out != text

    raise ValueError(f"Unknown operator: {op}")


def perturb_sysmon_record(
    record: dict,
    op: str,
    budget: float = 1.0,
    seed: int = 0,
) -> Tuple[dict, bool]:
    """Perturb string telemetry fields of a Windows Sysmon record."""
    if op == "neg_control_noop":
        # Negative control: only add an innocuous non-detection metadata field
        out = dict(record)
        out["_benign_collector_tag"] = f"collector-{seed % 5}"
        return out, True

    out = dict(record)
    applied_any = False
    if op == "benign_padding":
        fields = ("CommandLine",)
    else:
        fields = ("CommandLine", "Image", "ParentImage", "TargetObject", "TargetImage", "Details")
    for fi, field in enumerate(fields):
        val = out.get(field)
        if isinstance(val, str) and val:
            new_val, app = perturb_text(
                val, op=op, budget=budget, seed=seed * 31 + fi, domain="sysmon"
            )
            out[field] = new_val
            applied_any = applied_any or app
    return out, applied_any
