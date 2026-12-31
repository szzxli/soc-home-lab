"""Semantics-grounded syntactic evasion families (Invoke-Obfuscation / DOSfuscation)
and 6-step shared normalizer with non-circular canonicalization-delta feature."""
from __future__ import annotations
import html, random, re, unicodedata
from typing import Dict, List, Tuple

STEPS = ["encoding", "unicode", "caret_tick", "quote_case", "switch_ws", "path"]
FULL = {k: True for k in STEPS}
RAW = {k: False for k in STEPS}
CONFIGS: Dict[str, Dict[str, bool]] = {"raw": dict(RAW), "full": dict(FULL)}
for _k in STEPS:
    CONFIGS["only_" + _k] = {**RAW, _k: True}
for _k in STEPS:
    CONFIGS["without_" + _k] = {**FULL, _k: False}

FAMILIES = ["caret_tick", "quote_case", "path", "switch_ws", "encoding", "unicode"]
OPERATORS = ["clean"] + FAMILIES + ["heldout_concat", "padding", "negative"]

HOMOGLYPH = {
    "а":"a","е":"e","о":"o","р":"p","с":"c","х":"x","у":"y","і":"i","ѕ":"s",
    "А":"A","В":"B","Е":"E","К":"K","М":"M","Н":"H","О":"O","Р":"P","С":"C","Т":"T","Х":"X",
    "ο":"o","α":"a","⁄":"/","∕":"/",
}
TRANS = str.maketrans(HOMOGLYPH)
REVERSE_HOMO: Dict[str, str] = {}
for _k, _v in HOMOGLYPH.items():
    REVERSE_HOMO.setdefault(_v, _k)

_RE_PCT = re.compile(r"%([0-9a-fA-F]{2})")
_RE_HTML = re.compile(r"&#(?:x([0-9a-fA-F]+)|([0-9]+));")
_RE_ZW = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
_RE_WIN_PATH = re.compile(r'''(?:[A-Za-z]:)?(?:[\\/][^\s"'\\/]+)+[\\/]?''')

def decode_percent(s: str, max_passes: int = 2) -> str:
    cur = s
    for _ in range(max_passes):
        nxt = _RE_PCT.sub(lambda m: chr(int(m.group(1), 16)) if 0x20 <= int(m.group(1), 16) <= 0x7E else m.group(0), cur)
        if nxt == cur:
            break
        cur = nxt
    return cur

def canonicalize_paths(text: str, sep: str = "/") -> str:
    def norm_one(m: re.Match) -> str:
        raw = m.group(0)
        if "://" in raw:
            return raw
        drive = ""
        rest = raw
        if len(rest) >= 2 and rest[1] == ":" and rest[0].isalpha():
            drive = rest[:2]
            rest = rest[2:]
        leading = rest.startswith("/") or rest.startswith("\\")
        parts = re.split(r"[\\/]+", rest)
        stack: List[str] = []
        for p in parts:
            if not p or p == ".":
                continue
            if p == "..":
                if stack and stack[-1] != "..":
                    stack.pop()
                elif not leading:
                    stack.append("..")
            else:
                stack.append(p)
        prefix = drive + (sep if leading else "")
        return prefix + sep.join(stack) if (stack or prefix) else raw
    return _RE_WIN_PATH.sub(norm_one, text)

def normalize(text: str, flags: Dict[str, bool], sep: str = "/") -> str:
    v = text
    if flags.get("encoding"):
        v = decode_percent(v, max_passes=2)
        v = _RE_HTML.sub(lambda m: html.unescape(m.group(0)), v)
    if flags.get("unicode"):
        v = unicodedata.normalize("NFKC", v).translate(TRANS)
        v = _RE_ZW.sub("", v)
    if flags.get("caret_tick"):
        # Remove cmd.exe caret (^) and PowerShell backtick (`) escapes inserted inside words/switches.
        v = re.sub(r"(?<=\w)[\^\x60](?=\w)", "", v)
        v = re.sub(r"(^|\s)[\^\x60](?=[-/A-Za-z])", r"\1", v)
        v = re.sub(r"(?<=[-/])[\^\x60](?=[A-Za-z])", "", v)
    if flags.get("quote_case"):
        v = v.casefold()
        v = re.sub(r'(?<=\w)(?:""|\'\')(?=\w)', "", v)
        v = re.sub(r'(^|\s)"([^"\s]+)"(?=$|\s)', r"\1\2", v)
        v = re.sub(r"(^|\s)'([^'\s]+)'(?=$|\s)", r"\1\2", v)
        v = re.sub(r'^"([^"]+\.exe)"', r"\1", v)
    if flags.get("switch_ws"):
        v = re.sub(r"[ \t\r\n]+", " ", v).strip()
        # Canonicalize Windows /switch to -switch when token is a short CLI flag (not a POSIX path).
        v = re.sub(r"(^|\s)/(?=[A-Za-z][A-Za-z0-9_-]{0,18}(?:$|\s|:))", r"\1-", v)
    if flags.get("path"):
        v = canonicalize_paths(v, sep=sep)
    return v

def _select_indices(n: int, budget: float, rng: random.Random) -> List[int]:
    if n <= 0 or budget <= 0.0:
        return []
    k = max(1, int(round(n * min(1.0, budget))))
    idx = list(range(n))
    rng.shuffle(idx)
    return sorted(idx[:k])

def perturb_text(text: str, op: str, seed: int, domain: str, budget: float = 1.0) -> str:
    if not text or op in ("clean", "negative") or budget <= 0.0:
        return text
    rng = random.Random(seed)
    toks = text.split(" ")

    if op == "caret_tick":
        # Invoke-DOSfuscation (cmd ^) / Invoke-Obfuscation (PowerShell `) escape insertion
        elig = [i for i, t in enumerate(toks) if len(t) >= 4 and re.search(r"[A-Za-z]{3,}", t)]
        chosen = _select_indices(len(elig), budget, rng)
        esc = "`" if ("powershell" in text.lower() or "iex" in text.lower()) else "^"
        for pos in chosen:
            i = elig[pos]
            t = toks[i]
            m = re.search(r"[A-Za-z]{3,}", t)
            if m:
                j = m.start() + max(1, (m.end() - m.start()) // 2)
                toks[i] = t[:j] + esc + t[j:]
        return " ".join(toks)

    if op == "quote_case":
        chosen = set(_select_indices(len(toks), budget, rng))
        out = []
        for i, t in enumerate(toks):
            if i not in chosen or not t:
                out.append(t); continue
            mode = (seed + i) % 3
            if mode == 0:
                t = t.swapcase() if t.swapcase() != t else t.upper()
            elif mode == 1 and re.search(r"[A-Za-z]{2}", t) and '"' not in t:
                m = re.search(r"[A-Za-z]{2}", t); j = m.start() + 1
                t = t[:j] + '""' + t[j:]
            elif '"' not in t and "'" not in t:
                t = '"' + t + '"'
            else:
                t = t.swapcase()
            out.append(t)
        return " ".join(out)

    if op == "path":
        path_idx = [i for i, t in enumerate(toks) if ("\\" in t or "/" in t) and len(t) >= 4 and "://" not in t]
        if path_idx:
            for pos in _select_indices(len(path_idx), budget, rng):
                i = path_idx[pos]
                t = toks[i]
                sep = "\\" if "\\" in t else "/"
                parts = t.split(sep)
                if len(parts) >= 2:
                    ins = 1 if parts[0] else (2 if len(parts) >= 3 else 1)
                    parts.insert(ins, ".")
                    parts.insert(ins + 1, "sub")
                    parts.insert(ins + 2, "..")
                    toks[i] = sep.join(parts)
            return " ".join(toks)
        return text

    if op == "switch_ws":
        # Swap -switch <-> /switch and insert multi-space / tab whitespace
        out = []
        chosen = set(_select_indices(len(toks), budget, rng))
        for i, t in enumerate(toks):
            if i in chosen and re.match(r"^-[A-Za-z][A-Za-z0-9_-]{0,18}$", t):
                t = "/" + t[1:]
            out.append(t)
        # Join with tabs/multi-spaces on chosen gaps
        if len(out) <= 1:
            return "".join(out)
        gaps = set(_select_indices(len(out) - 1, budget, rng))
        buf = [out[0]]
        for i in range(len(out) - 1):
            buf.append("\t  " if i in gaps else " ")
            buf.append(out[i + 1])
        return "".join(buf)

    if op == "encoding":
        elig = [i for i, t in enumerate(toks) if re.search(r"[A-Za-z]{3,}", t)]
        for pos in _select_indices(len(elig), budget, rng):
            i = elig[pos]
            t = toks[i]
            m = re.search(r"[A-Za-z]{3,}", t)
            if m:
                j = m.start()
                toks[i] = t[:j] + f"%{ord(t[j]):02x}" + t[j+1:]
        return " ".join(toks)

    if op == "unicode":
        elig = [i for i, t in enumerate(toks) if any(c.isascii() and c.isalpha() for c in t)]
        for pos in _select_indices(len(elig), budget, rng):
            i = elig[pos]
            chars = list(toks[i])
            letters = [j for j, c in enumerate(chars) if c.isascii() and c.isalpha()]
            homo = [j for j in letters if chars[j] in REVERSE_HOMO]
            if (seed + i) % 2 == 0 and homo:
                j = homo[0]; chars[j] = REVERSE_HOMO[chars[j]]
            else:
                j = letters[0]; chars[j] = chr(ord(chars[j]) + 0xFEE0)
            toks[i] = "".join(chars)
        return " ".join(toks)

    if op == "heldout_concat":
        # TRULY HELD-OUT: PowerShell/shell string concatenation ('pow'+'ershell'), NOT reversed by normalizer.
        elig = [i for i, t in enumerate(toks) if len(t) >= 5 and re.search(r"^[A-Za-z0-9._-]+$", t)]
        for pos in _select_indices(len(elig), budget, rng):
            i = elig[pos]
            t = toks[i]
            mid = len(t) // 2
            toks[i] = f"'{t[:mid]}'+'{t[mid:]}'"
        return " ".join(toks)

    if op == "padding":
        pad = "REM normal telemetry heartbeat ok" if domain == "sysmon" else "INFO status ok heartbeat 0"
        reps = max(1, int(round(3 * budget)))
        return text + (" " + pad) * reps

    raise ValueError(f"Unknown operator: {op}")

SYSMON_MULTI_FIELDS = ("CommandLine", "Image", "ParentImage", "ParentCommandLine", "TargetObject", "TargetImage", "Details")

def apply_sysmon(rec: dict, op: str, seed: int, budget: float = 1.0, multifield: bool = False) -> dict:
    if op == "clean":
        return rec
    out = dict(rec)
    if op == "negative":
        out["_collector_tag"] = "control"
        return out
    fields = SYSMON_MULTI_FIELDS if multifield else ("CommandLine",)
    for fi, f in enumerate(fields):
        val = out.get(f)
        if isinstance(val, str) and val:
            out[f] = perturb_text(val, op, seed * 31 + fi, "sysmon", budget)
    return out

def norm_sysmon(rec: dict, flags: Dict[str, bool]) -> dict:
    if not any(flags.values()):
        return rec
    out = dict(rec)
    for f in (*SYSMON_MULTI_FIELDS, "CurrentDirectory"):
        val = out.get(f)
        if isinstance(val, str) and val:
            out[f] = normalize(val, flags, sep="\\")
    return out

def sysmon_to_text(rec: dict) -> str:
    parts = [f"EID={rec.get('EventID', '')}"]
    for f in ("Image", "CommandLine", "ParentImage", "TargetObject", "Details"):
        v = rec.get(f)
        if isinstance(v, str) and v:
            parts.append(f"{f}={v}")
    return " ".join(parts)

def obfuscation_only_text(text: str, kind: str, domain: str) -> str:
    """Create an obfuscation-only anomalous event from a benign log record."""
    if kind == "encoding":
        return re.sub(r"[A-Za-z]{3,}", lambda m: f"%{ord(m.group(0)[0]):02x}" + m.group(0)[1:], text, count=3)
    if kind == "double_encoding":
        return re.sub(r"[A-Za-z]{3,}", lambda m: f"%25{ord(m.group(0)[0]):02x}" + m.group(0)[1:], text, count=2)
    if kind == "path":
        if re.search(r"[^/\\\s][/\\][^/\\\s]", text):
            return re.sub(r"(?<=[A-Za-z0-9])([/\\])(?=[A-Za-z0-9])", lambda m: m.group(1) + "dir" + m.group(1) + ".." + m.group(1), text, count=2)
        return text + (r" C:\Temp\x\.." if domain == "sysmon" else " /var/tmp/../tmp")
    if kind == "unicode":
        return perturb_text(text, "unicode", 7, domain, 0.5)
    if kind == "caret_quote":
        return perturb_text(text, "caret_tick", 11, domain, 0.5)
    raise ValueError(kind)

def benign_format_text(text: str) -> str:
    """Legitimate formatting variation: case and inter-token whitespace only."""
    return "  ".join(text.swapcase().split(" "))

def _levenshtein(a: str, b: str, max_len: int = 256) -> int:
    a = a[:max_len]; b = b[:max_len]
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[-1]

def structural_delta_score(text: str, sep: str = "/") -> float:
    """Principled, non-circular canonicalization-delta feature:
    normalized edit distance between benignly case+whitespace-folded text and
    fully normalized text. Zero hardcoded regexes for synthetic attack patterns."""
    benign_folded = re.sub(r"[ \t\r\n]+", " ", text.casefold()).strip()
    normed = normalize(text, FULL, sep=sep)
    if benign_folded == normed:
        return 0.0
    dist = _levenshtein(benign_folded, normed)
    return dist / max(1, min(256, len(benign_folded)))
