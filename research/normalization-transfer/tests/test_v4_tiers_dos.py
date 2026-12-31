import sys
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from v3_transforms import decode_percent, normalize, FULL

def normalize_tiered(text: str, tier: str, max_len: int = 8192, max_depth: int = 4) -> str:
    if tier == "raw" or not text:
        return text
    v = text[:max_len] if max_len > 0 else text
    if tier == "light":
        import re
        from v3_transforms import canonicalize_paths
        return canonicalize_paths(re.sub(r"[ \t\r\n]+", " ", v.casefold()).strip(), sep="\\")
    if tier == "medium":
        import unicodedata
        v = unicodedata.normalize("NFKC", decode_percent(v, max_passes=1))
        return normalize(v, {"encoding": False, "unicode": False, "caret_tick": True, "quote_case": True, "switch_ws": True, "path": True}, sep="\\")
    if tier == "strict":
        import re
        cur = v
        for _ in range(max_depth):
            nxt = decode_percent(cur, max_passes=1)
            if nxt == cur:
                break
            cur = nxt
        flags = dict(FULL); flags["encoding"] = False
        v = normalize(cur, flags, sep="\\")
        v = re.sub(r'(?<=\w)"(?=\w)', "", v)
        return re.sub(r"(?<=\w)'(?=\w)", "", v)
    raise ValueError(tier)

def test_tier_monotonic_decoding():
    triple = "cmd /c %252570owershell"
    assert "%2570" in normalize_tiered(triple, "medium")
    assert "powershell" in normalize_tiered(triple, "strict")

def test_dos_depth_cap_is_exact():
    depth5 = "cmd /c %2525252570owershell"
    out = normalize_tiered(depth5, "strict", max_depth=4)
    assert "%70owershell" in out  # 5th layer exceeds max_depth=4

def test_dos_length_truncation():
    huge = "powershell " + "A" * 50000
    out = normalize_tiered(huge, "strict", max_len=8192)
    assert len(out) <= 8192
