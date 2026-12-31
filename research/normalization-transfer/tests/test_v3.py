"""Unit tests for v3 Drain parser, semantics-grounded transforms, and structural delta."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from v3_drain import DrainParser
from v3_transforms import FULL, RAW, normalize, perturb_text, structural_delta_score

def test_drain_template_recovery():
    train = [
        "BLOCK* NameSystem.allocateBlock: /user/root/part-0001. blk_12345",
        "BLOCK* NameSystem.allocateBlock: /user/root/part-0002. blk_67890",
    ]
    dp = DrainParser().fit(train)
    k_clean = dp.transform_line("BLOCK* NameSystem.allocateBlock: /user/root/part-0003. blk_99999")
    assert k_clean > 0
    pert = perturb_text(train[0], "encoding", 101, "hdfs", 1.0)
    assert dp.transform_line(pert) == 0
    assert dp.transform_line(normalize(pert, FULL, "/")) == k_clean

def test_caret_quote_and_heldout():
    s = "powershell -noexit -command Get-Service sysmon"
    p = perturb_text(s, "caret_tick", 101, "sysmon", 1.0)
    assert "`" in p or "^" in p
    assert normalize(p, FULL, "\\") == normalize(s, FULL, "\\")
    h = perturb_text(s, "heldout_concat", 101, "sysmon", 1.0)
    assert "'+" in h
    assert normalize(h, FULL, "\\") != normalize(s, FULL, "\\")

def test_structural_delta_ignores_benign_case_ws():
    s = "cmd.exe /c whoami /all"
    benign = "  CMD.EXE   /C   WHOAMI   /ALL  "
    assert structural_delta_score(benign, "\\") <= 0.15
    obf = perturb_text(s, "encoding", 101, "sysmon", 1.0)
    assert structural_delta_score(obf, "\\") > 0.0
