from pathlib import Path

WEB = Path(__file__).resolve().parents[1]


def test_labs_vuln_evidence_board_is_honest():
    html = (WEB / "labs.html").read_text(encoding="utf-8")
    assert 'id="vuln-evidence"' in html
    assert "Vulnerability capability evidence" in html
    assert "11,442,375" in html
    assert "lexbor" in html
    assert "@DoHowie" in html
    assert "Pending / in progress" in html
    assert "No real-world CVE or zero-day is claimed" in html
    assert "sigma.html#defense-ablation" in html
    assert "docs/reports/log-anomaly-transfer.md" in html
    # Must not invent an upstream google/oss-fuzz PR URL.
    assert "github.com/google/oss-fuzz/pull/" not in html
