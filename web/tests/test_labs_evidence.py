from pathlib import Path

WEB = Path(__file__).resolve().parents[1]


def test_labs_vuln_evidence_board_is_honest():
    html = (WEB / "labs.html").read_text(encoding="utf-8")
    assert 'id="vuln-evidence"' in html
    assert "Vulnerability capability evidence" in html
    assert "11,442,375" in html
    assert "lexbor" in html
    assert "@DoHowie" in html
    assert "Pending / in progress" not in html
    section = html.split('id="vuln-evidence"', 1)[1].split("</section>", 1)[0]
    assert "Completed: 0 crashes" in section
    assert "~2 h 37 min" in section
    assert "62,261,291" in section
    assert "14 timeouts and 14 slow units" in section
    assert "does not prove" in section
    for number in (
        "12,535,752", "10,930,356", "20,519,653", "18,275,530",
        "6,209", "5,223", "3,360", "3,549",
    ):
        assert number in section, number
    assert "No real-world CVE or zero-day is claimed" in html
    assert "sigma.html#defense-ablation" in html
    assert "docs/reports/log-anomaly-transfer.md" in html
    # Must not invent an upstream google/oss-fuzz PR URL.
    assert "github.com/google/oss-fuzz/pull/" not in html
