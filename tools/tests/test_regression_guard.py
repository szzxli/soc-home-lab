"""Regression-guard tests.

Each historical failure class gets a deliberately broken fixture and must
turn the corresponding check red. The real repository must stay green.
"""
import json
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import regression_guard as guard  # noqa: E402


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def make_repo(tmp_path: Path) -> Path:
    """A minimal tree that satisfies every guard check."""
    manifest = {
        "verified": {"date": "2026-12-26", "catalogVersion": "2026.12.23"},
        "cves": {
            "CVE-2026-11111": {"inKev": True},
            "CVE-2026-22222": {"inKev": False},
        },
        "packs": [
            {
                "id": "kev-pack",
                "title": "KEV pack",
                "file": "07-kev-hunting/hunt-checklist-kev.md",
                "cves": ["CVE-2026-11111"],
            },
            {
                "id": "non-kev-pack",
                "title": "Non-KEV pack",
                "file": "07-kev-hunting/hunt-checklist-non-kev.md",
                "cves": ["CVE-2026-22222"],
            },
        ],
        "intel": [],
    }
    write(
        tmp_path / guard.MANIFEST,
        json.dumps(manifest, indent=2) + "\n",
    )
    stamp = "Verified against CISA KEV on 2026-12-26 (catalog version 2026.12.23)."
    write(
        tmp_path / "07-kev-hunting/hunt-checklist-kev.md",
        f"# KEV pack\n\n{stamp}\n\n"
        "[Record](https://example.test/web/lab-record.html?lab=kev-pack&ref=lab-cert)\n",
    )
    write(
        tmp_path / "07-kev-hunting/hunt-checklist-non-kev.md",
        f"# Non-KEV pack\n\n{stamp}\n",
    )
    write(tmp_path / "07-kev-hunting/README.md", f"# Hunts\n\n{stamp}\n")
    write(
        tmp_path / "web/index.html",
        '<link rel="stylesheet" href="css/style.css?v=1">\n'
        f"<p>{stamp}</p>\n"
        '<a href="lab-record.html?lab=non-kev-pack&ref=lab-cert">Record</a>\n'
        "<script>const ok = true;</script>\n",
    )
    write(tmp_path / "web/css/style.css", "[hidden] { display: none !important; }\n")
    write(tmp_path / "web/js/app.js", "const answer = 42;\n")

    sample = {
        "Records": [
            {
                "eventName": "ConsoleLogin",
                "eventTime": "2026-12-26T00:00:00Z",
                "sourceIPAddress": "192.0.2.1",
                "userIdentity": {"userName": "demo"},
            }
        ]
    }
    write(
        tmp_path / "web/demo.html",
        '<link rel="stylesheet" href="css/style.css?v=1">\n'
        "<button>Run on noisy sample (3 records, 2 analyzed)</button>\n"
        "<p>3 records (2 analyzed; 1 malformed entries skipped)</p>\n"
        "<p>../02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json</p>\n"
        "<p>../02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.truth.json</p>\n"
        f"<script>const SAMPLE_LOG = {json.dumps(sample)};</script>\n",
    )
    write(
        tmp_path
        / "02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json",
        json.dumps({"Records": [{"eventName": "A"}, {"eventName": "B"}, None]}),
    )
    write(
        tmp_path
        / "02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.truth.json",
        json.dumps(
            {
                "malicious_ips": ["192.0.2.1"],
                "malicious_actors": ["demo"],
                "expected": [{"detector": "unusual_geo", "ip": "192.0.2.1"}],
            }
        ),
    )
    return tmp_path


def test_real_repository_passes_regression_guard():
    assert guard.run_all(ROOT) == []


def test_fixture_repository_passes(tmp_path):
    assert guard.run_all(make_repo(tmp_path)) == []


def test_non_kev_pack_record_link_turns_red(tmp_path):
    root = make_repo(tmp_path)
    path = root / "07-kev-hunting/hunt-checklist-non-kev.md"
    path.write_text(
        path.read_text()
        + "\n[Record](https://example.test/web/lab-record.html?lab=non-kev-pack&ref=lab-cert)\n"
    )
    problems = guard.check_pack_record_links(root)
    assert any("non-KEV pack file" in problem for problem in problems)


def test_unregistered_pack_and_cve_turn_red(tmp_path):
    root = make_repo(tmp_path)
    write(root / "07-kev-hunting/hunt-checklist-unregistered.md", "# New pack\n")
    manifest = guard.load_manifest(root)
    manifest["packs"][0]["cves"].append("CVE-2026-99999")
    problems = guard.check_manifest_registration(root, manifest)
    assert any("hunt checklist is not registered" in problem for problem in problems)
    assert any("references unregistered CVE-2026-99999" in problem for problem in problems)


def test_checklist_date_before_manifest_turns_red(tmp_path):
    root = make_repo(tmp_path)
    path = root / "07-kev-hunting/hunt-checklist-kev.md"
    path.write_text(path.read_text().replace("2026-12-26", "2026-12-27"))
    problems = guard.check_verified_dates(root)
    assert any("push checklists and manifest together" in problem for problem in problems)


def test_missing_or_overridden_hidden_rule_turns_red(tmp_path):
    root = make_repo(tmp_path)
    css = root / "web/css/style.css"
    css.write_text(".tag { display: inline-block; }\n")
    assert any("missing global [hidden]" in p for p in guard.check_hidden_rule(root))

    css.write_text(
        "[hidden] { display: none !important; }\n"
        ".tag[hidden] { display: inline-block; }\n"
    )
    assert any("must only set display: none" in p for p in guard.check_hidden_rule(root))


def test_inline_script_quote_error_turns_red(tmp_path):
    root = make_repo(tmp_path)
    index = root / "web/index.html"
    index.write_text(
        index.read_text().replace(
            "const ok = true;", "const label = '</b>：'; const broken = ';"
        )
    )
    problems = guard.check_javascript_syntax(root)
    assert any("inline script" in problem and "syntax" in problem for problem in problems)


def test_demo_shape_and_count_drift_turn_red(tmp_path):
    root = make_repo(tmp_path)
    noisy = (
        root
        / "02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json"
    )
    noisy.write_text(json.dumps({"Records": [{"eventName": "A"}, None, 42]}))
    problems = guard.check_demo_data_shape(root)
    assert any("does not match demo copy" in problem for problem in problems)

    root = make_repo(tmp_path / "second")
    demo = root / "web/demo.html"
    demo.write_text(demo.read_text().replace('"eventName": "ConsoleLogin"', '"eventName": ""'))
    problems = guard.check_demo_data_shape(root)
    assert any("lacks string eventName" in problem for problem in problems)
