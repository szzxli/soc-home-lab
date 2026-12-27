"""Web and demo regression checks: hidden rule, JavaScript, demo shape."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from regression_guard_common import read_required

SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
ATTR_RE = re.compile(r"([\w-]+)(?:\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+)))?")
HIDDEN_RULE_RE = re.compile(r"([^{}]*\[hidden\][^{}]*)\{([^{}]*)\}", re.S)
GLOBAL_HIDDEN_RE = re.compile(
    r"(?:^|[}\n])\s*\[hidden\]\s*\{\s*display\s*:\s*none\s*!important\s*;?\s*\}",
    re.M,
)


def check_hidden_rule(root: Path) -> list[str]:
    """The shared stylesheet must keep hidden elements hidden on every page."""
    problems: list[str] = []
    css = read_required(root, "web/css/style.css", problems)
    if css is not None and not GLOBAL_HIDDEN_RE.search(css):
        problems.append(
            "web/css/style.css: missing global [hidden] { display: none !important; }"
        )

    texts: list[tuple[str, str]] = []
    if css is not None:
        texts.append(("web/css/style.css", css))
    web_dir = root / "web"
    if web_dir.is_dir():
        for path in sorted(web_dir.glob("*.html")):
            rel = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8")
            for style in re.findall(r"<style\b[^>]*>(.*?)</style\s*>", text, re.I | re.S):
                texts.append((rel, style))
            if not re.search(r'href="css/style\.css(?:\?[^"]*)?"', text):
                problems.append(f"{rel}: page does not load css/style.css")

    for rel, text in texts:
        for selector, body in HIDDEN_RULE_RE.findall(text):
            if "display" not in body:
                continue
            if not re.fullmatch(r"\s*display\s*:\s*none\s*!important\s*;?\s*", body):
                problems.append(
                    f"{rel}: [hidden] rule {selector.strip()!r} must only set "
                    "display: none !important"
                )
    return problems


def _script_attrs(raw: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for match in ATTR_RE.finditer(raw):
        value = next((g for g in match.groups()[1:] if g is not None), "")
        attrs[match.group(1).lower()] = value
    return attrs


def check_javascript_syntax(root: Path, node: str | None = None) -> list[str]:
    """Syntax-check shipped JS files and every inline executable script."""
    problems: list[str] = []
    node = node or shutil.which("node")
    if not node:
        return ["node: executable not found; JavaScript syntax was not checked"]

    sources: list[tuple[str, str]] = []
    web_dir = root / "web"
    if web_dir.is_dir():
        for path in sorted((web_dir / "js").glob("*.js")):
            sources.append(
                (path.relative_to(root).as_posix(), path.read_text(encoding="utf-8"))
            )
        for path in sorted(web_dir.glob("*.html")):
            rel = path.relative_to(root).as_posix()
            text = path.read_text(encoding="utf-8")
            for index, (raw_attrs, body) in enumerate(SCRIPT_RE.findall(text), 1):
                attrs = _script_attrs(raw_attrs)
                if "src" in attrs:
                    continue
                script_type = attrs.get("type", "").lower()
                if script_type in {"", "text/javascript", "application/javascript"}:
                    sources.append((f"{rel} inline script {index}", body))
                elif script_type == "application/ld+json":
                    try:
                        json.loads(body)
                    except json.JSONDecodeError as exc:
                        problems.append(f"{rel} inline script {index}: invalid JSON-LD: {exc}")
                elif script_type == "module":
                    sources.append((f"{rel} inline module {index}", body))

    # Compile every source in one Node process. vm.Script / SourceTextModule
    # parse without executing page code, and one process keeps CI fast.
    runner = """
const fs = require('fs');
const vm = require('vm');
const jobs = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
let failed = false;
for (const job of jobs) {
  try {
    if (job.module) new vm.SourceTextModule(job.source, { identifier: job.label });
    else new vm.Script(job.source, { filename: job.label });
  } catch (error) {
    failed = true;
    console.log(JSON.stringify({ label: job.label, error: String(error.message || error) }));
  }
}
process.exit(failed ? 1 : 0);
"""
    jobs = [
        {"label": label, "source": source, "module": "inline module" in label}
        for label, source in sources
    ]
    with tempfile.TemporaryDirectory(prefix="regression-guard-js-") as tmp:
        tmp_path = Path(tmp)
        runner_path = tmp_path / "check-syntax.js"
        jobs_path = tmp_path / "jobs.json"
        runner_path.write_text(runner, encoding="utf-8")
        jobs_path.write_text(json.dumps(jobs), encoding="utf-8")
        result = subprocess.run(
            [node, "--experimental-vm-modules", str(runner_path), str(jobs_path)],
            capture_output=True,
            text=True,
            check=False,
        )
    if result.returncode not in (0, 1):
        detail = (result.stderr or result.stdout).strip().splitlines()
        problems.append(
            "node: JavaScript syntax checker failed to run"
            + (f": {detail[0]}" if detail else "")
        )
        return problems
    for line in result.stdout.splitlines():
        try:
            failure = json.loads(line)
        except json.JSONDecodeError:
            continue
        problems.append(
            f"{failure['label']}: JavaScript syntax check failed: {failure['error']}"
        )
    if result.returncode == 1 and not problems:
        problems.append("node: JavaScript syntax check failed without details")
    return problems


def _demo_counts(text: str) -> tuple[int, int, int] | None:
    match = re.search(
        r"([\d,]+) records \(([\d,]+) analyzed; (\d+) malformed entries skipped\)",
        text,
    )
    if not match:
        return None
    return tuple(int(value.replace(",", "")) for value in match.groups())  # type: ignore[return-value]


def check_demo_data_shape(root: Path) -> list[str]:
    """Demo copy, built-in sample, noisy sample, and answer key must agree."""
    problems: list[str] = []
    demo = read_required(root, "web/demo.html", problems)
    if demo is None:
        return problems

    counts = _demo_counts(demo)
    if counts is None:
        problems.append("web/demo.html: missing total/analyzed/malformed record counts")
    button = re.search(
        r"noisy sample \(([\d,]+) records, ([\d,]+) analyzed\)", demo
    )
    if not button:
        problems.append("web/demo.html: noisy-sample button is missing record counts")
    elif counts is not None:
        button_counts = tuple(int(value.replace(",", "")) for value in button.groups())
        if button_counts != counts[:2]:
            problems.append(
                f"web/demo.html: button counts {button_counts!r} do not match "
                f"notice counts {counts[:2]!r}"
            )

    sample_match = re.search(r"const SAMPLE_LOG = (\{.*?\});\s*</script>", demo, re.S)
    if not sample_match:
        problems.append("web/demo.html: built-in SAMPLE_LOG was not found")
    else:
        try:
            sample = json.loads(sample_match.group(1))
        except json.JSONDecodeError as exc:
            problems.append(f"web/demo.html: SAMPLE_LOG is not valid JSON: {exc}")
        else:
            records = sample.get("Records") if isinstance(sample, dict) else None
            if not isinstance(records, list) or not records:
                problems.append("web/demo.html: SAMPLE_LOG.Records must be a non-empty list")
            else:
                for index, record in enumerate(records):
                    if not isinstance(record, dict):
                        problems.append(f"web/demo.html: SAMPLE_LOG record {index} is not an object")
                        continue
                    for field in ("eventName", "eventTime", "sourceIPAddress"):
                        if not isinstance(record.get(field), str) or not record[field]:
                            problems.append(
                                f"web/demo.html: SAMPLE_LOG record {index} lacks string {field}"
                            )
                    if not isinstance(record.get("userIdentity"), dict):
                        problems.append(
                            f"web/demo.html: SAMPLE_LOG record {index} lacks userIdentity object"
                        )

    noisy_rel = "02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.json"
    truth_rel = "02-python-ioc-analyzer/sample_data/sample_cloudtrail_noisy.truth.json"
    for rel in (noisy_rel, truth_rel):
        if rel not in demo:
            problems.append(f"web/demo.html: does not reference {rel}")
    noisy_text = read_required(root, noisy_rel, problems)
    truth_text = read_required(root, truth_rel, problems)
    if noisy_text is not None:
        try:
            noisy = json.loads(noisy_text)
        except json.JSONDecodeError as exc:
            problems.append(f"{noisy_rel}: invalid JSON: {exc}")
        else:
            records = noisy.get("Records") if isinstance(noisy, dict) else None
            if not isinstance(records, list):
                problems.append(f"{noisy_rel}: Records must be a list")
            elif counts is not None:
                analyzed = sum(isinstance(record, dict) for record in records)
                actual = (len(records), analyzed, len(records) - analyzed)
                if actual != counts:
                    problems.append(
                        f"{noisy_rel}: actual total/analyzed/malformed {actual!r} "
                        f"does not match demo copy {counts!r}"
                    )
    if truth_text is not None:
        try:
            truth = json.loads(truth_text)
        except json.JSONDecodeError as exc:
            problems.append(f"{truth_rel}: invalid JSON: {exc}")
        else:
            if not isinstance(truth, dict):
                problems.append(f"{truth_rel}: answer key must be an object")
            else:
                for field in ("malicious_ips", "malicious_actors"):
                    value = truth.get(field)
                    if not isinstance(value, list) or not all(
                        isinstance(item, str) and item for item in value
                    ):
                        problems.append(f"{truth_rel}: {field} must be a list of strings")
                expected = truth.get("expected")
                if not isinstance(expected, list) or not expected:
                    problems.append(f"{truth_rel}: expected must be a non-empty list")
                else:
                    for index, item in enumerate(expected):
                        if not isinstance(item, dict) or not item.get("detector"):
                            problems.append(
                                f"{truth_rel}: expected[{index}] lacks a detector"
                            )
                        elif not any(item.get(field) for field in ("ip", "event", "actor")):
                            problems.append(
                                f"{truth_rel}: expected[{index}] lacks ip/event/actor"
                            )
    return problems


