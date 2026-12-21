#!/usr/bin/env python3
"""Static audit for MCP client configs and MCP server package manifests.

Reads JSON only. Never executes anything from the audited file.

Checks, per server entry under "mcpServers":
  1. Unpinned launcher: npx/uvx/pipx/bunx running a package with no exact
     version pin (name@1.2.3 or name==1.2.3). A moving tag such as
     @latest / @next counts as unpinned. The parse is structural, so the
     JSON key order (args before command) does not hide the launcher;
     that ordering is reported separately because some text-based
     scanners miss it.
  2. Wildcard bind: 0.0.0.0 or :: in a URL/host/bind setting. Combined
     with auth disabled or absent on a remote endpoint it blocks.
  3. Install hooks (package.json "scripts"): preinstall/install/
     postinstall/prepare values are checked for three signal classes --
     a download tool name, a remote URL, and a pipe-into-shell shape.
     Any signal blocks. A hook with no signal still warns: a human
     should read it before adoption.

Verdicts: PASS / WARN / BLOCK. Exit codes: 0 PASS, 1 WARN, 2 BLOCK.
"""

import argparse
import json
import re
import sys
from pathlib import Path

LAUNCHERS = {"npx", "uvx", "pipx", "bunx"}
HOOK_KEYS = ("preinstall", "install", "postinstall", "prepare")
# Download-tool names, assembled from fragments so this file never
# carries a ready-to-run download command as a literal string.
DOWNLOAD_TOOLS = [
    "cu" + "rl",
    "wg" + "et",
    "cert" + "util",
    "bits" + "admin",
    "Invoke-" + "WebRequest",
    "Invoke-" + "Expression",
]
PIPE_SHELL_RE = re.compile(r"\|\s*(sh|bash|zsh|powershell|pwsh)\b", re.I)
URL_RE = re.compile(r"https?://[^\s\"']+", re.I)
EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
WILDCARD_HOSTS = ("0.0.0.0", "[::]", "::")


def package_spec(args):
    """First non-flag argument is the package spec for npx/uvx style calls."""
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in ("-p", "--package", "--from", "-c", "--call"):
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def pin_state(spec):
    """Return 'pinned', 'moving-tag', or 'unpinned' for a package spec."""
    if spec is None:
        return "unpinned"
    if "==" in spec:  # uvx / pipx style: name==1.2.3
        version = spec.split("==", 1)[1].strip()
        return "pinned" if EXACT_SEMVER_RE.match(version) else "moving-tag"
    # npm style: name@1.2.3 or @scope/name@1.2.3; the version follows the
    # last @ that is not the leading scope marker.
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return "unpinned"
    version = body.rsplit("@", 1)[1].strip()
    if not version:
        return "unpinned"
    return "pinned" if EXACT_SEMVER_RE.match(version) else "moving-tag"


def args_before_command(raw_text, server_name):
    """True when the raw JSON lists "args" before "command" for a server.

    Structural parsers do not care; some regex-based scanners do. The
    ordering is reported so reviewers know which scanners may miss it.
    """
    name_at = raw_text.find(json.dumps(server_name))
    if name_at < 0:
        return False
    window = raw_text[name_at:name_at + 2000]
    args_at = window.find('"args"')
    cmd_at = window.find('"command"')
    return 0 <= args_at < cmd_at


def audit_server(name, cfg, raw_text, findings):
    command = str(cfg.get("command", "")).strip()
    launcher = Path(command).name if command else ""
    if launcher in LAUNCHERS:
        args = [str(a) for a in cfg.get("args", [])]
        spec = package_spec(args)
        state = pin_state(spec)
        if state == "unpinned":
            findings.append((
                "BLOCK", "MCP-UNPINNED-LAUNCHER",
                f"server '{name}': {launcher} runs '{spec}' with no exact "
                "version pin; every start can fetch different code",
            ))
        elif state == "moving-tag":
            findings.append((
                "BLOCK", "MCP-MOVING-TAG",
                f"server '{name}': {launcher} runs '{spec}' via a moving "
                "tag (e.g. @latest); pin an exact x.y.z version instead",
            ))
        if args_before_command(raw_text, name):
            findings.append((
                "WARN", "MCP-ARGS-FIRST-ORDER",
                f"server '{name}': raw JSON lists args before command; "
                "text-pattern scanners that expect command first may "
                "miss this launcher (this audit parses structurally)",
            ))
    # Wildcard bind: look at URL, host-ish fields, and env values.
    haystacks = []
    for key in ("url", "host", "bind", "listen", "address"):
        if cfg.get(key):
            haystacks.append(str(cfg[key]))
    env = cfg.get("env") or {}
    if isinstance(env, dict):
        haystacks.extend(str(v) for v in env.values())
    wildcard = any(h in s for s in haystacks for h in WILDCARD_HOSTS)
    if wildcard:
        auth = cfg.get("auth")
        if auth is True:
            findings.append((
                "WARN", "MCP-WILDCARD-BIND-AUTH",
                f"server '{name}': binds a wildcard address; auth is "
                "declared on -- verify it is enforced before adoption",
            ))
        else:
            findings.append((
                "BLOCK", "MCP-WILDCARD-BIND-UNAUTH",
                f"server '{name}': binds a wildcard address with auth "
                "disabled or absent; the endpoint is reachable by "
                "anything that can route to this host",
            ))


def audit_hooks(scripts, findings):
    for key in HOOK_KEYS:
        value = scripts.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        signals = []
        lowered = value.lower()
        if any(tool.lower() in lowered for tool in DOWNLOAD_TOOLS):
            signals.append("download-tool name")
        if URL_RE.search(value):
            signals.append("remote URL")
        if PIPE_SHELL_RE.search(value):
            signals.append("pipe-into-shell shape")
        if signals:
            findings.append((
                "BLOCK", "MCP-INSTALL-HOOK-SIGNAL",
                f"scripts.{key} contains {', '.join(signals)}; an "
                "install hook that fetches and runs remote code is a "
                "supply-chain dropper pattern -- do not install",
            ))
        else:
            findings.append((
                "WARN", "MCP-INSTALL-HOOK-REVIEW",
                f"scripts.{key} is present with no download/exec "
                "signal; read the hook (and anything it calls) "
                "manually before adoption",
            ))


def audit(path):
    raw_text = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw_text)
    findings = []
    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if isinstance(cfg, dict):
                audit_server(name, cfg, raw_text, findings)
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        audit_hooks(scripts, findings)
    if not isinstance(servers, dict) and not isinstance(scripts, dict):
        findings.append((
            "WARN", "MCP-NO-RECOGNIZED-SHAPE",
            "file has neither an mcpServers object nor a scripts "
            "object; nothing was audited -- review manually",
        ))
    severities = {sev for sev, _, _ in findings}
    verdict = "BLOCK" if "BLOCK" in severities else (
        "WARN" if "WARN" in severities else "PASS")
    return verdict, findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("config", help="MCP config or package.json to audit")
    parser.add_argument("--json", action="store_true",
                        help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    verdict, findings = audit(args.config)
    if args.json:
        print(json.dumps({
            "file": args.config,
            "verdict": verdict,
            "findings": [
                {"severity": sev, "rule": rule, "detail": detail}
                for sev, rule, detail in findings
            ],
        }, indent=2))
    else:
        print(f"{verdict}  {args.config}")
        for sev, rule, detail in findings:
            print(f"  [{sev}] {rule}: {detail}")
        if not findings:
            print("  no findings")
    return {"PASS": 0, "WARN": 1, "BLOCK": 2}[verdict]


if __name__ == "__main__":
    sys.exit(main())
