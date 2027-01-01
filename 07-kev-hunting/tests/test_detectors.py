"""pytest suite for the 07 kev-hunting detectors.

Runs each detector against its synthetic sample log and asserts the exact set
of flagged lines and per-source verdicts: every suspicious line is caught and
no benign / allowlisted / ticketed line is flagged. All data is synthetic.
"""
import importlib.util
import ipaddress
import re
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent
SAMPLES = HERE / "samples"
DOC_RANGES = [ipaddress.ip_network(n) for n in
              ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / "detect" / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def flagged_lines(result):
    return {h[0] for r in result.values() for h in r["hits"]}


def verdicts(result):
    return {k: r["verdict"] for k, r in result.items()}


def test_appliance_detector():
    res = load("cve-2026-102764-detect.py").analyze(SAMPLES / "appliance.log")
    assert verdicts(res) == {"bt-rs-01": "INCIDENT", "bt-rs-02": "SUSPICIOUS"}
    assert flagged_lines(res) == {25, 27, 28, 29, 30, 31, 32, 33, 35, 45}
    kinds = {h[2] for h in res["bt-rs-01"]["hits"]}
    assert kinds == {"WEBSHELL", "SUID_ROOT", "VAULT_ACCESS", "BOOT_PERSIST",
                     "TUNNEL", "PRIV_ESC", "LOG_GAP"}


def test_confluence_detector():
    res = load("cve-2026-21589-log-detect.py").analyze(SAMPLES / "confluence-access.log")
    assert verdicts(res) == {"203.0.113.9": "INCIDENT", "198.51.100.7": "RECON"}
    assert flagged_lines(res) == {16, 17, 18, 21, 22, 23, 24, 25}
    # IPv6 host '::', query-string '::' and the allowlisted scanner never fire
    assert "[2001:db8::1]" not in res and "10.0.0.5" not in res and "10.0.5.8" not in res


def test_nextcloud_detector():
    res = load("cve-2026-110447-detect.py").analyze(SAMPLES / "nextcloud-access.log")
    assert verdicts(res) == {"203.0.113.50": "INCIDENT", "198.51.100.44": "RECON"}
    assert flagged_lines(res) == {18, 19, 20, 23, 24, 25, 26, 27}
    assert "10.0.0.9" not in res  # health check polling proxy.php?status




def test_wordpress_upgrade_detector():
    res = load("cve-2026-119977-detect.py").analyze(SAMPLES / "wordpress-upgrade-access.log")
    assert verdicts(res) == {"203.0.113.88": "INCIDENT", "198.51.100.77": "RECON"}
    assert flagged_lines(res) == {17, 18, 19, 26, 27, 28, 29}
    assert "192.0.2.11" not in res  # admin upgrade traffic is correlation-only


def test_openssh_password_bypass_detector():
    res = load("cve-2026-123158-detect.py").analyze(SAMPLES / "openssh-auth.log")
    assert verdicts(res) == {"203.0.113.50": "INCIDENT", "198.51.100.40": "SUSPICIOUS"}
    assert flagged_lines(res) == {20, 21, 22}
    kinds = {h[2] for h in res["203.0.113.50"]["hits"]}
    assert kinds == {"ACCEPTED_STAR"}
    assert res["198.51.100.40"]["hits"][0][2] == "ACCEPTED_UNKNOWN"
    # publickey, hashed-account password, locked-account password, failures
    for ip in ("192.0.2.10", "192.0.2.11", "192.0.2.12", "198.51.100.22"):
        assert ip not in res


def test_php2shell_detector():
    res = load("php2shell-detect.py").analyze(SAMPLES / "php2shell-sysmon.log")
    assert verdicts(res) == {"web-01": "INCIDENT", "web-02": "SUSPICIOUS",
                            "web-03": "SUSPICIOUS", "web-05": "SUSPICIOUS"}
    assert flagged_lines(res) == {18, 19, 20, 21, 22, 23, 24}
    kinds = {h[2] for h in res["web-01"]["hits"]}
    assert kinds == {"SHELL_SPAWN", "TOOL_DOWNLOAD", "NET_OUT", "WEBSHELL_DROP"}
    assert "web-04" not in res  # FPM pool spawns, cron php, admin/monitoring curl,
    # direct worker outbound, template-cache .php write


def test_openssh_detector_accepts_sshd_session_and_iso_timestamp(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "# SYNTHETIC\n"
        "# INVENTORY password_field=* : alpine\n"
        "2026-11-09T16:02:11.000000+00:00 ssh.example.com sshd-session[9]: "
        "Accepted password for alpine from 203.0.113.9 port 22 ssh2\n"
        "Nov  9 16:03:00 sshd[10]: Accepted publickey for alpine from 192.0.2.9 "
        "port 22 ssh2: ED25519 SHA256:synthetic\n"
    )
    res = load("cve-2026-123158-detect.py").analyze(log)
    assert verdicts(res) == {"203.0.113.9": "INCIDENT"}
    assert flagged_lines(res) == {3}


def test_barracuda_esg_detector():
    res = load("barracuda-esg-detect.py").analyze(SAMPLES / "barracuda-esg.log")
    assert verdicts(res) == {"esg-01": "INCIDENT", "esg-03": "SUSPICIOUS",
                            "esg-04": "SUSPICIOUS"}
    assert flagged_lines(res) == {13, 14, 15, 16, 17}
    kinds = {h[2] for h in res["esg-01"]["hits"]}
    assert kinds == {"UNAUTH_CONFIG_IMPORT", "TZ_SHELL_META", "ROOT_CMD_FROM_CONFIG"}
    assert res["esg-03"]["hits"][0][2] == "TZ_SHELL_META"
    assert res["esg-04"]["hits"][0][2] == "UNAUTH_CONFIG_IMPORT"
    assert "esg-02" not in res  # authenticated admin import, normal timezone,
    # admin shell use


def test_checkpoint_dynamiccli_detector():
    res = load("checkpoint-dynamiccli-detect.py").analyze(SAMPLES / "checkpoint-dynamiccli.log")
    assert verdicts(res) == {"gw-01": "INCIDENT", "gw-04": "SUSPICIOUS",
                            "gw-03": "BLOCKED_ATTEMPT"}
    assert flagged_lines(res) == {11, 12, 13, 14, 16}
    kinds = {h[2] for h in res["gw-01"]["hits"]}
    assert kinds == {"NON_WRAPPER_RECEIVED", "SYSTEM_SINK", "EXPLOIT_KEYWORD"}
    assert res["gw-04"]["hits"][0][2] == "NON_WRAPPER_RECEIVED"
    assert res["gw-03"]["hits"][0][2] == "REJECTED_UID"
    assert "gw-02" not in res  # legitimate Clish wrapper lines never fire


def test_synology_dsm_detector():
    res = load("synology-dsm-detect.py").analyze(SAMPLES / "synology-dsm.log")
    assert verdicts(res) == {"dsm-01": "INCIDENT", "dsm-03": "SUSPICIOUS",
                            "dsm-04": "SUSPICIOUS"}
    assert flagged_lines(res) == {15, 16, 17, 18, 19, 20}
    kinds = {h[2] for h in res["dsm-01"]["hits"]}
    assert kinds == {"ANON_PLUGIN_API", "DAEMON_RESTART", "DAEMON_SHELL_CHILD",
                     "SUSPICIOUS_PERSISTENCE"}
    assert res["dsm-03"]["hits"][0][2] == "DAEMON_RESTART"
    assert res["dsm-04"]["hits"][0][2] == "ANON_PLUGIN_API"
    assert "dsm-02" not in res  # authenticated admin API use, scheduled
    # restart after an update, admin-created scheduled task


def test_cisco_esa_detector():
    res = load("cisco-esa-detect.py").analyze(SAMPLES / "cisco-esa-system.log")
    assert verdicts(res) == {"esa-01": "INCIDENT", "esa-03": "SUSPICIOUS"}
    assert flagged_lines(res) == {13, 15}
    assert res["esa-01"]["hits"][0][2] == "COMPROMISE_INDICATOR"
    assert res["esa-03"]["hits"][0][2] == "SCAN_INCOMPLETE"
    assert "esa-02" not in res  # fixed engine, clean vendor sentence, ordinary mail


def test_pingidm_detector():
    res = load("pingidm-detect.py").analyze(SAMPLES / "pingidm-audit.log")
    assert verdicts(res) == {"idm-01": "INCIDENT", "idm-03": "SUSPICIOUS",
                            "idm-04": "SUSPICIOUS"}
    assert flagged_lines(res) == {15, 16, 17, 18, 19, 20}
    kinds = {h[2] for h in res["idm-01"]["hits"]}
    assert kinds == {"POLICY_SCRIPT_EXEC", "FIELD_CONTROL_BYPASS",
                     "SELF_PRIVILEGE_GRANT", "IDM_SHELL_CHILD"}
    assert res["idm-03"]["hits"][0][2] == "FIELD_CONTROL_BYPASS"
    assert res["idm-04"]["hits"][0][2] == "POLICY_SCRIPT_EXEC"
    assert "idm-02" not in res  # admin policy validation, public-field copy,
    # admin granting another user

def test_artex_agentic_detector():
    res = load("artex-agentic-detect.py").analyze(SAMPLES / "artex-proxy.log")
    v = verdicts(res)
    assert {k: v[k] for k in ("203.0.113.60", "198.51.100.77", "198.51.100.30", "192.0.2.90")} == {        "203.0.113.60": "INCIDENT", "198.51.100.77": "INCIDENT",
        "198.51.100.30": "SUSPICIOUS", "192.0.2.90": "SUSPICIOUS"}
    # sources added for the behavior habits (see test_artex_behavior_habits)
    assert set(v) == {"203.0.113.60", "198.51.100.77", "198.51.100.30", "192.0.2.90",
                      "203.0.113.61", "198.51.100.78", "192.0.2.91", "192.0.2.11"}
    marker_lines = {h[0] for x in res.values() for h in x["hits"]
                    if h[2] not in {"BURST_THEN_PAUSE", "NOT_FOUND_CALIBRATION", "STEP_NUMBER_TOKEN",
                                    "WRITE_THEN_DELETE", "WRITE_THEN_READBACK", "NEAR_IDENTICAL_RETRY",
                                    "DUPLICATE_REQUESTS"}}
    assert marker_lines == {16, 17, 18, 19, 20, 22, 23}
    kinds77 = {h[2] for h in res["198.51.100.77"]["hits"]}
    assert kinds77 == {"ARTEX_UA", "ARTEX_FILENAME"}
    kinds = {h[2] for h in res["203.0.113.60"]["hits"]}
    assert kinds == {"ARTEX_UA", "ARTEX_KEY_HEADER", "UNSIGNED_JWT_PROBE",
                     "CONSOLE_PORT"}
    assert res["198.51.100.30"]["hits"][0][2] == "ARTEX_UA"
    assert res["192.0.2.90"]["hits"][0][2] == "UNSIGNED_JWT_PROBE"
    assert "192.0.2.10" not in res  # normal browser traffic, authenticated
    # API calls, ordinary destination ports


def test_artex_behavior_habits():
    """Behavior habits from the StopARTEX habit list (synthetic sample lines)."""
    res = load("artex-agentic-detect.py").analyze(SAMPLES / "artex-proxy.log")
    # marker verdicts are unchanged by the behavior habits
    assert verdicts(res)["203.0.113.60"] == "INCIDENT"
    assert verdicts(res)["198.51.100.77"] == "INCIDENT"
    kinds61 = {h[2] for h in res["203.0.113.61"]["hits"]}
    assert kinds61 == {"NOT_FOUND_CALIBRATION", "BURST_THEN_PAUSE", "STEP_NUMBER_TOKEN"}
    assert res["203.0.113.61"]["verdict"] == "BEHAVIOR"
    kinds78 = {h[2] for h in res["198.51.100.78"]["hits"]}
    assert kinds78 == {"WRITE_THEN_DELETE", "WRITE_THEN_READBACK", "DUPLICATE_REQUESTS"}
    assert res["198.51.100.78"]["verdict"] == "BEHAVIOR"
    kinds91 = {h[2] for h in res["192.0.2.91"]["hits"]}
    assert kinds91 == {"NEAR_IDENTICAL_RETRY", "DUPLICATE_REQUESTS"}
    assert res["192.0.2.91"]["verdict"] == "BEHAVIOR"
    # ordinary browser use: a save followed by a view is listed, but only as weak
    assert res["192.0.2.11"]["verdict"] == "BEHAVIOR_WEAK"
    assert "192.0.2.10" not in res


def test_optimizely_supply_chain_detector():
    res = load("optimizely-detect.py").analyze(SAMPLES / "optimizely-snippets.log")
    assert verdicts(res) == {"site-c.example.com": "INCIDENT",
                            "site-d.example.com": "INCIDENT",
                            "site-b.example.com": "SUSPICIOUS"}
    assert flagged_lines(res) == {12, 13, 14, 15, 16, 17}
    kinds = {h[2] for h in res["site-c.example.com"]["hits"]}
    assert kinds == {"INFECTED_SNIPPET", "C2_CONTACT", "SKIMMER_BEACON"}
    kinds_d = {h[2] for h in res["site-d.example.com"]["hits"]}
    assert kinds_d == {"INFECTED_SNIPPET", "C2_CONTACT", "IOS_ROUTER"}
    assert res["site-b.example.com"]["hits"][0][2] == "INFECTED_SNIPPET"
    assert "site-a.example.com" not in res  # clean snippet, unrelated script,
    # CSP block naming an IOC domain is not contact


def test_mitel_awv_upload_detector():
    stats = {}
    res = load("mitel-awv-upload-detect.py").analyze(SAMPLES / "mitel-awv-access.log", stats)
    assert verdicts(res) == {"203.0.113.66": "INCIDENT",
                             "198.51.100.23": "SUSPICIOUS",
                             "203.0.113.200": "RECON"}
    assert flagged_lines(res) == {8, 9, 10, 11, 12, 13, 14, 19, 20}
    kinds = {h[2] for h in res["203.0.113.66"]["hits"]}
    assert kinds == {"VERSION_PROBE", "UPLOAD_POST", "SHELL_FETCH"}
    kinds_f = {h[2] for h in res["198.51.100.23"]["hits"]}
    assert kinds_f == {"INJECTION_PROBE", "NUPOINT_INJECT", "ADMIN_COOKIE_GUESS"}
    assert "192.0.2.10" not in res  # benign admin browsing, sign-in, slide image
    assert "10.0.5.8" not in res  # allowlisted scanner
    assert stats == {"lines": 20, "skipped_malformed": 2}


def test_draytek_dns_detector():
    stats = {}
    res = load("cve-2026-151937-detect.py").analyze(SAMPLES / "draytek-dns.log", stats)
    assert verdicts(res) == {"198.51.100.99": "INCIDENT",
                             "192.0.2.53": "SUSPICIOUS",
                             "198.51.100.53": "SUSPICIOUS"}
    assert flagged_lines(res) == {9, 10, 12, 14}
    kinds = {h[2] for h in res["198.51.100.99"]["hits"]}
    assert kinds == {"UNEXPECTED_RESOLVER", "UNSOLICITED_RESPONSE",
                     "OVERSIZED_RESPONSE"}
    assert res["192.0.2.53"]["hits"][0][2] == "PORT_MISMATCH"
    assert res["198.51.100.53"]["hits"][0][2] == "OVERSIZED_RESPONSE"
    assert stats == {"lines": 12, "skipped_malformed": 1}


def test_zeek_dns_converter_feeds_draytek_detector(tmp_path):
    conv = load("zeek-dns-to-transactions.py")
    lines = conv.convert(SAMPLES / "draytek-zeek-dns.log",
                         SAMPLES / "draytek-zeek-conn.log")
    assert len(lines) == 11
    # unsolicited responses emit a single R line, no invented query
    assert lines[4].endswith("R payload.example CNAME 2428")
    assert lines[5].endswith("R example.com A 928")
    tx = tmp_path / "tx.log"
    tx.write_text("\n".join(lines) + "\n")
    res = load("cve-2026-151937-detect.py").analyze(tx)
    assert verdicts(res) == {"198.51.100.99": "INCIDENT",
                             "198.51.100.53": "SUSPICIOUS"}
    kinds = {h[2] for h in res["198.51.100.99"]["hits"]}
    assert kinds == {"UNEXPECTED_RESOLVER", "UNSOLICITED_RESPONSE",
                     "OVERSIZED_RESPONSE"}
    # without conn.log, sizes are 0: spoofing still fires, oversized cannot
    bare = conv.convert(SAMPLES / "draytek-zeek-dns.log")
    tx.write_text("\n".join(bare) + "\n")
    res = load("cve-2026-151937-detect.py").analyze(tx)
    assert verdicts(res) == {"198.51.100.99": "INCIDENT"}


@pytest.mark.parametrize("name", ["appliance.log", "confluence-access.log", "nextcloud-access.log", "wordpress-upgrade-access.log", "openssh-auth.log", "php2shell-sysmon.log", "barracuda-esg.log", "checkpoint-dynamiccli.log", "optimizely-snippets.log", "synology-dsm.log", "artex-proxy.log", "pingidm-audit.log", "cisco-esa-system.log", "mitel-awv-access.log", "draytek-dns.log", "draytek-zeek-dns.log", "draytek-zeek-conn.log"])
def test_sample_is_labeled_synthetic_and_uses_doc_ranges(name):
    text = (SAMPLES / name).read_text()
    assert "SYNTHETIC" in text.splitlines()[0].upper()
    for ip in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
        addr = ipaddress.ip_address(ip)
        assert addr.is_private or any(addr in n for n in DOC_RANGES), ip
