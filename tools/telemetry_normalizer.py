#!/usr/bin/env python3
"""Normalize real public attack telemetry into Sigma-compatible log dicts.

Supported formats:
1. OTRF Security-Datasets (Mordor-style Windows Sysmon / Security NDJSON)
   Source: https://github.com/OTRF/Security-Datasets (MIT)
2. Splunk attack_data Windows EventLog XML (<Event>...</Event>)
   Source: https://github.com/splunk/attack_data (Apache-2.0)
3. Splunk attack_data AWS CloudTrail JSON (NDJSON or {"Records": [...]})
   Source: https://github.com/splunk/attack_data (Apache-2.0)

No values are fabricated or altered; fields are mapped verbatim to standard
Sigma / Sysmon / CloudTrail field names and tagged with provenance metadata
(_sample_id, _source_repo, _source_commit, _source_file, _technique, _label).
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

_WIN_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Canonical Sysmon / Windows Event fields preserved for Sigma matching.
SYSMON_FIELDS = (
    "UtcTime",
    "ProcessGuid",
    "ProcessId",
    "Image",
    "FileVersion",
    "Description",
    "Product",
    "Company",
    "OriginalFileName",
    "CommandLine",
    "CurrentDirectory",
    "User",
    "LogonGuid",
    "LogonId",
    "TerminalSessionId",
    "IntegrityLevel",
    "Hashes",
    "ParentProcessGuid",
    "ParentProcessId",
    "ParentImage",
    "ParentCommandLine",
    "TargetObject",
    "Details",
    "EventType",
    "SourceProcessGUID",
    "SourceProcessId",
    "SourceImage",
    "TargetProcessGUID",
    "TargetProcessId",
    "TargetImage",
    "GrantedAccess",
    "CallTrace",
    "TargetFilename",
    "DestinationIp",
    "DestinationPort",
    "DestinationHostname",
    "Protocol",
)


def normalize_otrf_event(
    raw: Dict[str, Any],
    *,
    sample_id: str,
    source_file: str,
    source_commit: str,
    technique: str,
    label: str,
) -> Optional[Dict[str, Any]]:
    """Normalize one OTRF Security-Datasets JSON record to Sigma dict shape."""
    eid = raw.get("EventID")
    if eid is None:
        eid = raw.get("event_id")
    if eid is None:
        return None
    try:
        eid_int = int(eid)
    except (TypeError, ValueError):
        return None

    channel = str(raw.get("Channel", ""))
    out: Dict[str, Any] = {
        "EventID": eid_int,
        "Channel": channel,
        "Provider_Name": str(raw.get("SourceName", "")),
        "Computer": str(raw.get("Hostname", "")),
        "_sample_id": sample_id,
        "_source_repo": "OTRF/Security-Datasets",
        "_source_commit": source_commit,
        "_source_file": source_file,
        "_technique": technique,
        "_label": label,
    }
    for key in SYSMON_FIELDS:
        if key in raw and raw[key] is not None:
            out[key] = raw[key]
    return out


def parse_otrf_ndjson(
    path: Path,
    *,
    source_file: str,
    source_commit: str,
    technique: str,
    label: str,
    event_ids: Optional[set[int]] = None,
    sysmon_only: bool = True,
) -> Iterator[Dict[str, Any]]:
    """Stream normalized records from an OTRF Security-Datasets NDJSON file."""
    with path.open(encoding="utf-8", errors="replace") as fh:
        for idx, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict):
                continue
            ch = str(raw.get("Channel", ""))
            if sysmon_only and "Sysmon" not in ch:
                continue
            eid = raw.get("EventID")
            try:
                eid_int = int(eid)
            except (TypeError, ValueError):
                continue
            if event_ids is not None and eid_int not in event_ids:
                continue
            rec = normalize_otrf_event(
                raw,
                sample_id=f"otrf:{path.stem}:L{idx}",
                source_file=source_file,
                source_commit=source_commit,
                technique=technique,
                label=label,
            )
            if rec is not None:
                yield rec


def parse_splunk_sysmon_xml(
    path: Path,
    *,
    source_file: str,
    source_commit: str,
    technique: str,
    label: str,
    event_ids: Optional[set[int]] = None,
) -> Iterator[Dict[str, Any]]:
    """Stream normalized records from a Splunk attack_data Windows XML log."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    for idx, match in enumerate(re.finditer(r"<Event\b.*?</Event>", raw_text, flags=re.S), 1):
        try:
            root = ET.fromstring(match.group(0))
        except ET.ParseError:
            continue
        eid_el = root.find(".//e:System/e:EventID", _WIN_NS)
        if eid_el is None or not eid_el.text:
            continue
        try:
            eid_int = int(eid_el.text.strip())
        except ValueError:
            continue
        if event_ids is not None and eid_int not in event_ids:
            continue
        ch_el = root.find(".//e:System/e:Channel", _WIN_NS)
        prov_el = root.find(".//e:System/e:Provider", _WIN_NS)
        comp_el = root.find(".//e:System/e:Computer", _WIN_NS)

        out: Dict[str, Any] = {
            "EventID": eid_int,
            "Channel": (ch_el.text or "").strip() if ch_el is not None else "",
            "Provider_Name": prov_el.attrib.get("Name", "") if prov_el is not None else "",
            "Computer": (comp_el.text or "").strip() if comp_el is not None else "",
            "_sample_id": f"splunk:{path.stem}:E{idx}",
            "_source_repo": "splunk/attack_data",
            "_source_commit": source_commit,
            "_source_file": source_file,
            "_technique": technique,
            "_label": label,
        }
        for data_el in root.findall(".//e:EventData/e:Data", _WIN_NS):
            name = data_el.attrib.get("Name", "")
            if name in SYSMON_FIELDS:
                out[name] = data_el.text or ""
        yield out


def parse_cloudtrail_json(
    path: Path,
    *,
    source_file: str,
    source_commit: str,
    technique: str,
    label: str,
) -> List[Dict[str, Any]]:
    """Parse AWS CloudTrail JSON (either NDJSON or {"Records": [...]}) into Sigma dicts."""
    txt = path.read_text(encoding="utf-8", errors="replace").strip()
    raw_records: List[Dict[str, Any]] = []
    if not txt:
        return raw_records
    try:
        parsed = json.loads(txt)
        if isinstance(parsed, dict) and "Records" in parsed:
            raw_records = [r for r in parsed["Records"] if isinstance(r, dict)]
        elif isinstance(parsed, dict):
            raw_records = [parsed]
        elif isinstance(parsed, list):
            raw_records = [r for r in parsed if isinstance(r, dict)]
    except json.JSONDecodeError:
        for line in txt.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    raw_records.append(obj)
            except json.JSONDecodeError:
                continue

    results: List[Dict[str, Any]] = []
    for idx, rec in enumerate(raw_records, 1):
        norm = dict(rec)
        norm["_sample_id"] = f"splunk:{path.stem}:R{idx}"
        norm["_source_repo"] = "splunk/attack_data"
        norm["_source_commit"] = source_commit
        norm["_source_file"] = source_file
        norm["_technique"] = technique
        norm["_label"] = label
        results.append(norm)
    return results
