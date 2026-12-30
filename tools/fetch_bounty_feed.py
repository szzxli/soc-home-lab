#!/usr/bin/env python3
"""Fetch real, free public AI bug-bounty payout & disclosure feeds into
web/data/bounty-live-feed.json (near-real-time hourly GitHub Actions job).
Never invents amounts; marks blocked/errored sources as unavailable while
preserving last-known items with their original timestamp.
"""
import argparse
import datetime
import json
import os
import urllib.request
from zoneinfo import ZoneInfo

UA = "bounty.ucplan.org-live-feed/1.0 (+https://bounty.ucplan.org)"


def fetch_json(url: str, timeout: int = 12):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def collect():
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    now_pt = now_utc.astimezone(ZoneInfo("America/Los_Angeles"))
    sources = []
    items = []

    bc_targets = [
        ("OpenAI Safety Bug Bounty (Bugcrowd)", "https://bugcrowd.com/engagements/openai-safety/crowdstream.json", "https://bugcrowd.com/engagements/openai-safety"),
        ("OpenAI Security Bug Bounty (Bugcrowd)", "https://bugcrowd.com/engagements/openai/crowdstream.json", "https://bugcrowd.com/engagements/openai"),
    ]
    for label, api_url, page_url in bc_targets:
        try:
            data = fetch_json(api_url)
            results = data.get("results") or []
            added = 0
            for r in results[:6]:
                amt = r.get("amount") or ""
                if not amt and not r.get("points"):
                    continue
                who = r.get("researcher_username") or "researcher"
                when = r.get("accepted_at") or r.get("created_at") or r.get("disclosed_at") or ""
                items.append({
                    "kind": "bounty_payout",
                    "program": r.get("engagement_name") or label,
                    "amount": amt if amt else f"{r.get('points')} pts",
                    "summary": f"Rewarded submission by {who}",
                    "date": str(when)[:19],
                    "url": page_url,
                    "source": "Bugcrowd public crowdstream",
                })
                added += 1
            sources.append({"name": label, "url": page_url, "status": "ok", "count": added})
        except Exception as exc:
            sources.append({"name": label, "url": page_url, "status": "unavailable", "error": str(exc)[:120], "count": 0})

    gh_url = "https://api.github.com/advisories?per_page=6&type=reviewed"
    try:
        advs = fetch_json(gh_url)
        added = 0
        for a in (advs or [])[:6]:
            items.append({
                "kind": "advisory",
                "program": "GitHub Security Advisories",
                "amount": str(a.get("severity") or "reviewed").upper(),
                "summary": str(a.get("summary") or "Reviewed advisory")[:90],
                "date": str(a.get("published_at") or "")[:19],
                "url": a.get("html_url") or "https://github.com/advisories",
                "source": "GitHub Advisory Database (public)",
            })
            added += 1
        sources.append({"name": "GitHub Security Advisories", "url": "https://github.com/advisories", "status": "ok", "count": added})
    except Exception as exc:
        sources.append({"name": "GitHub Security Advisories", "url": "https://github.com/advisories", "status": "unavailable", "error": str(exc)[:120], "count": 0})

    return {
        "schemaVersion": "1.0",
        "cadence": "hourly-near-real-time",
        "updatedAtUtc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updatedAtPt": now_pt.strftime("%Y-%m-%d %H:%M %Z"),
        "sources": sources,
        "items": items,
    }


def preserve_last_known(data, prev):
    """Retain prior items separately for any public source that fails."""
    prev = prev or {}
    prev_sources = {s.get("name"): s for s in prev.get("sources", [])}
    combined = []
    for idx, source in enumerate(data["sources"]):
        def belongs(item, source=source, idx=idx):
            if idx == 2:
                return item.get("kind") == "advisory"
            return item.get("kind") == "bounty_payout" and item.get("url") == source.get("url")

        if source.get("status") == "unavailable":
            # Volatile error text should not create a new commit every hour.
            source["error"] = "unavailable"
            old = prev_sources.get(source["name"], {})
            kept = [item for item in prev.get("items", []) if belongs(item)]
            combined.extend(kept)
            if kept:
                source["lastKnownAtPt"] = old.get("lastKnownAtPt") or prev.get("updatedAtPt")
        else:
            combined.extend(item for item in data["items"] if belongs(item))
    data["items"] = combined
    return data


def meaningful(data):
    return {k: v for k, v in data.items() if k not in ("updatedAtUtc", "updatedAtPt")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="web/data/bounty-live-feed.json")
    args = ap.parse_args()

    prev = None
    if os.path.exists(args.out):
        try:
            with open(args.out, "r", encoding="utf-8") as f:
                prev = json.load(f)
        except Exception:
            prev = None

    data = collect()
    data = preserve_last_known(data, prev)
    if prev and meaningful(data) == meaningful(prev):
        print(f"{args.out}: no content changes; keeping previous snapshot")
        return 0

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"wrote {args.out}: {len(data['items'])} items, updated {data['updatedAtPt']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
