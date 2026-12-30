# Weekly Self-Recursive Upgrade Loop — bounty.ucplan.org

Keeps the **free tier** of `bounty.ucplan.org» technically sharp without paid services or manual prompting every week.

## In-page anonymous capture (zero PII)
- `web/js/upgrade-loop.js» persists only anonymous metadata in `localStorage» (`bt-upgrade-stats»): `techniqueId», `owasp», `programId», `classification», `outcome».
- Optional anonymous GoatCounter events (`bounty-loop/<owasp>/<outcome>») count aggregate outcomes without cookies.
- Folded `#upgrade-loop» ranks techniques by hit rate (merging `web/data/technique-aggregates.json» when present with local session stats) and exports an anonymous JSON dump.

## Weekly routine / muse command
```bash
python3 tools/bounty_upgrade_draft.py --input web/data/technique-aggregates.json --out /tmp/bounty-weekly-upgrade.md
# Dry run:
python3 tools/bounty_upgrade_draft.py --sample
```
