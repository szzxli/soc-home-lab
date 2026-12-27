# Contributing / testing the site

## Test without counting (humans and agents)

Open the site with `?nocount=1` once, e.g. <https://szzxli.github.io/soc-home-lab/web/?nocount=1>.
That browser then counts nothing in GoatCounter (page views and events) until you open any page with `?nocount=0`.
It sets GoatCounter's own `skipgc` flag in localStorage, the same one `#toggle-goatcounter` sets.

- Automated / headless browsers start with a fresh profile: add `?nocount=1` to **every** URL you open.
- URLs containing `v=`, `cb=`, `cachebust`, `_=` or `nocount` are never counted, so cache-busting test URLs stay out of the stats.
- Local copies (`localhost`, `file://`) are never counted.

The loader is the inline `GoatCounter loader` script in each page; `web/tests/test_goatcounter_guard.py` checks it.

## Regression guard

Run `python3 tools/regression_guard.py` before pushing. It is offline and deterministic, and the Tests workflow runs it through `tools/tests`. It checks manifest registration, pack record links, checklist/manifest verified stamps, the global `[hidden]` rule, JavaScript syntax, and demo data shape. Push regenerated checklists and `07-kev-hunting/kev-manifest.json` in the same commit; a checklist-only intermediate tree is expected to fail.

## Links to the other sites

Links from this repo to the soc-skills site carry `?ref=home-lab` (placed before any `#fragment`). Links to third-party sites are not tagged.
