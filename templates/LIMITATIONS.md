# Limitations — <case name>

Copy this file into your case folder as `LIMITATIONS.md` and replace every
`<...>` placeholder. Keep it to one page. If a section does not apply, write
"None known" rather than deleting it — an explicit empty section is a claim
you can defend; a missing one is a gap a reviewer will find.

## Scope labels

- **Data:** <synthetic / lab-generated / public sample> — <where the sample
  came from, and what it is not (e.g. "not a real incident log")>
- **Environment:** <lab / local only / disposable VM> — <what it was run on,
  and where it has not been run (e.g. "never against production data")>
- **Logic level:** <L2 single-record / cross-event correlation / other> —
  <what one run actually evaluates>

## What this detects

<The exact condition the script or rule fires on, in one or two sentences.
Name the fields it reads.>

## False positives

Ways this can fire on benign activity. Aim for 2–3 concrete ones.

1. <Benign scenario> — <why it matches> — <how you excluded it, or "not
   excluded yet">
2. <Benign scenario> — <why it matches> — <how you excluded it, or "not
   excluded yet">
3. <Benign scenario> — <why it matches> — <how you excluded it, or "not
   excluded yet">

## What this does not cover

- <Variant, encoding, or log source the logic misses>
- <Precondition it assumes (field present, format fixed, clock synced, ...)>
- <Volume or performance limit, if known; otherwise "Not load-tested">

## Verification

- Re-run: `<exact command a reviewer can copy>`
- Expected output on the shipped sample: <one line, or link to the report>
- Negative case: <the normal/benign sample it must stay silent on, and the
  command or step that shows it>

## Honest summary

<One or two sentences: what this proves you can do, and the first thing you
would check before trusting it anywhere real.>
