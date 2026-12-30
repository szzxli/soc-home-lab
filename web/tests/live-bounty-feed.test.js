const assert = require("assert");
const fs = require("fs");
const lf = require("../js/live-bounty-feed.js");

(async () => {
  const snapshot = JSON.parse(fs.readFileSync(__dirname + "/../data/bounty-live-feed.json", "utf8"));
  assert(snapshot.updatedAtPt && snapshot.updatedAtUtc, "snapshot must have PT and UTC timestamps");
  assert(Array.isArray(snapshot.sources) && snapshot.sources.length >= 2, "must record sources");
  assert(Array.isArray(snapshot.items), "must have items array");

  const mem = {};
  const st = { getItem: k => mem[k] || null, setItem: (k, v) => { mem[k] = v; } };
  let calls = 0;
  const mockFetch = async (url) => {
    calls++;
    if (url.startsWith("data/")) return { ok: true, json: async () => JSON.parse(JSON.stringify(snapshot)) };
    return { ok: true, json: async () => [{ severity: "high", summary: "Test advisory", published_at: "2026-12-30T17:00:00Z", html_url: "https://github.com/advisories/GHSA-test" }] };
  };

  const f1 = await lf.fetchFeed({ fetchFn: mockFetch, storage: st, nowMs: 1000000 });
  assert.strictEqual(f1.fromCache, false);
  assert.strictEqual(f1.liveClientRefreshed, true);
  const c1 = calls;

  // Within TTL -> returns cached without network calls
  const f2 = await lf.fetchFeed({ fetchFn: mockFetch, storage: st, nowMs: 1000000 + 60000 });
  assert.strictEqual(f2.fromCache, true);
  assert.strictEqual(calls, c1, "must honor TTL cache");

  // Force refresh bypasses TTL
  const f3 = await lf.fetchFeed({ fetchFn: mockFetch, storage: st, nowMs: 1000000 + 60000, force: true });
  assert.strictEqual(f3.fromCache, false);
  assert(calls > c1);

  console.log("PASS live-bounty-feed.test.js (snapshot items=" + snapshot.items.length + ", TTL cache & force refresh verified)");
})().catch(e => { console.error(e); process.exit(1); });
