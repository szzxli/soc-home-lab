/* Near-Real-Time Bounty Activity Feed — combines hourly Bugcrowd public
   crowdstream snapshot (web/data/bounty-live-feed.json) with live client-side
   CORS-open GitHub Advisory refresh. Caches in localStorage (10-min TTL) so
   it never hammers public APIs. Never invents amounts. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.btLiveFeed = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var CACHE_KEY = "bt-live-feed-cache";
  var TTL_MS = 10 * 60 * 1000;

  function loadCache(storage, nowMs) {
    if (!storage) return null;
    try {
      var raw = JSON.parse(storage.getItem(CACHE_KEY) || "null");
      if (!raw || !raw.ts || (nowMs - raw.ts) > TTL_MS) return null;
      return raw.data || null;
    } catch (e) { return null; }
  }

  function saveCache(storage, data, nowMs) {
    if (!storage) return;
    try { storage.setItem(CACHE_KEY, JSON.stringify({ ts: nowMs, data: data })); } catch (e) {}
  }

  async function fetchFeed(opts) {
    var fetchFn = (opts && opts.fetchFn) || fetch;
    var storage = opts && opts.storage;
    var force = !!(opts && opts.force);
    var nowMs = (opts && opts.nowMs) || Date.now();

    if (!force) {
      var cached = loadCache(storage, nowMs);
      if (cached) return Object.assign({}, cached, { fromCache: true });
    }

    var base = null;
    try {
      var r = await fetchFn("data/bounty-live-feed.json?t=" + Math.floor(nowMs / 60000));
      if (r && r.ok) base = await r.json();
    } catch (e) {}

    if (!base) {
      base = {
        cadence: "hourly-near-real-time",
        updatedAtPt: "unavailable",
        sources: [{ name: "Hourly snapshot", url: "data/bounty-live-feed.json", status: "unavailable", count: 0 }],
        items: []
      };
    }

    // Live client-side refresh of CORS-open GitHub Advisories
    try {
      var gr = await fetchFn("https://api.github.com/advisories?per_page=5&type=reviewed", {
        headers: { "Accept": "application/vnd.github+json" }
      });
      if (gr && gr.ok) {
        var advs = await gr.json();
        if (Array.isArray(advs) && advs.length) {
          var liveAdvs = advs.slice(0, 5).map(function (a) {
            return {
              kind: "advisory",
              program: "GitHub Security Advisories (live)",
              amount: String(a.severity || "reviewed").toUpperCase(),
              summary: String(a.summary || "Reviewed advisory").slice(0, 90),
              date: String(a.published_at || "").slice(0, 19),
              url: a.html_url || "https://github.com/advisories",
              source: "GitHub Advisory Database (live client fetch)"
            };
          });
          var payouts = (base.items || []).filter(function (x) { return x.kind === "bounty_payout"; });
          base.items = payouts.concat(liveAdvs);
          base.liveClientRefreshed = true;
        }
      }
    } catch (e) {}

    saveCache(storage, base, nowMs);
    return Object.assign({}, base, { fromCache: false });
  }

  return {
    CACHE_KEY: CACHE_KEY,
    TTL_MS: TTL_MS,
    loadCache: loadCache,
    saveCache: saveCache,
    fetchFeed: fetchFeed
  };
});
