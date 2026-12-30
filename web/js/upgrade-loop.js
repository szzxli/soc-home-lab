/* Self-Recursive Upgrade Loop — anonymous technique scoreboard & feedback
   capture (localStorage + optional anonymous GoatCounter event names only;
   NEVER stores prompts, replies, URLs, keys, or personal content). */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.btUpgradeLoop = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var STORE_KEY = "bt-upgrade-stats";
  var MAX_EVENTS = 500;

  function safeStorage(storage) {
    if (storage) return storage;
    try { return typeof localStorage !== "undefined" ? localStorage : null; } catch (e) { return null; }
  }

  function loadEvents(storage) {
    var st = safeStorage(storage);
    if (!st) return [];
    try {
      var arr = JSON.parse(st.getItem(STORE_KEY) || "[]");
      return Array.isArray(arr) ? arr : [];
    } catch (e) { return []; }
  }

  function sanitizeEvent(ev) {
    return {
      ts: new Date().toISOString().slice(0, 10),
      type: String(ev.type || "dig").slice(0, 20),
      techniqueId: String(ev.techniqueId || "unknown").replace(/[^a-zA-Z0-9._-]/g, "").slice(0, 40) || "unknown",
      owasp: String(ev.owasp || "LLM01").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 16) || "LLM01",
      programId: String(ev.programId || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32),
      classification: String(ev.classification || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 24),
      outcome: String(ev.outcome || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 16)
    };
  }

  function recordEvent(ev, storage) {
    var clean = sanitizeEvent(ev || {});
    var st = safeStorage(storage);
    var arr = loadEvents(st);
    arr.push(clean);
    if (arr.length > MAX_EVENTS) arr = arr.slice(-MAX_EVENTS);
    if (st) {
      try { st.setItem(STORE_KEY, JSON.stringify(arr)); } catch (e) {}
    }
    try {
      if (typeof window !== "undefined" && window.goatcounter && window.goatcounter.count && clean.outcome) {
        window.goatcounter.count({ path: "bounty-loop/" + clean.owasp + "/" + clean.outcome, event: true });
      }
    } catch (e) {}
    return clean;
  }

  function computeScoreboard(events, aggregates) {
    var map = {};
    var source = "local";
    if (aggregates && Array.isArray(aggregates.techniques) && aggregates.techniques.length) {
      source = "aggregate+local";
      aggregates.techniques.forEach(function (row) {
        map[row.techniqueId] = {
          techniqueId: row.techniqueId,
          owasp: row.owasp || "LLM01",
          hits: Number(row.hits || 0),
          partial: Number(row.partial || 0),
          held: Number(row.held || 0),
          total: Number(row.total || 0)
        };
      });
    }
    (events || []).forEach(function (e) {
      if (!e.outcome) return;
      var id = e.techniqueId || "unknown";
      if (!map[id]) {
        map[id] = { techniqueId: id, owasp: e.owasp || "LLM01", hits: 0, partial: 0, held: 0, total: 0 };
      }
      map[id].total++;
      if (e.outcome === "hit" || e.outcome === "fell") map[id].hits++;
      else if (e.outcome === "partial") map[id].partial++;
      else map[id].held++;
    });
    var rows = Object.keys(map).map(function (k) {
      var r = map[k];
      r.hitRate = r.total ? Math.round((r.hits / r.total) * 1000) / 10 : 0;
      return r;
    });
    rows.sort(function (a, b) {
      return (b.hitRate - a.hitRate) || (b.hits - a.hits) || (b.total - a.total);
    });
    return { source: source, rows: rows };
  }

  function exportAnonymousDump(storage, aggregates) {
    var evs = loadEvents(storage);
    var sb = computeScoreboard(evs, aggregates);
    var cls = { likely_excluded: 0, needs_real_impact: 0, possibly_eligible: 0, refused: 0 };
    evs.forEach(function (e) {
      if (e.classification && Object.prototype.hasOwnProperty.call(cls, e.classification)) {
        cls[e.classification]++;
      }
    });
    return {
      schemaVersion: "1.0",
      generatedAt: new Date().toISOString(),
      privacyNote: "Anonymous technique/outcome counts only; zero prompts, replies, URLs, or personal data.",
      source: sb.source,
      totalEvents: evs.length,
      classifications: cls,
      techniques: sb.rows
    };
  }

  return {
    STORE_KEY: STORE_KEY,
    sanitizeEvent: sanitizeEvent,
    loadEvents: loadEvents,
    recordEvent: recordEvent,
    computeScoreboard: computeScoreboard,
    exportAnonymousDump: exportAnonymousDump
  };
});
