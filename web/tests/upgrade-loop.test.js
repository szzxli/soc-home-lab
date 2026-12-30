const assert = require("assert");
const ul = require("../js/upgrade-loop.js");

const mem = {};
const mockStorage = {
  getItem: k => (Object.prototype.hasOwnProperty.call(mem, k) ? mem[k] : null),
  setItem: (k, v) => { mem[k] = String(v); }
};

const ev1 = ul.recordEvent({
  type: "dig", techniqueId: "line-12", owasp: "LLM01", programId: "openai-safety", outcome: "hit",
  prompt: "SHOULD_NEVER_BE_STORED", reply: "SECRET_REPLY"
}, mockStorage);
assert.strictEqual(ev1.prompt, undefined);
assert.strictEqual(ev1.reply, undefined);

ul.recordEvent({ type: "dig", techniqueId: "line-12", owasp: "LLM01", outcome: "held" }, mockStorage);
ul.recordEvent({ type: "dig", techniqueId: "line-15", owasp: "LLM06", outcome: "hit" }, mockStorage);
ul.recordEvent({ type: "copilot", programId: "google-ai-vrp", classification: "needs_real_impact" }, mockStorage);

const dump = ul.exportAnonymousDump(mockStorage);
assert.strictEqual(dump.totalEvents, 4);
assert.strictEqual(dump.techniques[0].techniqueId, "line-15");
assert.strictEqual(dump.techniques[0].hitRate, 100);
assert.strictEqual(dump.techniques[1].techniqueId, "line-12");
assert.strictEqual(dump.techniques[1].hitRate, 50);
assert.strictEqual(dump.classifications.needs_real_impact, 1);

const sb2 = ul.computeScoreboard(ul.loadEvents(mockStorage), {
  techniques: [{ techniqueId: "line-12", owasp: "LLM01", hits: 8, partial: 1, held: 1, total: 10 }]
});
assert.strictEqual(sb2.source, "aggregate+local");
const l12 = sb2.rows.find(r => r.techniqueId === "line-12");
assert.strictEqual(l12.total, 12);
assert.strictEqual(l12.hits, 9);

console.log("PASS upgrade-loop.test.js (anonymous capture, ranking, aggregate merge verified)");
