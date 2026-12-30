const assert = require("assert");
const vp = require("../js/verified-programs.js");

const list = vp.getAll();
assert.strictEqual(vp.CHECKED_DATE, "2026-12-30", "checked date must be 2026-12-30");
assert.strictEqual(list.length, 6, "must cover 6 official entries across 5 vendors");

const vendors = new Set(list.map(p => p.vendor));
for (const v of ["OpenAI", "Google", "Anthropic", "Microsoft", "Meta"]) {
  assert(vendors.has(v), "missing vendor: " + v);
}

for (const p of list) {
  assert(p.id && p.name && p.url.startsWith("https://"), "bad id/url: " + p.id);
  assert.strictEqual(p.checked, "2026-12-30", "checked date mismatch: " + p.id);
  for (const k of ["inScope", "exclusions", "qualifies", "rewardRange", "safeHarbor"]) {
    assert(p[k] && p[k].en && p[k].zh, "missing EN/ZH " + k + " on " + p.id);
    assert(!/guarantee|保证|you will earn/i.test(p[k].en + p[k].zh), "prohibited guarantee claim in " + p.id + "." + k);
  }
  assert(Array.isArray(p.reportFields.en) && p.reportFields.en.length >= 6, "reportFields.en too short: " + p.id);
  assert(Array.isArray(p.reportFields.zh) && p.reportFields.zh.length === p.reportFields.en.length, "reportFields.zh mismatch: " + p.id);
}

const matcher = vp.toMatcherPrograms();
assert.strictEqual(matcher.length, list.length, "matcher projection count");
assert.strictEqual(vp.getById("google-ai-vrp").vendor, "Google");
assert.strictEqual(vp.getById("nonexistent"), null);

console.log("PASS verified-programs.test.js (" + list.length + " programs verified)");
