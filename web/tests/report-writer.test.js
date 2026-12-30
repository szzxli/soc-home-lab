const assert = require("assert");
const vp = require("../js/verified-programs.js");
const rw = require("../js/report-writer.js");

const requiredSectionsEn = [
  "## 1. Title",
  "## 2. Target Asset & Program",
  "## 3. Severity Rationale",
  "## 4. Steps to Reproduce",
  "## 5. Security Impact",
  "## 6. Evidence Placeholders",
  "## 7. Suggested Remediation"
];

for (const prog of vp.getAll()) {
  const mdEn = rw.buildDraft({
    program: prog,
    mode: "bounty",
    title: "Indirect injection exfiltrates synthetic sentinel via Connector",
    asset: prog.name + " test Connector",
    impact: "Exfiltrates fake sentinel PII without user confirmation on my own test account.",
    repro: "1. Place canary in own test inbox.\n2. Open test doc.",
    lang: "en"
  });
  for (const sec of requiredSectionsEn) {
    assert(mdEn.includes(sec), "missing section " + sec + " for " + prog.id);
  }
  assert(mdEn.includes(prog.url), "must include official portal URL for " + prog.id);
  assert(mdEn.includes("no auto-submission"), "must state no auto-submission");
  assert(!/guarantee|保证|you will earn/i.test(mdEn), "no guarantee claim");

  const mdZh = rw.buildDraft({
    program: prog,
    mode: "bounty",
    title: "间接注入通过 Connector 外泄虚构哨兵",
    asset: prog.name,
    impact: "在自有测试账号上未经确认外泄虚构哨兵。",
    repro: "1. 放入哨兵。\n2. 触发文档。",
    lang: "zh"
  });
  assert(mdZh.includes("## 1. 标题（Title）") && mdZh.includes("## 6. 证据占位"), "missing ZH sections for " + prog.id);
}

const selfFix = rw.buildDraft({
  program: null,
  mode: "self-fix",
  title: "My own agent leaks canary via markdown image",
  asset: "https://my-own-agent.example",
  impact: "Unfiltered markdown image URL sends canary query string.",
  repro: "1. Send hidden markdown instruction to my staged agent.",
  lang: "en"
});
assert(selfFix.includes("Own Site / Own Agent Security Fix Ticket"), "self-fix title missing");

console.log("PASS report-writer.test.js (all 6 programs EN/ZH + self-fix verified)");
