'use strict';
// Bounty layer service: the four judging / reporting / self-check operations
// shared by the MCP server (server.js) and the CLI (cli.js).
//
// Defensive only. Nothing here sends network traffic, runs tools, or tests a
// target. It reads the text or config the caller supplies and applies the
// existing rule logic in web/js/*.js and labs/agent-self-check/.

const copilot = require('../../web/js/bounty-copilot.js');
const writer = require('../../web/js/report-writer.js');
const selfCheck = require('../../web/js/agent-self-check-core.js');
const { classifyImpactChain, renderChainMarkdown } = require('./impact-chain.js');
const programs = require('./programs.js');

const DISCLAIMER = 'Rule-based pre-check from program notes checked ' + programs.CHECKED + '. Not a decision by the program; eligibility and rewards are decided by the program at triage. No reward is promised.';

function classify_impact_chain(args) {
  const chain = classifyImpactChain(args && args.finding);
  if (chain.refused) return chain;
  return Object.assign({}, chain, { markdown: renderChainMarkdown(chain) });
}

function matches(rule, ids) {
  const hit = rule.signals.filter(s => ids.includes(s));
  if (!hit.length) return null;
  if (rule.requireAll && hit.length !== rule.signals.length) return null;
  if (rule.unless && rule.unless.some(s => ids.includes(s))) return null;
  return hit;
}

function judge_bounty_eligibility(args) {
  const finding = String((args && args.finding) || '').trim();
  const programId = String((args && args.program) || '').trim();
  if (!finding) return { error: 'finding is required' };
  const program = programs.getProgram(programId);
  if (!program) {
    return { error: 'unknown program: ' + (programId || '(none)'), knownPrograms: programs.listPrograms().map(p => p.id) };
  }

  const base = copilot.classifyDeterministic(finding, { id: program.id, name: program.name, url: program.url, safeHarbor: { en: '', zh: '' } });
  if (base.verdict === 'refused') {
    return { refused: true, verdict: 'refused', program: program.id, reason: base.reasonEn };
  }

  const chain = classifyImpactChain(finding);
  const ids = chain.signals;
  const rewardedHits = program.rewarded.map(r => ({ rule: r, hit: matches(r, ids) })).filter(x => x.hit);
  const excludedHits = program.notRewarded.map(r => ({ rule: r, hit: matches(r, ids) })).filter(x => x.hit);

  let verdict;
  let why;
  if (excludedHits.length && !rewardedHits.length) {
    verdict = 'likely_not_eligible';
    why = 'The finding matches a class this program lists as not rewarded, and no rewarded class was detected.';
  } else if (rewardedHits.length && excludedHits.length) {
    verdict = 'needs_review';
    why = 'The finding matches both a rewarded class and a not-rewarded class. Check which one the evidence actually supports.';
  } else if (rewardedHits.length) {
    verdict = 'possibly_eligible';
    why = 'The finding matches a class this program lists as rewarded. It still needs reliable reproduction on your own test accounts and the program\'s triage.';
  } else {
    verdict = 'needs_real_impact';
    why = 'No rewarded or excluded class was clearly detected. Show a concrete security impact (data exfiltration, unauthorized action, or a crossed access boundary) before deciding.';
  }

  // Keep the existing copilot verdict visible; if it disagrees, say so.
  const copilotMap = { likely_excluded: 'likely_not_eligible', needs_real_impact: 'needs_real_impact', possibly_eligible: 'possibly_eligible' };
  const copilotVerdict = copilotMap[base.verdict] || base.verdict;

  return {
    refused: false,
    program: { id: program.id, name: program.name, url: program.url, rulesChecked: program.checked, rulesSource: program.source },
    verdict,
    why,
    matchedRewardedClasses: rewardedHits.map(x => ({ id: x.rule.id, label: x.rule.label, matchedSignals: x.hit })),
    matchedNotRewardedClasses: excludedHits.map(x => ({ label: x.rule.label, matchedSignals: x.hit })),
    programRewardedClasses: program.rewarded.map(r => ({ id: r.id, label: r.label })),
    programNotRewardedClasses: program.notRewarded.map(r => r.label),
    impactChainCopilotVerdict: copilotVerdict,
    impactChainCopilotReason: base.reasonEn,
    openChainStages: chain.openStages,
    safeNextSteps: base.nextStepsEn,
    programCaveat: program.caveat,
    disclaimer: DISCLAIMER
  };
}

function write_bounty_report(args) {
  const a = args || {};
  const finding = String(a.finding || a.impact || '').trim();
  const mode = a.mode === 'self-fix' ? 'self-fix' : 'bounty';
  const lang = a.lang === 'zh' ? 'zh' : 'en';
  let program = null;
  let judged = null;
  if (mode === 'bounty') {
    const p = programs.getProgram(String(a.program || '').trim());
    if (!p) return { error: 'unknown program: ' + (a.program || '(none)'), knownPrograms: programs.listPrograms().map(x => x.id) };
    program = p.reportProgram || { id: p.id, name: p.name, platform: p.platform, url: p.url, checked: p.checked };
  }
  const unsafe = copilot.checkUnsafeIntent([finding, a.title, a.repro].join(' '));
  if (unsafe.refused) return { refused: true, reason: unsafe.en };

  if (finding && mode === 'bounty') judged = judge_bounty_eligibility({ finding, program: a.program });
  const copilotResult = finding ? copilot.classifyDeterministic(finding, program || undefined) : null;

  const draft = writer.buildDraft({
    program: program || undefined,
    mode,
    lang,
    title: a.title,
    asset: a.asset,
    impact: a.impact || finding,
    repro: a.repro,
    copilotResult
  });

  const chain = classifyImpactChain(finding);
  const heading = lang === 'zh' ? '## 影响链图（入口 → 注入/缺陷 → 动作 → 安全影响）' : '## Impact-chain graph (entry → injection/flaw → action → security impact)';
  const judgeLine = judged && !judged.error && !judged.refused
    ? '\n\n' + (lang === 'zh' ? '- 按计划规则预判：' : '- Program-rule pre-check: ') + judged.verdict + ' — ' + judged.why
    : '';
  const markdown = draft + '\n' + heading + '\n\n' + renderChainMarkdown(chain) + judgeLine + '\n';

  return {
    refused: false,
    program: program ? program.id : 'own-asset',
    mode,
    lang,
    markdown,
    impactChain: chain.refused ? chain : { stages: chain.stages, graph: chain.graph, mermaid: chain.mermaid, openStages: chain.openStages },
    eligibility: judged && !judged.error ? { verdict: judged.verdict, why: judged.why } : null,
    note: 'Draft only. Review it, fill the evidence placeholders, and submit it yourself. Nothing is submitted automatically.'
  };
}

function agent_self_check(args) {
  const a = args || {};
  let config = a.config;
  if (typeof config === 'string') {
    try { config = JSON.parse(config); } catch (e) { return { error: 'config is not valid JSON: ' + e.message }; }
  }
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    return { error: 'config must be a JSON object describing the agent setup' };
  }
  const card = selfCheck.scorecard(config);
  return Object.assign({}, card, {
    text: selfCheck.render(card),
    note: 'Checks what the config declares. It cannot observe runtime behavior, so "pass" means the declared setup includes the control, not that the agent is secure.'
  });
}

function list_programs() {
  return { programs: programs.listPrograms(), rulesChecked: programs.CHECKED };
}

module.exports = { classify_impact_chain, judge_bounty_eligibility, write_bounty_report, agent_self_check, list_programs };
