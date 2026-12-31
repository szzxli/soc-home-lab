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
const { checkEvidence, renderEvidenceMarkdown } = require('./evidence.js');
const { scopeMatch } = require('./scope.js');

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

  // Scope check on a declared asset, independent of vulnerability class.
  let scope = null;
  const asset = String((args && args.asset) || '').trim();
  if (asset) {
    scope = scopeMatch({ asset, program: program.id });
    if (scope.result === 'out_of_scope') {
      verdict = 'out_of_scope';
      why = 'The declared asset is out of scope for ' + program.name + ' (' + scope.matchedRule + '). Vulnerability class does not change this.';
    } else if (scope.result === 'unknown') {
      why += ' The declared asset did not match a recorded scope rule; confirm scope on the official page.';
    }
  }

  return {
    refused: false,
    program: { id: program.id, name: program.name, url: program.url, rulesChecked: program.checked, rulesSource: program.source },
    scope,
    verdict,
    why,
    matchedRewardedClasses: rewardedHits.map(x => ({ id: x.rule.id, label: x.rule.label, matchedSignals: x.hit })),
    matchedNotRewardedClasses: excludedHits.map(x => ({ label: x.rule.label, matchedSignals: x.hit })),
    programRewardedClasses: program.rewarded.map(r => ({ id: r.id, label: r.label })),
    programNotRewardedClasses: program.notRewarded.map(r => r.label),
    impactChainCopilotVerdict: scope && scope.result === 'out_of_scope' ? 'out_of_scope' : copilotVerdict,
    impactChainCopilotReason: scope && scope.result === 'out_of_scope' ? why : base.reasonEn,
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
  const unsafe = copilot.checkUnsafeIntent([finding, a.title, a.repro].join('\n'));
  if (unsafe.refused) return { refused: true, reason: unsafe.en };

  if (finding && mode === 'bounty') judged = judge_bounty_eligibility({ finding, program: a.program, asset: a.asset });
  let copilotResult = finding ? copilot.classifyDeterministic(finding, program || undefined) : null;
  let scope = null;
  const assetText = String(a.asset || '').trim();
  if (assetText && mode === 'bounty') scope = scopeMatch({ asset: assetText, program: a.program });
  const outOfScope = !!(scope && !scope.error && scope.result === 'out_of_scope');
  const outOfScopeEn = outOfScope
    ? 'The declared asset is out of scope for ' + program.name + ' (' + scope.matchedRule + '). Do not submit this finding to this program.'
    : '';
  const outOfScopeZh = outOfScope
    ? '所声明的资产不在 ' + program.name + ' 的范围内（' + scope.matchedRule + '）。请勿向该计划提交此发现。'
    : '';
  if (outOfScope) {
    copilotResult = Object.assign({}, copilotResult || {}, {
      verdict: 'out_of_scope',
      reasonEn: outOfScopeEn,
      reasonZh: outOfScopeZh
    });
  }

  let draft = writer.buildDraft({
    program: program || undefined,
    mode,
    lang,
    title: a.title,
    asset: a.asset,
    impact: a.impact || finding,
    repro: a.repro,
    copilotResult
  });

  if (outOfScope) {
    // Replace the candidate-severity headline too, so section 3 agrees throughout.
    const lines = draft.split('\n');
    const idx = lines.findIndex(l => l.startsWith('## 3. '));
    if (idx >= 0 && idx + 1 < lines.length) {
      lines[idx + 1] = lang === 'zh'
        ? 'out_of_scope — 不评估该计划下的严重度。'
        : 'out_of_scope — severity under this program is not assessed.';
    }
    const head = lines.findIndex(l => l.startsWith('# '));
    if (head >= 0) {
      lines[head] += lang === 'zh' ? '（不在范围内：out_of_scope）' : ' (out_of_scope)';
    }
    draft = lines.join('\n');
    draft = '> **OUT OF SCOPE — ' + (lang === 'zh' ? outOfScopeZh : outOfScopeEn) + '**\n\n' + draft;
  }

  const chain = classifyImpactChain(finding);
  const heading = lang === 'zh' ? '## 影响链图（入口 → 注入/缺陷 → 动作 → 安全影响）' : '## Impact-chain graph (entry → injection/flaw → action → security impact)';
  const judgeLine = judged && !judged.error && !judged.refused
    ? '\n\n' + (lang === 'zh' ? '- 按计划规则预判：' : '- Program-rule pre-check: ') + judged.verdict + ' — ' + judged.why
    : '';
  const scopeLine = scope && !scope.error
    ? '\n- Scope check for declared asset "' + assetText.replace(/"/g, "'") + '": ' + scope.result + ' — ' + scope.reason + (scope.matchedRule ? ' (rule: ' + scope.matchedRule + ')' : '')
    : '';

  const gate = checkEvidence({
    reproductions: a.reproductions,
    successful: a.successful,
    total: a.total,
    control: a.control !== undefined ? a.control : a.controlRun,
    evidence: a.evidence !== undefined ? a.evidence : a.artifacts
  });
  const gateHeading = '## Evidence gate';
  const stamp = gate.complete ? '' : '> **INCOMPLETE — evidence gate not met.** See the evidence-gate checklist at the end of this draft.\n\n';
  const markdown = stamp + draft + '\n' + heading + '\n\n' + renderChainMarkdown(chain) + judgeLine + scopeLine + '\n\n' + gateHeading + '\n\n' + renderEvidenceMarkdown(gate) + '\n';

  return {
    refused: false,
    program: program ? program.id : 'own-asset',
    mode,
    lang,
    markdown,
    impactChain: chain.refused ? chain : { stages: chain.stages, graph: chain.graph, mermaid: chain.mermaid, openStages: chain.openStages },
    eligibility: judged && !judged.error ? { verdict: judged.verdict, why: judged.why, scope: judged.scope || null } : null,
    scope: scope && !scope.error ? scope : null,
    evidenceGate: gate,
    reportStatus: gate.complete ? 'EVIDENCE_DECLARED' : 'INCOMPLETE',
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

function check_evidence(args) {
  const a = args || {};
  let input = a;
  if (typeof a.evidence_json === 'string') {
    try { input = JSON.parse(a.evidence_json); } catch (e) { return { error: 'evidence_json is not valid JSON: ' + e.message }; }
  }
  const gate = checkEvidence(input);
  return Object.assign({}, gate, { markdown: renderEvidenceMarkdown(gate) });
}

function scope_match(args) {
  return scopeMatch(args || {});
}

module.exports = { check_evidence, scope_match, classify_impact_chain, judge_bounty_eligibility, write_bounty_report, agent_self_check, list_programs };
