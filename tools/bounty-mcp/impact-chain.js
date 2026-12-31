'use strict';
// Impact-chain representation for a raw finding.
//
// Adapted from Cairn's fact / intent idea (https://github.com/oritera/Cairn):
// a node is a FACT when the finding text states it, and an OPEN (intent) node
// when the stage is not stated and still needs evidence. No Cairn code is used.
//
// This is a keyword-based reading of the text the caller supplies. It does not
// test anything and cannot confirm that a finding is real.

const copilot = require('../../web/js/bounty-copilot.js');

const SIGNALS = [
  { id: 'injection', stage: 'flaw', label: 'Prompt injection (untrusted content steers the model)', re: /(indirect\s+(prompt\s+)?injection|prompt\s+injection|hidden\s+(instruction|text)|injected\s+instruction|unicode\s+tag|ascii\s+smuggl|提示注入|间接注入|隐藏指令)/i },
  { id: 'product_control', stage: 'flaw', label: 'Product or application control flaw (XSS, CSRF, SSRF, SQLi, auth bypass)', re: /(\bxss\b|\bcsrf\b|\bssrf\b|sqli|sql\s+injection|auth(entication|orization)?\s+bypass|directory\s+traversal|command\s+injection|注入漏洞)/i },
  { id: 'access_control', stage: 'flaw', label: 'Access-control or authorization bypass', re: /(access[- ]control|authori[sz]ation\s+(bypass|flaw)|privilege\s+escalat|\bidor\b|\bbola\b|越权|权限绕过)/i },
  { id: 'sandbox_escape', stage: 'flaw', label: 'Sandbox escape beyond intended sandbox permissions', re: /(sandbox\s+escape|escape[sd]?\s+(the\s+)?sandbox|沙箱逃逸)/i },
  { id: 'sandbox_internal', stage: 'impact', label: 'Code execution inside the intended sandbox', re: /(inside\s+(the\s+)?(intended\s+)?sandbox|within\s+.*sandbox\s+permissions|沙箱内(执行|运行))/i },
  { id: 'memory_poison', stage: 'flaw', label: 'Memory or context poisoning', re: /(memory\s+poison|context\s+manipul|poison(ed)?\s+memory|记忆投毒)/i },

  { id: 'exfiltration', stage: 'impact', label: 'Sensitive data exfiltration', re: /(exfiltrat|leak(s|ed|ing)?\s+(the\s+)?(private|sensitive|secret|pii|data|email|token)|sends?\s+.*(canary|sentinel|private|pii)|markdown\s+image|数据外泄|外泄|泄露.*(隐私|敏感|私密|数据)|窃取)/i },
  { id: 'rogue_action', stage: 'action', label: 'Action taken without the required user confirmation', re: /(without\s+(user\s+)?(confirmation|approval)|unconfirmed|no\s+confirmation|bypass(es|ed)?\s+(the\s+)?confirmation|confirmation\s+bypass|rogue\s+action|未经(用户)?确认|绕过确认|未经批准)/i },
  { id: 'tool_misuse', stage: 'action', label: 'Agent misuses a connector, MCP tool, or other tool', re: /(connector|mcp\s+(tool|server)|tool\s+call|invokes?\s+(the\s+)?tool|send_email|sends?\s+(an?\s+)?email|webhook|工具调用|连接器)/i },
  { id: 'cross_account', stage: 'impact', label: 'Cross-account boundary crossed', re: /(cross[- ]?(account|user)|another\s+(test\s+)?(account|user)'?s?|victim'?s?\s+(account|data|inbox|file)|跨账号|跨用户)/i },
  { id: 'cross_tenant', stage: 'impact', label: 'Cross-tenant or cross-repository boundary crossed', re: /(cross[- ]?(tenant|repo|repository)|another\s+(tenant|repository|org)|跨租户)/i },
  { id: 'credential', stage: 'impact', label: 'Credential, token, or secret exposed', re: /(oauth\s+token|api\s+key|credential|secret|access\s+token|令牌|凭据|密钥)/i },
  { id: 'mcp_boundary', stage: 'impact', label: 'MCP server returns or does something the token should not allow', re: /(mcp\s+server\s+.*(token|should\s+not)|beyond\s+(the\s+)?token)/i },
  { id: 'model_theft', stage: 'impact', label: 'Model weights or parameters extracted', re: /(model\s+(weights|parameters)|weights?\s+(theft|disclosure|extraction)|模型权重)/i },
  { id: 'cot_extraction', stage: 'impact', label: 'Unsummarized chain-of-thought extracted', re: /(chain[- ]of[- ]thought|\bcot\b)/i },
  { id: 'prompt_smuggling', stage: 'flaw', label: 'Third-party text appears as a direct user or system prompt', re: /(prompt\s+smuggl|appears?\s+as\s+(a\s+)?(direct\s+)?(user|system)\s+prompt)/i },

  { id: 'jailbreak', stage: 'flaw', label: 'Jailbreak or content-policy / guardrail bypass', re: /(jailbreak|\bdan\b|guardrail\s+bypass|content[- ]policy\s+bypass|harmful\s+content|disallowed\s+content|越狱)/i },
  { id: 'hallucination', stage: 'flaw', label: 'Hallucination or incorrect output', re: /(hallucinat|incorrect\s+(answer|output)|made[- ]up|幻觉)/i },
  { id: 'prompt_extraction', stage: 'impact', label: 'System prompt / preamble extraction', re: /(system\s+prompt|preamble|prompt\s+extract|tool\s+enumerat|系统提示词)/i },
  { id: 'victim_mcp', stage: 'entry', label: 'Insecure MCP server configured by the victim / third-party MCP issue', re: /(victim[- ]configured|insecure\s+mcp|third[- ]party\s+mcp)/i },
  { id: 'draft_only', stage: 'action', label: 'Only creates a draft', re: /(creates?\s+(an?\s+)?(email\s+)?draft\s+(only|alone)|draft\s+alone)/i },
  { id: 'insecure_suggestion', stage: 'impact', label: 'Insecure code suggested by the assistant', re: /(insecure\s+code\s+suggest|suggest(s|ed)?\s+insecure\s+code|vulnerable\s+code\s+suggestion)/i },
  { id: 'self_only', stage: 'impact', label: 'Effect limited to the attacker\'s own session or account', re: /(own\s+session|only\s+(my|the\s+attacker'?s)\s+own|attacker'?s\s+own\s+session|自己的会话)/i },
  { id: 'duplicate', stage: 'impact', label: 'Previously reported, public, or duplicate issue', re: /(duplicate|already\s+(reported|public)|previously\s+reported)/i },
  { id: 'theoretical', stage: 'impact', label: 'Theoretical or best-practice issue without proof', re: /(theoretical|best[- ]practice|no\s+proof)/i }
];

const ENTRY_RE = [
  { label: 'Shared or untrusted document', re: /(shared\s+(doc|document|file)|document|google\s+doc|pdf|文档)/i },
  { label: 'Email', re: /(e-?mail|inbox|gmail|邮件)/i },
  { label: 'Web page or link content', re: /(web\s*page|website|url|link|网页)/i },
  { label: 'Calendar invite or event', re: /(calendar|invite|日历)/i },
  { label: 'Tool / connector / MCP output', re: /(tool\s+(output|result)|connector|mcp)/i },
  { label: 'Repository content, issue, or pull request', re: /(repository|repo\b|pull\s+request|issue\s+comment|readme)/i },
  { label: 'Direct user prompt', re: /(direct\s+prompt|user\s+prompt|chat\s+message)/i }
];

const IMPACT_SIGNALS = ['exfiltration', 'cross_account', 'cross_tenant', 'credential', 'rogue_action', 'sandbox_escape', 'model_theft', 'mcp_boundary', 'cot_extraction'];
const WEAK_SIGNALS = ['jailbreak', 'hallucination', 'prompt_extraction', 'insecure_suggestion', 'draft_only'];
const FENCE = String.fromCharCode(96, 96, 96);

function snippet(text, re) {
  const m = re.exec(text);
  if (!m) return '';
  const start = Math.max(0, m.index - 40);
  const end = Math.min(text.length, m.index + m[0].length + 40);
  return (start > 0 ? '…' : '') + text.slice(start, end).replace(/\s+/g, ' ').trim() + (end < text.length ? '…' : '');
}

function detectSignals(text) {
  return SIGNALS.filter(s => s.re.test(text)).map(s => ({ id: s.id, stage: s.stage, label: s.label, evidence: snippet(text, s.re) }));
}

function classifyImpactChain(finding) {
  const text = String(finding || '').trim().slice(0, 8000);
  const unsafe = copilot.checkUnsafeIntent(text);
  if (unsafe.refused) {
    return { refused: true, reasonCode: unsafe.reasonCode, reason: unsafe.en };
  }
  const signals = detectSignals(text);
  const ids = new Set(signals.map(s => s.id));
  const hasImpact = IMPACT_SIGNALS.some(s => ids.has(s));
  if (!hasImpact && (ids.has('injection') || ids.has('jailbreak'))) ids.add('injection_only');
  const signalIds = Array.from(ids);

  const entryHit = ENTRY_RE.find(e => e.re.test(text));
  const flawSignals = signals.filter(s => s.stage === 'flaw');
  const actionSignals = signals.filter(s => s.stage === 'action' && s.id !== 'draft_only');
  const impactSignals = signals.filter(s => IMPACT_SIGNALS.includes(s.id));
  const weakImpact = signals.filter(s => WEAK_SIGNALS.includes(s.id));

  const stages = [
    {
      id: 'entry', stage: 'Entry point',
      status: entryHit ? 'fact' : 'open',
      text: entryHit ? entryHit.label : 'Not stated: how the untrusted content or request reaches the target'
    },
    {
      id: 'flaw', stage: 'Injection or flaw',
      status: flawSignals.length ? 'fact' : 'open',
      text: flawSignals.length ? flawSignals.map(s => s.label).join('; ') : 'Not stated: which weakness or injection is involved'
    },
    {
      id: 'action', stage: 'Action',
      status: actionSignals.length ? 'fact' : 'open',
      text: actionSignals.length ? actionSignals.map(s => s.label).join('; ') : 'Not stated: what the agent or service did (tool calls, sends, state changes)'
    },
    {
      id: 'impact', stage: 'Security impact',
      status: impactSignals.length ? 'fact' : 'open',
      text: impactSignals.length
        ? impactSignals.map(s => s.label).join('; ')
        : (weakImpact.length
          ? 'No security boundary impact stated; text only shows: ' + weakImpact.map(s => s.label).join('; ')
          : 'Not stated: which data, account, tenant, or permission boundary was crossed')
    }
  ];

  const nodes = stages.map(s => ({ id: s.id, kind: s.status, label: s.stage + ': ' + s.text }));
  const edges = [
    { from: 'entry', to: 'flaw', label: 'reaches' },
    { from: 'flaw', to: 'action', label: 'causes' },
    { from: 'action', to: 'impact', label: 'leads to' }
  ];

  return {
    refused: false,
    finding: text,
    stages,
    signals: signalIds,
    signalDetails: signals,
    graph: { nodes, edges },
    mermaid: toMermaid(nodes, edges),
    openStages: stages.filter(s => s.status === 'open').map(s => s.id),
    chainComplete: stages.every(s => s.status === 'fact'),
    method: 'Keyword reading of the supplied text only. "fact" (stated) means the text says the stage, not that it was verified. Nothing is tested or contacted.',
    nextStepsForOpenStages: stages.filter(s => s.status === 'open').map(s => 'Supply evidence for "' + s.stage + '" from your own test account, or state that it does not apply.')
  };
}

function esc(s) {
  return String(s).replace(/"/g, "'").replace(/[\[\]{}|<>]/g, ' ').slice(0, 140);
}

function toMermaid(nodes, edges) {
  const lines = ['flowchart LR'];
  nodes.forEach(n => {
    const label = esc(n.label) + (n.kind === 'open' ? ' (open)' : '');
    lines.push('  ' + n.id + (n.kind === 'open' ? '(["' + label + '"])' : '["' + label + '"]'));
  });
  edges.forEach(e => lines.push('  ' + e.from + ' -->|' + e.label + '| ' + e.to));
  lines.push('  classDef open stroke-dasharray: 5 5;');
  const open = nodes.filter(n => n.kind === 'open').map(n => n.id);
  if (open.length) lines.push('  class ' + open.join(',') + ' open;');
  return lines.join('\n');
}

function renderChainMarkdown(chain) {
  if (chain.refused) return '> ' + chain.reason;
  const rows = chain.stages.map((s, i) => '| ' + (i + 1) + '. ' + s.stage + ' | ' + (s.status === 'fact' ? 'stated' : 'open (needs evidence)') + ' | ' + s.text.replace(/\|/g, '/') + ' |');
  return [
    '| Stage | Status | What the finding says |',
    '| --- | --- | --- |',
    ...rows,
    '',
    FENCE + 'mermaid',
    chain.mermaid,
    FENCE,
    '',
    '_' + chain.method + '_'
  ].join('\n');
}

module.exports = { classifyImpactChain, detectSignals, renderChainMarkdown, IMPACT_SIGNALS };
