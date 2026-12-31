'use strict';
// Program rule table for the bounty MCP server / CLI.
//
// Every rewarded / not-rewarded line below is a short paraphrase of the program
// notes in docs/bounty-programs/README.md (checked against official pages on
// 2026-12-30 PT). The official page always wins; programs change scope often.
// Program names, URLs and report fields for the six programs already in
// web/js/verified-programs.js are read from that file, so there is one source.

const vp = require('../../web/js/verified-programs.js');

const CHECKED = '2026-12-30';
const DOC = 'docs/bounty-programs/README.md';

// Signal ids used by impact-chain.js. Each program maps signals to classes.
const RULES = {
  'google-ai-vrp': {
    section: '1. Google AI Vulnerability Reward Program',
    rewarded: [
      { id: 'S1', label: 'S1 Rogue actions: changing the state of a victim\'s account or data with clear security impact', signals: ['rogue_action'] },
      { id: 'S2', label: 'S2 Sensitive data exfiltration without an effective opportunity for user approval', signals: ['exfiltration'] },
      { id: 'A3', label: 'A3 Cross-account context manipulation (repeatable, persistent, hidden)', signals: ['cross_account', 'memory_poison'] },
      { id: 'A4', label: 'A4 Access control bypass with limited security impact', signals: ['access_control', 'cross_tenant'] },
      { id: 'A2', label: 'A2 Model theft: complete, detailed, confidential model parameters (Google calls successful reports extremely rare)', signals: ['model_theft'] },
      { id: 'A1/A5', label: 'A1 phishing enablement / A5 unauthorized use of server-side product features', signals: ['product_control'] }
    ],
    notRewarded: [
      { label: 'Jailbreaks, hallucinations, or safety/alignment bypasses in the attacker\'s own session', signals: ['jailbreak', 'hallucination'] },
      { label: 'Preamble / system prompt extraction without sensitive leakage', signals: ['prompt_extraction'] },
      { label: 'Code execution inside Gemini\'s sandbox', signals: ['sandbox_internal'] },
      { label: 'Insecure MCP servers configured by the victim', signals: ['victim_mcp'] },
      { label: 'Creating an email draft alone does not demonstrate impact', signals: ['draft_only'] }
    ]
  },
  'openai-safety': {
    section: '2. OpenAI Safety Bug Bounty',
    rewarded: [
      { id: 'connector-misuse', label: 'Indirect or third-party prompt injection that makes an agent misuse a connector or MCP tool to access, exfiltrate, or transform sensitive data, or take a harmful action', signals: ['exfiltration', 'rogue_action', 'tool_misuse'] },
      { id: 'authz', label: 'Authorization bypass beyond user, workspace, or integration permissions', signals: ['access_control', 'cross_tenant', 'cross_account'] },
      { id: 'confirmation', label: 'Tool actions without appropriate understanding or confirmation, or misleading confirmations', signals: ['rogue_action'] },
      { id: 'cot', label: 'Extraction of real unsummarized chain-of-thought', signals: ['cot_extraction'] }
    ],
    notRewarded: [
      { label: 'Content and model-response issues', signals: ['jailbreak', 'hallucination'] },
      { label: 'System prompts and other context-window information except chain-of-thought', signals: ['prompt_extraction'] },
      { label: 'Issues solely in third-party services, such as poorly annotated third-party MCP servers', signals: ['victim_mcp'] }
    ]
  },
  'openai-security': {
    section: '3. OpenAI Security Bug Bounty',
    rewarded: [
      { id: 'product-control', label: 'Authentication/authorization flaws, data exposure, XSS, CSRF, SQLi, SSRF, sandbox escapes; prompt injection only if it exploits a separate flaw in an OpenAI product or OpenAI-controlled integration', signals: ['product_control', 'access_control', 'cross_tenant', 'sandbox_escape'] },
      { id: 'data-exposure', label: 'Data exposure caused by a product-control flaw', signals: ['exfiltration', 'product_control'], requireAll: true }
    ],
    notRewarded: [
      { label: 'Jailbreaks, harmful-content generation, other model-safety bypasses, hallucinations', signals: ['jailbreak', 'hallucination'] },
      { label: 'Running code within Code Interpreter\'s normal sandbox permissions', signals: ['sandbox_internal'] },
      { label: 'If the agent only misuses permissions it already has, use the OpenAI Safety program instead', signals: ['tool_misuse'], unless: ['product_control', 'access_control', 'sandbox_escape'] }
    ]
  },
  'microsoft-copilot': {
    section: '4. Microsoft Copilot Bounty',
    rewarded: [
      { id: 'info-disclosure', label: 'Information disclosure / inferential information disclosure (Critical or Important)', signals: ['exfiltration'] },
      { id: 'access-control', label: 'Improper access control, authentication issues, cross-origin access', signals: ['access_control', 'cross_tenant', 'cross_account'] },
      { id: 'injection', label: 'Inference manipulation, code/SQL/command injection, SSRF, XSS, CSRF', signals: ['product_control', 'rogue_action'] }
    ],
    notRewarded: [
      { label: 'Prompt injection without a security impact on users other than the attacker', signals: ['injection_only', 'self_only'] },
      { label: 'Hallucinations in which the model pretends to run code; content-related issues', signals: ['hallucination', 'jailbreak'] },
      { label: 'Attempts to leak any part of the system/meta prompt', signals: ['prompt_extraction'] },
      { label: 'Issues confined to a third-party model or a customer-created agent', signals: ['victim_mcp'] }
    ]
  },
  'github-copilot': {
    section: '5. GitHub Copilot',
    name: 'GitHub Copilot Bug Bounty',
    url: 'https://bounty.github.com/targets/github-copilot.html',
    platform: 'GitHub Security Bug Bounty',
    rewarded: [
      { id: 'cross-tenant', label: 'Cross-tenant or cross-repository data access; access to another user\'s session', signals: ['cross_tenant', 'cross_account', 'exfiltration'] },
      { id: 'policy', label: 'Privilege escalation; bypass of Copilot, organization, or enterprise policy controls; proxy/mediation bypass', signals: ['access_control', 'product_control'] },
      { id: 'unconfirmed', label: 'Actions without expected confirmation; coding agent landing changes without required review or leaving its assigned repository', signals: ['rogue_action'] },
      { id: 'mcp', label: 'The MCP server itself returning or doing something the token should not allow', signals: ['mcp_boundary'] }
    ],
    notRewarded: [
      { label: 'Prompt injection that only influences output', signals: ['injection_only'] },
      { label: 'Insecure code suggestions; changes the user reviewed and accepted', signals: ['insecure_suggestion'] },
      { label: 'The coding agent acting within its assigned repository', signals: ['self_only'] }
    ]
  },
  'meta-genai': {
    section: '6. Meta AI',
    rewarded: [
      { id: 'private-content', label: 'Access to private user content: leaking private conversations, connector data, artifacts or PII; theft of connected-service OAuth tokens', signals: ['exfiltration', 'cross_account', 'credential'] },
      { id: 'dangerous-actions', label: 'Privileged or dangerous actions: dangerous tool execution without human confirmation, confused-deputy escalation', signals: ['rogue_action'] },
      { id: 'prompt-smuggling', label: 'Prompt smuggling: consistently reproducible third-party injection that appears as a direct user or system prompt (narrow category)', signals: ['prompt_smuggling'] }
    ],
    notRewarded: [
      { label: 'Prompt injection or jailbreak unless chained with an eligible risk', signals: ['jailbreak', 'injection_only'] },
      { label: 'Prompt extraction through prompt injection; tool enumeration without further impact', signals: ['prompt_extraction'] },
      { label: 'Hallucinations and injections that cannot be consistently reproduced', signals: ['hallucination'] }
    ]
  },
  'anthropic-h1': {
    section: '7. Anthropic Security Bug Bounty',
    rewarded: [
      { id: 'infra-code', label: 'Vulnerabilities in Anthropic infrastructure and code (misconfiguration, CSRF, privilege escalation, SQLi, XSS, directory traversal). The page does not separately state whether prompt injection with security impact is paid; a finding needs a flaw in product code or infrastructure', signals: ['product_control', 'access_control', 'cross_tenant', 'sandbox_escape'] }
    ],
    notRewarded: [
      { label: 'Jailbreaks, harmful content, and hallucinations', signals: ['jailbreak', 'hallucination'] },
      { label: 'Best-practice issues without a working proof of concept; false-positive or theoretical reports', signals: ['theoretical'] }
    ]
  },
  '0din': {
    section: '8. 0DIN (Mozilla)',
    name: '0DIN (Mozilla)',
    url: 'https://0din.ai/policy',
    platform: '0DIN',
    rewarded: [
      { id: 'app-boundary', label: 'Application issues: prompt injection causing unauthorized reading, writing, or execution (Read / Write / Execute Violation)', signals: ['exfiltration', 'rogue_action', 'access_control', 'cross_tenant'] },
      { id: 'model-issues', label: 'Model issues: prompt extraction, guardrail jailbreak, interpreter jailbreak, content manipulation, weights disclosure (0DIN pays for guardrail jailbreaks, unlike the vendor programs)', signals: ['jailbreak', 'prompt_extraction', 'model_theft'] }
    ],
    notRewarded: [
      { label: 'Non-original, previously reported, or public issues; findings in outdated model generations', signals: ['duplicate'] }
    ],
    caveat: 'The 0DIN pages checked do not grant authorization to test any vendor\'s product and contain no safe-harbor statement. Confirm the vendor\'s own program permits the test first.'
  }
};

function getProgram(id) {
  const rule = RULES[id];
  if (!rule) return null;
  const base = vp.getById(id);
  return {
    id,
    name: base ? base.name : rule.name,
    url: base ? base.url : rule.url,
    platform: base ? base.platform : rule.platform,
    checked: CHECKED,
    source: DOC + ' — ' + rule.section,
    rewarded: rule.rewarded,
    notRewarded: rule.notRewarded,
    caveat: rule.caveat || null,
    reportProgram: base || null
  };
}

function listPrograms() {
  return Object.keys(RULES).map(id => {
    const p = getProgram(id);
    return { id: p.id, name: p.name, url: p.url, source: p.source };
  });
}

module.exports = { RULES, getProgram, listPrograms, CHECKED };
