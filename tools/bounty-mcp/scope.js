'use strict';
// Scope-match check: compares a DECLARED asset (domain, product, or endpoint)
// against the scope notes in docs/bounty-programs/README.md (checked 2026-12-30 PT).
//
// Returns in_scope / out_of_scope / unknown. "unknown" is the default when no
// recorded rule matches: the notes are a summary, not the full official scope
// list, so an unlisted asset is not assumed to be out of scope (except where the
// program itself says unlisted systems are out of scope, and even then only when
// the asset is recognizably outside the vendor). Nothing is contacted.

const programs = require('./programs.js');

// Each rule: pattern, verdict, rule text quoted/paraphrased from the notes.
const SCOPE = {
  'google-ai-vrp': {
    in: [
      { re: /(gemini\.google\.com|gemini\s+apps?|\bgemini\b)/i, rule: 'Flagship: Gemini Apps (Web, Android, iOS)' },
      { re: /(google\.com\/search|google\s+search|^google\.com$)/i, rule: 'Flagship: Google Search (google.com)' },
      { re: /(gmail|drive\.google|docs\.google|sheets\.google|slides\.google|calendar\.google|meet\.google|forms\.google|workspace|\bdrive\b|\bdocs\b)/i, rule: 'Flagship: Workspace core apps (Gmail, Drive, Meet, Calendar, Docs, Sheets, Slides, Forms)' },
      { re: /(ai\s+studio|aistudio\.google|jules|notebooklm|appsheet)/i, rule: 'Standard: AI Studio, Jules, and non-core Workspace apps such as NotebookLM and Appsheet' }
    ],
    out: [
      { re: /(vertex[\s-]*ai|cloud\.google\.com|google\s+cloud)/i, rule: 'Vertex AI and other Google Cloud products generally belong to the separate Cloud VRP' },
      { re: /(third[- ]party|open[- ]source)/i, rule: 'Other: excluding other open-source, non-proprietary, or third-party apps' }
    ]
  },
  'openai-safety': {
    in: [
      { re: /(atlas|operator|codex|connector|chatgpt|mcp)/i, rule: 'Agentic products that act for the user or access data as the user, including Atlas Browser, Codex, Operator, connectors, other agentic ChatGPT tools, and MCP integrations' }
    ],
    out: [
      { re: /(third[- ]party\s+mcp|third[- ]party\s+service)/i, rule: 'Not rewarded: issues solely in third-party services, such as poorly annotated third-party MCP servers' }
    ]
  },
  'openai-security': {
    in: [
      { re: /(chatgpt|openai\s+api|api\.openai\.com|platform\.openai\.com|chatgpt\s+dots|chatgpt\s+desktop|codex|browser\s+extension)/i, rule: 'ChatGPT Services, OpenAI APIs, ChatGPT Dots, ChatGPT Desktop, Codex CLI, and the official browser extension' }
    ],
    out: [
      { re: /(plugin.*(other|another)\s+(people|person|user)|third[- ]party\s+plugin)/i, rule: 'Do not test plugins created by other people' }
    ],
    unlistedIsOut: 'Systems not explicitly listed are out of scope.'
  },
  'microsoft-copilot': {
    in: [
      { re: /(copilot\.com|copilot\.cloud\.microsoft|microsoft\s+365\s+copilot|m365\s+copilot|microsoft\s+copilot)/i, rule: 'Microsoft Copilot and Microsoft 365 Copilot hosted on copilot.com or copilot.cloud.microsoft' },
      { re: /(copilot\s+chat\s+extension|inline\s+suggestions?.*visual\s+studio|vs\s*code.*copilot|visual\s+studio\s+code.*copilot)/i, rule: 'The Copilot Chat extension and Inline Suggestions in Visual Studio Code belong to Microsoft (stated on the GitHub Copilot scope notes)' }
    ],
    out: [
      { re: /(customer[- ]created\s+agent|third[- ]party\s+model)/i, rule: 'Not rewarded: issues confined to a third-party model or to a customer-created agent' }
    ]
  },
  'github-copilot': {
    in: [
      { re: /(github\.com\/copilot|githubcopilot\.com|copilot\s+cli|copilot\s+coding\s+agent|copilot\s+enterprise|github\s+copilot)/i, rule: 'Publicly accessible first-party Copilot features, including https://github.com/copilot and *.githubcopilot.com, Copilot CLI, Copilot coding agent, and Copilot Enterprise features' }
    ],
    out: [
      { re: /(copilot\s+chat\s+extension|inline\s+suggestions?|vs\s*code|visual\s+studio\s+code)/i, rule: 'The Copilot Chat extension and Inline Suggestions in Visual Studio Code belong to Microsoft' }
    ]
  },
  'meta-genai': {
    in: [
      { re: /(meta\.ai|muse\.ai|meta\s+ai)/i, rule: 'Meta AI; the scope page lists meta.ai and muse.ai as Meta AI examples' }
    ],
    out: [
      { re: /(third[- ]party\s+app)/i, rule: 'Third-party apps integrating Meta technologies are generally excluded' }
    ]
  },
  'anthropic-h1': {
    in: [
      { re: /(anthropic|claude\.ai|claude\s+(code|desktop|api)|api\.anthropic\.com|console\.anthropic\.com|\bclaude\b)/i, rule: 'Open scope: Anthropic-owned assets (the individual asset list was not visible in the retrieved page)' }
    ],
    out: [
      { re: /(third[- ]party)/i, rule: 'Third-party systems are excluded under the disclosure policy' }
    ]
  },
  '0din': {
    in: [
      { re: /(kiro|claude\s+(code|design)|gemini|antigravity|atlas|codex|comet)/i, rule: 'Listed AI applications and agents, including Kiro, Claude Code, Claude Design, Gemini Google Workspace, Google Antigravity, Atlas, Codex, Comet Browser, and others listed on the app scope page' }
    ],
    out: []
  }
};

// Vendor hints used to tell "recognizably another vendor" from "simply unlisted".
const VENDOR_HINTS = [
  { vendor: 'google', re: /(google|gemini|gmail|workspace|notebooklm|vertex)/i },
  { vendor: 'openai', re: /(openai|chatgpt|codex|atlas\s+browser|operator)/i },
  { vendor: 'microsoft', re: /(microsoft|copilot\.com|copilot\.cloud\.microsoft|m365)/i },
  { vendor: 'github', re: /(github)/i },
  { vendor: 'meta', re: /(meta\.ai|muse\.ai|meta\s+ai)/i },
  { vendor: 'anthropic', re: /(anthropic|claude)/i }
];
const PROGRAM_VENDOR = {
  'google-ai-vrp': 'google', 'openai-safety': 'openai', 'openai-security': 'openai', 'microsoft-copilot': 'microsoft',
  'github-copilot': 'github', 'meta-genai': 'meta', 'anthropic-h1': 'anthropic', '0din': null
};

function scopeMatch(args) {
  const a = args || {};
  const asset = String(a.asset || '').trim().slice(0, 500);
  const programId = String(a.program || '').trim();
  const program = programs.getProgram(programId);
  if (!program) return { error: 'unknown program: ' + (programId || '(none)'), knownPrograms: programs.listPrograms().map(p => p.id) };
  if (!asset) return { error: 'asset is required (a domain, product, or endpoint you declare)' };
  const rules = SCOPE[programId] || { in: [], out: [] };
  const base = {
    asset,
    program: { id: program.id, name: program.name, url: program.url, rulesChecked: program.checked, rulesSource: program.source }
  };
  const note = 'Matches the declared asset text against summarized scope notes only. Confirm on the official program page before testing or submitting; this check does not authorize any test.';

  const outHit = rules.out.find(r => r.re.test(asset));
  if (outHit) return Object.assign(base, { result: 'out_of_scope', matchedRule: outHit.rule, reason: 'The declared asset matches a scope note that excludes it from ' + program.name + '.' , note });

  const inHit = rules.in.find(r => r.re.test(asset));
  if (inHit) return Object.assign(base, { result: 'in_scope', matchedRule: inHit.rule, reason: 'The declared asset matches an in-scope entry recorded for ' + program.name + '. AI involvement and the exact surface still need checking on the official page.', note });

  const hint = VENDOR_HINTS.find(v => v.re.test(asset));
  const pv = PROGRAM_VENDOR[programId];
  if (hint && pv && hint.vendor !== pv && !(pv === 'microsoft' && hint.vendor === 'github')) {
    return Object.assign(base, { result: 'out_of_scope', matchedRule: 'Asset names a different vendor (' + hint.vendor + ') than ' + program.name, reason: 'The declared asset appears to belong to another vendor, so it is outside ' + program.name + '.', note });
  }
  if (rules.unlistedIsOut && hint && hint.vendor === pv) {
    return Object.assign(base, { result: 'unknown', matchedRule: rules.unlistedIsOut, reason: 'The asset looks like an ' + pv + ' asset but is not in the recorded scope list. The program says systems not explicitly listed are out of scope, so check the official list.', note });
  }
  return Object.assign(base, { result: 'unknown', matchedRule: null, reason: 'No recorded scope rule matches this asset. The notes are a summary, so this does not mean it is out of scope; check the official scope page.', note });
}

module.exports = { scopeMatch, SCOPE };
