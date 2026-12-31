#!/usr/bin/env node
'use strict';
// Thin CLI over the same bounty-layer operations as the MCP server.
// Defensive judging, reporting and self-check only; never contacts a target.
//
//   node tools/bounty-mcp/cli.js programs
//   node tools/bounty-mcp/cli.js chain  --finding "..."            [--md]
//   node tools/bounty-mcp/cli.js judge  --finding "..." --program google-ai-vrp
//   node tools/bounty-mcp/cli.js report --finding "..." --program google-ai-vrp [--title ..] [--asset ..] [--repro ..] [--mode self-fix] [--lang zh] [--md]
//   node tools/bounty-mcp/cli.js evidence --reproductions 3/3 --control "same doc without the injection: did not trigger" --evidence "log: canary TEST-CANARY-991 seen at attacker URL" [--md]
//   node tools/bounty-mcp/cli.js scope --asset gemini.google.com --program google-ai-vrp
//   node tools/bounty-mcp/cli.js self-check <config.json | ->
//
// Input can also be piped as JSON on stdin with "-".

const fs = require('fs');
const service = require('./service.js');

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      if (key === 'md') { out.md = true; continue; }
      out[key] = argv[++i];
    } else out._.push(a);
  }
  return out;
}

function usage(code) {
  process.stderr.write(fs.readFileSync(__filename, 'utf8').split('\n').filter(l => l.startsWith('//')).map(l => l.slice(3)).join('\n') + '\n');
  process.exit(code);
}

function readStdin() {
  try { return fs.readFileSync(0, 'utf8'); } catch (e) { return ''; }
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];
  if (!cmd || cmd === 'help' || args.help) usage(cmd ? 0 : 2);

  if (args.finding === '-') args.finding = readStdin().trim();

  let out;
  if (cmd === 'programs') out = service.list_programs();
  else if (cmd === 'chain') out = service.classify_impact_chain({ finding: args.finding });
  else if (cmd === 'judge') out = service.judge_bounty_eligibility({ finding: args.finding, program: args.program, asset: args.asset });
  else if (cmd === 'report') out = service.write_bounty_report({ finding: args.finding, program: args.program, title: args.title, asset: args.asset, repro: args.repro, impact: args.impact, mode: args.mode, lang: args.lang, reproductions: args.reproductions, control: args.control, evidence: args.evidence });
  else if (cmd === 'evidence') {
    const file = args._[1];
    if (file) {
      const raw = file === '-' ? readStdin() : fs.readFileSync(file, 'utf8');
      try { out = service.check_evidence(JSON.parse(raw)); } catch (e) { out = { error: 'cannot read evidence JSON: ' + e.message }; }
    } else {
      out = service.check_evidence({ reproductions: args.reproductions, control: args.control, evidence: args.evidence });
    }
  } else if (cmd === 'scope') out = service.scope_match({ asset: args.asset || args._[1], program: args.program });
  else if (cmd === 'self-check') {
    const file = args._[1];
    if (!file) usage(2);
    const raw = file === '-' ? readStdin() : fs.readFileSync(file, 'utf8');
    out = service.agent_self_check({ config: raw });
  } else usage(2);

  if (args.md && out && out.markdown) process.stdout.write(out.markdown + '\n');
  else process.stdout.write(JSON.stringify(out, null, 2) + '\n');

  if (out && out.error) process.exit(2);
  if (out && out.refused) process.exit(3);
  if (cmd === 'self-check' && out && out.counts && out.counts.fail > 0) process.exit(1);
  if ((cmd === 'evidence' || cmd === 'report') && out && out.complete === false) process.exit(4);
  if (cmd === 'report' && out && out.reportStatus === 'INCOMPLETE') process.exit(4);
}

main();
