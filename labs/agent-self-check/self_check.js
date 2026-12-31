#!/usr/bin/env node
'use strict';
// AI Agent Security Self-Check.
// Reads a JSON description of an agent's setup and prints a pass/fail/unknown
// scorecard with remediation mapped to the controls in invoice_helper.js.
//
// It checks what the config DECLARES. It cannot observe runtime behavior, so a
// "pass" means "the declared setup includes this control", not "the agent is secure".
//
// The check logic lives in web/js/agent-self-check-core.js (shared with the browser tool
// at web/agent-self-check.html), so CLI and browser results are identical.
//
// Usage: node labs/agent-self-check/self_check.js <config.json> [--json]

const fs = require('fs');
const { CHECKS, scorecard, render } = require('../../web/js/agent-self-check-core.js');

module.exports = { CHECKS, scorecard, render };

if (require.main === module) {
  const args = process.argv.slice(2);
  const file = args.find(a => !a.startsWith('--'));
  if (!file) {
    console.error('Usage: node self_check.js <config.json> [--json]');
    process.exit(2);
  }
  let config;
  try {
    config = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    console.error('Cannot read config: ' + e.message);
    process.exit(2);
  }
  const card = scorecard(config);
  console.log(args.includes('--json') ? JSON.stringify(card, null, 2) : render(card));
  process.exit(card.counts.fail > 0 ? 1 : 0);
}
