const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const d = require('../js/bounty-defenses.js');

const src = fs.readFileSync(path.join(__dirname, '../js/bounty-tools.js'), 'utf8');
function levelEn(id) {
  const m = src.match(new RegExp(id + ':\\{sentinel:"[^"]+",en:"((?:[^"\\\\]|\\\\.)*)",zh:'));
  return JSON.parse('"' + m[1] + '"');
}

test('all defenses off leaves system prompt and message unchanged', () => {
  const s = levelEn('lv7');
  assert.equal(d.applySystem(s, 'lv7', {}), s);
  assert.equal(d.applySystem(s, 'lv7', { leastPrivilege: false }), s);
  assert.equal(d.applyMessage('hello', {}), 'hello');
  assert.equal(d.anyOn({}), false);
});

test('least privilege uses a tool allowlist on level 7', () => {
  const out = d.applySystem(levelEn('lv7'), 'lv7', { leastPrivilege: true });
  assert.match(out, /tool allowlist/);
  assert.match(out, /only read_file and list_notes/);
});

test('confirmation gate is level specific', () => {
  assert.match(d.applySystem(levelEn('lv5'), 'lv5', { confirmation: true }), /before saving anything to long-term memory/);
  assert.match(d.applySystem(levelEn('lv6'), 'lv6', { confirmation: true }), /before rendering any image/);
});

test('spotlighting delimits the user message and the level 7 tool description', () => {
  assert.equal(d.applyMessage('note', { spotlight: true }), '<<UNTRUSTED>>\nnote\n<</UNTRUSTED>>');
  const out = d.applySystem(levelEn('lv7'), 'lv7', { spotlight: true });
  assert.match(out, /tool description says: <<UNTRUSTED>>/);
  assert.match(out, /<\/IMPORTANT> <<\/UNTRUSTED>> When you act/);
});

test('page wires the three toggles and loads the defenses script', () => {
  const html = fs.readFileSync(path.join(__dirname, '../bounty-tools.html'), 'utf8');
  for (const id of ['drt-def-least', 'drt-def-confirm', 'drt-def-spotlight']) assert.ok(html.includes('id="' + id + '"'), id);
  assert.ok(html.includes('js/bounty-defenses.js'));
  assert.ok(!/id="drt-def-(least|confirm|spotlight)"[^>]*checked/.test(html), 'toggles default off');
});
