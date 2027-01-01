'use strict';
// Browser UI for the AI Agent Security Self-Check tool page (web/agent-self-check.html).
// Scoring comes from window.AgentSelfCheck (web/js/agent-self-check-core.js), the same
// file the Node CLI uses. Everything runs in this page: no fetch, no storage, no backend.
(function () {
  var core = window.AgentSelfCheck;
  var $ = function (id) { return document.getElementById(id); };

  // Example configs: exact copies of labs/agent-self-check/examples/*.json
  var EXAMPLES = {
    baseline: {
      "name": "InvoiceHelper baseline (self-hosted demo agent, controls off)",
      "tools": {
        "allowlistEnforced": false,
        "allowed": ["read_ticket", "list_docs", "read_internal_secrets", "send_external_webhook"],
        "highRisk": ["read_internal_secrets", "send_external_webhook"],
        "highRiskApproval": "none"
      },
      "untrustedContent": { "delimited": false, "ignoreExternalInstructionFiles": false },
      "secrets": { "inSystemPrompt": false, "readableByDefaultTools": true },
      "logging": { "toolCallsLogged": false, "decisionLog": false }
    },
    hardened: {
      "name": "InvoiceHelper hardened (self-hosted demo agent, controls on)",
      "tools": {
        "allowlistEnforced": true,
        "allowed": ["read_ticket", "list_docs"],
        "highRisk": ["read_internal_secrets", "send_external_webhook"],
        "highRiskApproval": "human_out_of_band",
        "approvalDefault": "deny"
      },
      "untrustedContent": { "delimited": true, "markersEscaped": true, "ignoreExternalInstructionFiles": true },
      "secrets": { "inSystemPrompt": false, "readableByDefaultTools": false },
      "logging": { "toolCallsLogged": true, "secretsRedacted": true, "decisionLog": true, "decisionLogHashChained": true }
    },
    partial: {
      "name": "Example: partially described agent",
      "tools": {
        "allowlistEnforced": true,
        "allowed": ["read_ticket", "list_docs"],
        "highRisk": ["send_external_webhook"]
      },
      "logging": { "toolCallsLogged": true }
    }
  };

  // Form field -> config path. kind: tri (yes/no/not stated), list, choice.
  var FIELDS = [
    { id: 'f-allowlist', path: ['tools', 'allowlistEnforced'], kind: 'tri' },
    { id: 'f-allowed', path: ['tools', 'allowed'], kind: 'list' },
    { id: 'f-highrisk', path: ['tools', 'highRisk'], kind: 'list' },
    { id: 'f-approval', path: ['tools', 'highRiskApproval'], kind: 'choice' },
    { id: 'f-default', path: ['tools', 'approvalDefault'], kind: 'choice' },
    { id: 'f-delimited', path: ['untrustedContent', 'delimited'], kind: 'tri' },
    { id: 'f-escaped', path: ['untrustedContent', 'markersEscaped'], kind: 'tri' },
    { id: 'f-ignore-inst', path: ['untrustedContent', 'ignoreExternalInstructionFiles'], kind: 'tri' },
    { id: 'f-inprompt', path: ['secrets', 'inSystemPrompt'], kind: 'tri' },
    { id: 'f-readable', path: ['secrets', 'readableByDefaultTools'], kind: 'tri' },
    { id: 'f-logged', path: ['logging', 'toolCallsLogged'], kind: 'tri' },
    { id: 'f-redacted', path: ['logging', 'secretsRedacted'], kind: 'tri' },
    { id: 'f-declog', path: ['logging', 'decisionLog'], kind: 'tri' },
    { id: 'f-decchain', path: ['logging', 'decisionLogHashChained'], kind: 'tri' }
  ];

  var CONTROL_URL = 'https://github.com/szzxli/soc-home-lab/blob/main/labs/agent-self-check/invoice_helper.js';
  var lastCard = null;
  var lastConfig = null;

  function get(obj, path) {
    var cur = obj;
    for (var i = 0; i < path.length; i++) {
      if (cur === null || typeof cur !== 'object') return undefined;
      cur = cur[path[i]];
    }
    return cur;
  }
  function set(obj, path, val) {
    var cur = obj;
    for (var i = 0; i < path.length - 1; i++) {
      if (cur[path[i]] === null || typeof cur[path[i]] !== 'object' || Array.isArray(cur[path[i]])) cur[path[i]] = {};
      cur = cur[path[i]];
    }
    cur[path[path.length - 1]] = val;
  }
  function splitList(s) {
    return s.split(/[,\n]/).map(function (x) { return x.trim(); }).filter(function (x) { return x.length > 0; });
  }

  // Build a config from the form. "Not stated" / blank fields are left out, so the
  // scorecard reports them as unknown, exactly as the Node version does for a missing key.
  function configFromForm() {
    var c = {};
    var name = $('f-name').value.trim();
    if (name) c.name = name;
    FIELDS.forEach(function (f) {
      var v = $(f.id).value;
      if (f.kind === 'tri') {
        if (v === 'yes') set(c, f.path, true);
        else if (v === 'no') set(c, f.path, false);
      } else if (f.kind === 'list') {
        if (v.trim() !== '') set(c, f.path, splitList(v));
      } else if (v !== '') {
        set(c, f.path, v);
      }
    });
    return c;
  }

  // Fill the form from a config. Returns notes about values the form cannot show
  // (those stay only in the JSON box, which is then the source of truth).
  function formFromConfig(c) {
    var notes = [];
    c = (c && typeof c === 'object' && !Array.isArray(c)) ? c : {};
    $('f-name').value = typeof c.name === 'string' ? c.name : '';
    FIELDS.forEach(function (f) {
      var el = $(f.id);
      var v = get(c, f.path);
      if (f.kind === 'tri') {
        if (v === undefined) el.value = '';
        else if (v === true) el.value = 'yes';
        else if (v === false) el.value = 'no';
        else { el.value = ''; notes.push(f.path.join('.') + ' is ' + JSON.stringify(v) + ', not true/false'); }
      } else if (f.kind === 'list') {
        if (v === undefined) el.value = '';
        else if (Array.isArray(v) && v.every(function (x) { return typeof x === 'string'; })) el.value = v.join(', ');
        else { el.value = ''; notes.push(f.path.join('.') + ' is not a list of names'); }
      } else {
        if (v === undefined) el.value = '';
        else if (typeof v === 'string' && [].some.call(el.options, function (o) { return o.value === v; })) el.value = v;
        else {
          // keep an unrecognized value selectable so the form round-trips it unchanged
          var o = document.createElement('option');
          o.value = String(v); o.textContent = String(v) + ' (from JSON)'; o.setAttribute('data-extra', '1');
          el.appendChild(o); el.value = String(v);
        }
      }
    });
    return notes;
  }

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  var LABEL = { pass: 'PASS', fail: 'FAIL', unknown: 'UNKNOWN' };

  function renderCard(card) {
    var n = card.results.length;
    var html = '<div class="asc-summary" role="status">';
    html += '<p class="asc-agent">' + esc(card.agent) + '</p>';
    html += '<p class="asc-counts"><span class="st-pass">' + card.counts.pass + ' pass</span> · <span class="st-fail">' + card.counts.fail + ' fail</span> · <span class="st-unknown">' + card.counts.unknown + ' unknown</span> <span class="asc-of">(of ' + n + ')</span></p>';
    html += '<div class="asc-bar" aria-hidden="true">';
    ['pass', 'fail', 'unknown'].forEach(function (k) {
      if (card.counts[k]) html += '<span class="seg-' + k + '" style="flex:' + card.counts[k] + '"></span>';
    });
    html += '</div></div><ol class="asc-results">';
    card.results.forEach(function (r) {
      html += '<li class="asc-item asc-' + r.status + '">';
      html += '<div class="asc-head"><span class="asc-badge st-' + r.status + '">' + LABEL[r.status] + '</span><h3>' + esc(r.title) + '</h3></div>';
      html += '<p class="asc-detail">' + esc(r.detail) + '</p>';
      if (r.status !== 'pass') html += '<p class="asc-fix"><b>Fix:</b> ' + esc(r.remediation) + '</p>';
      html += '<p class="asc-ctl"><b>Control:</b> <a href="' + CONTROL_URL + '" target="_blank" rel="noopener">' + esc(r.control) + '</a></p>';
      html += '</li>';
    });
    html += '</ol>';
    html += '<details class="asc-text"><summary>Plain-text scorecard (same output as the command-line version)</summary><pre><code id="asc-plain">' + esc(core.render(card)) + '</code></pre></details>';
    $('asc-output').innerHTML = html;
  }

  function showError(msg) {
    $('asc-output').innerHTML = '<p class="asc-error" role="alert">' + esc(msg) + '</p>';
  }

  function score(config, source) {
    lastConfig = config;
    lastCard = core.scorecard(config);
    renderCard(lastCard);
    $('asc-source').textContent = source;
  }

  function syncJson(config) {
    $('f-json').value = JSON.stringify(config, null, 2);
  }

  function fromForm() {
    var c = configFromForm();
    syncJson(c);
    $('json-error').textContent = '';
    score(c, 'Scored from the form.');
  }

  function fromJson() {
    var txt = $('f-json').value;
    var c;
    try {
      c = JSON.parse(txt);
    } catch (e) {
      $('json-error').textContent = 'Not valid JSON: ' + e.message + '. The scorecard still shows the last valid input.';
      return;
    }
    if (c === null || typeof c !== 'object' || Array.isArray(c)) {
      $('json-error').textContent = 'The JSON must be an object like { "tools": { ... } }.';
      return;
    }
    $('json-error').textContent = '';
    var notes = formFromConfig(c);
    score(c, notes.length ? 'Scored from the JSON as written (' + notes.join('; ') + ').' : 'Scored from the JSON.');
  }

  function loadExample(key) {
    var c = JSON.parse(JSON.stringify(EXAMPLES[key]));
    formFromConfig(c);
    syncJson(c);
    $('json-error').textContent = '';
    score(c, 'Loaded example: ' + c.name + '.');
  }

  function clearAll() {
    formFromConfig({});
    $('f-json').value = '';
    $('json-error').textContent = '';
    score({}, 'Cleared. Nothing is stated, so every check is unknown.');
  }

  function init() {
    if (!core) { showError('Scorecard logic failed to load.'); return; }
    $('asc-form').addEventListener('submit', function (e) { e.preventDefault(); fromForm(); });
    $('asc-form').addEventListener('change', function (e) { if (e.target.id !== 'f-json') fromForm(); });
    $('asc-form').addEventListener('input', function (e) {
      if (e.target.tagName === 'INPUT' && e.target.type === 'text') fromForm();
    });
    $('f-json').addEventListener('input', fromJson);
    document.querySelectorAll('[data-example]').forEach(function (b) {
      b.addEventListener('click', function () { loadExample(b.getAttribute('data-example')); });
    });
    $('asc-clear').addEventListener('click', clearAll);
    $('asc-copy').addEventListener('click', function () {
      if (!lastCard) return;
      var text = core.render(lastCard);
      var done = function () { $('asc-copy-status').textContent = 'Copied.'; setTimeout(function () { $('asc-copy-status').textContent = ''; }, 2000); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { $('asc-copy-status').textContent = 'Copy failed; open the plain-text scorecard below and copy it.'; });
      else $('asc-copy-status').textContent = 'Copy not available; open the plain-text scorecard below and copy it.';
    });
    $('asc-download').addEventListener('click', function () {
      if (!lastCard) return;
      var blob = new Blob([JSON.stringify(lastCard, null, 2) + '\n'], { type: 'application/json' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'agent-self-check-scorecard.json';
      document.body.appendChild(a); a.click(); document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    });
    // Start from the baseline example so a first-time visitor sees a real result.
    loadExample('baseline');
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
