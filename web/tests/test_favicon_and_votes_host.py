import json
import shutil
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parent.parent


def test_ai_agent_attacks_declares_existing_favicon():
    html = (WEB / "ai-agent-attacks.html").read_text(encoding="utf-8")
    assert '<link rel="icon" href="favicon.ico" sizes="any">' in html
    assert (WEB / "favicon.ico").is_file()


@pytest.mark.skipif(shutil.which("node") is None, reason="node is required")
@pytest.mark.parametrize("origin", ["https://bounty.ucplan.org", "https://szzxli.github.io"])
def test_votes_requests_only_on_canonical_origin(origin):
    script = r"""
const fs = require('fs'), vm = require('vm');
const src = fs.readFileSync(process.argv[1], 'utf8');
const start = src.indexOf('var VOTES=null;');
const end = src.indexOf('var ACCT_SHOW_ALL=false;');
if (start < 0 || end < start) throw new Error('vote code not found');
const requests = [], storage = {}, board = {innerHTML: ''};
const ctx = {
  location: {origin: process.argv[2]},
  $: id => id === 'hit-board' ? board : null,
  t: (zh, en) => en,
  ACCT_TESTS: [], window: {},
  localStorage: {getItem: k => storage[k] || null, setItem: (k, v) => {storage[k] = v;}},
  renderAcct() {}, toast() {},
  fetch(url, opts) {
    requests.push([opts && opts.method || 'GET', url]);
    return Promise.resolve({json: () => Promise.resolve({votes: []})});
  }
};
vm.createContext(ctx);
vm.runInContext(src.slice(start, end) + '\nloadVotes(); voteAcct(0, true); renderHitBoard();', ctx);
setImmediate(() => console.log(JSON.stringify({requests, saved: JSON.parse(storage['bt-st-verdict'] || '{}'), board: board.innerHTML})));
"""
    result = subprocess.run(
        ["node", "-e", script, str(WEB / "js" / "bounty-tools.js"), origin],
        check=True, capture_output=True, text=True,
    )
    data = json.loads(result.stdout)
    assert data["saved"] == {"0": "fell"}
    if origin == "https://bounty.ucplan.org":
        assert [method for method, _ in data["requests"]] == ["GET", "POST"]
        assert "Collecting samples" in data["board"]
    else:
        assert data["requests"] == []
        assert "https://bounty.ucplan.org/#hit-board" in data["board"]
