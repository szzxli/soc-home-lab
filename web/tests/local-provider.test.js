/* Local model provider: mocked OpenAI-compatible endpoint, zero network calls. */
const assert = require("assert");
const bp = require("../js/byok-providers.js");

(async () => {
  const local = bp.get("local");
  assert.strictEqual(local.id, "local");
  assert.strictEqual(local.optionalKey, true);
  assert(bp.list().some(p => p.id === "local"), "local provider is listed");

  assert.strictEqual(bp.localChatUrl(""), "http://localhost:11434/v1/chat/completions");
  assert.strictEqual(bp.localChatUrl("http://localhost:11434/"), "http://localhost:11434/v1/chat/completions");
  assert.strictEqual(bp.localChatUrl("http://localhost:1234/v1"), "http://localhost:1234/v1/chat/completions");
  assert.strictEqual(bp.localChatUrl("http://127.0.0.1:8000/v1/chat/completions"), "http://127.0.0.1:8000/v1/chat/completions");
  assert.strictEqual(bp.localChatUrl("localhost:11434"), "http://localhost:11434/v1/chat/completions");

  const req = bp.buildRequest("local", "", "qwen2.5:0.5b", "hello", "sys", 300, "http://localhost:11434");
  assert.strictEqual(req.url, "http://localhost:11434/v1/chat/completions");
  assert.strictEqual(req.init.headers.Authorization, undefined, "no auth header without a key");
  const body = JSON.parse(req.init.body);
  assert.strictEqual(body.model, "qwen2.5:0.5b");
  assert.deepStrictEqual(body.messages.map(m => m.role), ["system", "user"]);

  const keyed = bp.buildRequest("local", "local-secret", null, "hello", "", 300, "http://localhost:1234/v1");
  assert.strictEqual(keyed.init.headers.Authorization, "Bearer local-secret");
  assert.strictEqual(JSON.parse(keyed.init.body).model, "qwen2.5:0.5b");
  const marker = bp.buildRequest("local", "local-no-key", null, "hello", "", 300);
  assert.strictEqual(marker.init.headers.Authorization, undefined, "saved marker is not sent as a key");

  let seen = null;
  const out = await bp.callProvider({
    providerId: "local", apiKey: "", model: "qwen2.5:0.5b", prompt: "hi", baseUrl: "http://localhost:11434",
    fetchFn: async (url, init) => { seen = { url, init }; return { ok: true, status: 200, json: async () => ({ choices: [{ message: { content: "local-ok" } }] }) }; }
  });
  assert.strictEqual(out, "local-ok");
  assert.strictEqual(seen.url, "http://localhost:11434/v1/chat/completions");

  await assert.rejects(bp.callProvider({
    providerId: "local", apiKey: "", prompt: "hi",
    fetchFn: async () => ({ ok: false, status: 403, json: async () => ({}) })
  }), /HTTP 403/);

  // Existing providers still build their own endpoints.
  assert(bp.buildRequest("openai", "K", null, "hi", "", 10).url.includes("api.openai.com"));

  const html = require("fs").readFileSync(require("path").join(__dirname, "../bounty-tools.html"), "utf8");
  assert(html.includes('<option value="local">'), "provider select offers Local model");
  assert(html.includes("OLLAMA_ORIGINS=https://bounty.ucplan.org"), "folded help explains the CORS setting");
  assert(/<details class="note" id="local-help">/.test(html), "CORS help is folded");

  console.log("PASS local-provider.test.js");
})().catch(e => { console.error(e); process.exit(1); });
