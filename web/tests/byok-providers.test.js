const assert = require("assert");
const bp = require("../js/byok-providers.js");

(async () => {
  const list = bp.list();
  assert.strictEqual(list.length, 7, "expected 6 CORS-verified providers plus the local model provider");

  // Gemini request + response
  const gReq = bp.buildRequest("gemini", "TEST_KEY", "gemini-2.5-flash", "hello", "sys", 500);
  assert(gReq.url.includes("generativelanguage.googleapis.com") && gReq.url.includes("gemini-2.5-flash:generateContent"));
  assert.strictEqual(gReq.init.headers["x-goog-api-key"], "TEST_KEY");
  const gOut = await bp.callProvider({
    providerId: "gemini", apiKey: "TEST_KEY", model: "gemini-2.5-flash", prompt: "hi",
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ candidates: [{ content: { parts: [{ text: "gemini-ok" }] } }] }) })
  });
  assert.strictEqual(gOut, "gemini-ok");

  // OpenRouter, Groq, Mistral, OpenAI (OpenAI-compatible)
  for (const id of ["openrouter", "groq", "mistral", "openai"]) {
    const req = bp.buildRequest(id, "TEST_KEY", null, "hi", "sys", 400);
    assert(req.init.headers.Authorization === "Bearer TEST_KEY", id + " auth header");
    const out = await bp.callProvider({
      providerId: id, apiKey: "TEST_KEY", prompt: "hi",
      fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ choices: [{ message: { content: id + "-ok" } }] }) })
    });
    assert.strictEqual(out, id + "-ok");
  }

  // Anthropic
  const aOut = await bp.callProvider({
    providerId: "anthropic", apiKey: "TEST_KEY", prompt: "hi",
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ content: [{ text: "claude-ok" }] }) })
  });
  assert.strictEqual(aOut, "claude-ok");

  console.log("PASS byok-providers.test.js (all 6 CORS-verified providers mocked & passed)");
})().catch(e => { console.error(e); process.exit(1); });
