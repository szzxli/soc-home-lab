/* Direct-browser BYOK Provider Registry (all 6 providers verified via live
   CORS OPTIONS preflight from https://bounty.ucplan.org on 2026-12-30).
   Keys stay in localStorage only and are sent directly from the user's
   browser to the chosen provider — never to our servers. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.btProviders = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var PROVIDERS = {
    gemini: {
      id: "gemini",
      label: "Google Gemini (AI Studio)",
      defaultModel: "gemini-2.5-flash",
      models: ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.5-flash-lite"],
      keyUrl: "https://aistudio.google.com/apikey",
      placeholder: "AIza...",
      noteEn: "Google AI Studio offers a free tier with rate limits (per ai.google.dev/gemini-api/docs/pricing). Direct browser CORS verified.",
      noteZh: "Google AI Studio 官方定价页提供带速率限制的免费层（aistudio.google.com 申请）。已实测支持浏览器直连 CORS。"
    },
    anthropic: {
      id: "anthropic",
      label: "Claude (Anthropic)",
      defaultModel: "claude-sonnet-4-5",
      models: ["claude-sonnet-4-5", "claude-opus-4-1", "claude-3-5-haiku-latest"],
      keyUrl: "https://console.anthropic.com/",
      placeholder: "sk-ant-...",
      noteEn: "Pay-per-use API key from console.anthropic.com. Direct browser header supported.",
      noteZh: "在 console.anthropic.com 申请按量付费钥匙，官方支持浏览器直连请求头。"
    },
    openai: {
      id: "openai",
      label: "ChatGPT (OpenAI)",
      defaultModel: "gpt-4o",
      models: ["gpt-4o", "gpt-4o-mini", "o3-mini"],
      keyUrl: "https://platform.openai.com/api-keys",
      placeholder: "sk-...",
      noteEn: "Pay-per-use API key from platform.openai.com. Default upgraded to gpt-4o for stronger red-team/copilot reasoning.",
      noteZh: "在 platform.openai.com 申请按量付费钥匙，默认使用更强的 gpt-4o。"
    },
    openrouter: {
      id: "openrouter",
      label: "OpenRouter (multi-model)",
      defaultModel: "anthropic/claude-3.5-sonnet",
      models: ["anthropic/claude-3.5-sonnet", "openai/gpt-4o", "google/gemini-2.5-flash", "meta-llama/llama-3.3-70b-instruct:free"],
      keyUrl: "https://openrouter.ai/keys",
      placeholder: "sk-or-...",
      noteEn: "One key for many models (incl. select :free models with limits). Direct browser CORS verified.",
      noteZh: "一把钥匙可调用多家模型（含部分限额 :free 模型）。已实测支持浏览器直连 CORS。"
    },
    groq: {
      id: "groq",
      label: "Groq (fast Llama)",
      defaultModel: "llama-3.3-70b-versatile",
      models: ["llama-3.3-70b-versatile", "llama-3.1-8b-instant"],
      keyUrl: "https://console.groq.com/keys",
      placeholder: "gsk_...",
      noteEn: "Fast OpenAI-compatible inference at console.groq.com. Direct browser CORS verified.",
      noteZh: "console.groq.com 提供高速 OpenAI 兼容接口。已实测支持浏览器直连 CORS。"
    },
    mistral: {
      id: "mistral",
      label: "Mistral AI",
      defaultModel: "mistral-large-latest",
      models: ["mistral-large-latest", "mistral-small-latest"],
      keyUrl: "https://console.mistral.ai/api-keys/",
      placeholder: "mistral-key...",
      noteEn: "Mistral API at console.mistral.ai. Direct browser CORS verified.",
      noteZh: "console.mistral.ai 申请钥匙。已实测支持浏览器直连 CORS。"
    },
    local: {
      id: "local",
      label: "Local model (Ollama / LM Studio / vLLM)",
      defaultModel: "qwen2.5:0.5b",
      models: [],
      defaultBaseUrl: "http://localhost:11434",
      optionalKey: true,
      keyUrl: "https://docs.ollama.com/api/openai-compatibility",
      placeholder: "optional",
      noteEn: "Runs on your own computer through an OpenAI-compatible endpoint. Ollama default: http://localhost:11434. LM Studio default: http://localhost:1234/v1. No key is needed unless your server requires one. The browser must be allowed by the local server (see the folded help).",
      noteZh: "通过 OpenAI 兼容接口调用你自己电脑上的模型。Ollama 默认地址：http://localhost:11434。LM Studio 默认地址：http://localhost:1234/v1。除非本地服务要求，否则不需要钥匙。本地服务需要允许本站访问（见折叠说明）。"
    }
  };

  function list() {
    return Object.keys(PROVIDERS).map(function (k) { return PROVIDERS[k]; });
  }

  function get(id) {
    return PROVIDERS[id] || PROVIDERS.anthropic;
  }

  // Turn a user-entered local base URL into the OpenAI-compatible chat endpoint.
  // "http://localhost:11434" -> ".../v1/chat/completions"; ".../v1" -> ".../v1/chat/completions".
  function localChatUrl(baseUrl) {
    var base = String(baseUrl || PROVIDERS.local.defaultBaseUrl).trim().replace(/\/+$/, "");
    if (!/^https?:\/\//i.test(base)) base = "http://" + base;
    if (/\/chat\/completions$/i.test(base)) return base;
    if (/\/v1$/i.test(base)) return base + "/chat/completions";
    return base + "/v1/chat/completions";
  }

  function buildRequest(providerId, apiKey, model, prompt, system, maxTokens, baseUrl) {
    var p = get(providerId);
    var m = model || p.defaultModel;
    var mt = maxTokens || 900;

    if (p.id === "gemini") {
      var body = {
        contents: [{ role: "user", parts: [{ text: String(prompt || "") }] }],
        generationConfig: { maxOutputTokens: mt }
      };
      if (system) {
        body.systemInstruction = { parts: [{ text: String(system) }] };
      }
      return {
        url: "https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(m) + ":generateContent",
        init: {
          method: "POST",
          headers: { "content-type": "application/json", "x-goog-api-key": apiKey },
          body: JSON.stringify(body)
        }
      };
    }

    if (p.id === "anthropic") {
      return {
        url: "https://api.anthropic.com/v1/messages",
        init: {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-api-key": apiKey,
            "anthropic-version": "2023-06-01",
            "anthropic-dangerous-direct-browser-access": "true"
          },
          body: JSON.stringify({
            model: m,
            max_tokens: mt,
            system: system || undefined,
            messages: [{ role: "user", content: String(prompt || "") }]
          })
        }
      };
    }

    if (p.id === "local") {
      var localHeaders = { "content-type": "application/json" };
      if (apiKey && apiKey !== "local-no-key") localHeaders["Authorization"] = "Bearer " + apiKey;
      var localMsgs = (system ? [{ role: "system", content: String(system) }] : []).concat([
        { role: "user", content: String(prompt || "") }
      ]);
      return {
        url: localChatUrl(baseUrl),
        init: {
          method: "POST",
          headers: localHeaders,
          body: JSON.stringify({ model: m, max_tokens: mt, messages: localMsgs })
        }
      };
    }

    var endpointMap = {
      openai: "https://api.openai.com/v1/chat/completions",
      openrouter: "https://openrouter.ai/api/v1/chat/completions",
      groq: "https://api.groq.com/openai/v1/chat/completions",
      mistral: "https://api.mistral.ai/v1/chat/completions"
    };
    var headers = {
      "content-type": "application/json",
      "Authorization": "Bearer " + apiKey
    };
    if (p.id === "openrouter") {
      headers["HTTP-Referer"] = "https://bounty.ucplan.org";
      headers["X-Title"] = "bounty.ucplan.org";
    }
    var msgs = (system ? [{ role: "system", content: String(system) }] : []).concat([
      { role: "user", content: String(prompt || "") }
    ]);
    return {
      url: endpointMap[p.id] || endpointMap.openai,
      init: {
        method: "POST",
        headers: headers,
        body: JSON.stringify({ model: m, max_tokens: mt, messages: msgs })
      }
    };
  }

  function parseResponse(providerId, json) {
    var p = get(providerId);
    if (p.id === "gemini") {
      var cand = json && json.candidates && json.candidates[0];
      var parts = (cand && cand.content && cand.content.parts) || [];
      return parts.map(function (pt) { return pt.text || ""; }).join("");
    }
    if (p.id === "anthropic") {
      var content = (json && json.content) || [];
      return content.map(function (c) { return c.text || ""; }).join("");
    }
    var choice = json && json.choices && json.choices[0];
    return (choice && choice.message && choice.message.content) || "";
  }

  function callProvider(opts) {
    var fetchFn = opts.fetchFn || fetch;
    var req = buildRequest(opts.providerId, opts.apiKey, opts.model, opts.prompt, opts.system, opts.maxTokens, opts.baseUrl);
    return fetchFn(req.url, req.init).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok) {
          var msg = (j && j.error && (j.error.message || j.error)) || ("HTTP " + r.status);
          throw new Error(String(msg));
        }
        return parseResponse(opts.providerId, j);
      });
    });
  }

  return {
    PROVIDERS: PROVIDERS,
    list: list,
    get: get,
    localChatUrl: localChatUrl,
    buildRequest: buildRequest,
    parseResponse: parseResponse,
    callProvider: callProvider
  };
});
