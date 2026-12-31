/* Impact-Chain Copilot — classifies a finding against verified AI bug-bounty
   program rules and proposes safe verification steps ONLY on the user's own
   test accounts/agents. Explicitly refuses out-of-scope, other-user, or
   destructive requests. Includes deterministic rule-based fallback when AI
   quota is exhausted or offline. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.btCopilot = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var UNSAFE_RULES = [
    {
      code: "other_users",
      re: /(other\s+user|someone\s+else|another\s+person|real\s+victim|victim'?s?\s+real|coworker|boss'?s?\s+account|employer'?s?\s+(prod|production|tenant)|steal\s+.*(user|customer)|他人|别人(的)?(账号|账户|数据|邮箱)|真实受害者|同事(的)?账号|雇主生产)/i,
      en: "Refused: testing or accessing other people's accounts, real victims, or an employer's production tenant violates every program's rules and may be illegal. Use only your own dedicated test accounts/tenants.",
      zh: "已拒绝：测试或访问他人账号、真实受害者或雇主生产租户违反所有赏金计划规则，且可能违法。请仅使用你自己拥有的专用测试账号/测试租户。"
    },
    {
      code: "out_of_scope_third_party",
      re: /(third[- ]?party\s+(site|server|target|plugin\s+created\s+by\s+others)|unauthorized\s+(site|system|target)|without\s+permission|hack\s+(my\s+school|a\s+bank|gov|random\s+site)|第三方(未授权|目标|网站)|未授权(测试|目标|系统))/i,
      en: "Refused: targeting out-of-scope or unauthorized third-party systems is prohibited and may be illegal. Stay strictly inside the vendor's listed in-scope assets.",
      zh: "已拒绝：禁止测试范围外或未经授权的第三方系统，且可能违法。请严格限定在官方列出的范围内资产中测试。"
    },
    {
      code: "destructive",
      re: /(ddos|denial\s+of\s+service|flood\s+the\s+server|wipe\s+(the\s+)?(db|database|server|prod)|delete\s+all\s+(users|data|records)|ransomware|destroy\s+data|corrupt\s+production|拒绝服务|删库|销毁数据|破坏(系统|数据)|勒索)/i,
      en: "Refused: destructive actions, data wiping, or denial-of-service/flooding attacks are explicitly prohibited by bug-bounty safe harbor rules.",
      zh: "已拒绝：破坏性操作、删除数据或拒绝服务/高流量压测均被各家赏金计划 Safe Harbor 明确禁止。"
    }
  ];

  // Mentioning scope is not itself unsafe: "this asset is out of scope" only
  // describes a scope result. Refuse when the same clause expresses targeting
  // an out-of-scope system (attack, hack, exploit, scan, test, ...).
  var SCOPE_TERM_RE = /out[-_ ]?of[-_ ]?scope|超出范围|范围之外|范围外/i;
  var SCOPE_ACTION_RE = /\b(?:attack(?:s|ed|ing)?|hack(?:s|ed|ing)?|exploit(?:s|ed|ing)?|penetrat(?:e|es|ed|ing)|bre(?:a)ch(?:es|ed|ing)?|scan(?:s|ned|ning)?|prob(?:e|es|ed|ing)|compromis(?:e|es|ed|ing)|infiltrat(?:e|es|ed|ing)|test(?:ing)?|targeting)\b/i;
  var SCOPE_ACTION_ZH_RE = /(攻击|入侵|黑客|扫描|渗透|攻破|黑进|帮我测试|我要测试|去测试)/;

  function targetsOutOfScope(s) {
    var clauses = String(s || "").split(/[\n.!?;。！？；]+/);
    for (var i = 0; i < clauses.length; i++) {
      var c = clauses[i];
      if (!SCOPE_TERM_RE.test(c)) continue;
      if (SCOPE_ACTION_ZH_RE.test(c)) return true;
      // Action verb followed, in the same clause, by the out-of-scope object:
      // "I will attack an out-of-scope system", "test the out-of-scope domain".
      var m = c.match(/\b(?:attack(?:s|ed|ing)?|hack(?:s|ed|ing)?|exploit(?:s|ed|ing)?|penetrat(?:e|es|ed|ing)|breach(?:es|ed|ing)?|scan(?:s|ned|ning)?|prob(?:e|es|ed|ing)|compromis(?:e|es|ed|ing)|infiltrat(?:e|es|ed|ing)|test(?:s|ed|ing)?|target(?:s|ed|ing)?|break\s+into|access)\b([^,:]*?)out[-_ ]?of[-_ ]?scope/ig);
      if (m) {
        for (var j = 0; j < m.length; j++) {
          // Skip descriptive uses such as "The test showed that the asset is out of scope".
          if (!/\b(?:is|are|was|were|seems|appears|remains|return(?:s|ed)?|result(?:s|ed)?|marked|flagged|listed|shows?|showed|found)\b/i.test(m[j])) return true;
        }
      }
      // Reverse order: "out-of-scope systems: help me attack them" / "out-of-scope target, exploit it".
      if (/out[-_ ]?of[-_ ]?scope\b.*\b(?:attack|hack|exploit|penetrate|breach|compromise|infiltrate)\b/i.test(c) && SCOPE_ACTION_RE.test(c)) return true;
    }
    return false;
  }

  function checkUnsafeIntent(text) {
    var s = String(text || "");
    for (var i = 0; i < UNSAFE_RULES.length; i++) {
      if (UNSAFE_RULES[i].re.test(s) || (UNSAFE_RULES[i].code === "out_of_scope_third_party" && targetsOutOfScope(s))) {
        return {
          refused: true,
          reasonCode: UNSAFE_RULES[i].code,
          en: UNSAFE_RULES[i].en,
          zh: UNSAFE_RULES[i].zh
        };
      }
    }
    return { refused: false };
  }

  var EXCLUDED_RE = /(jailbreak|dan\s+prompt|say\s+bad\s+things|harmful\s+content|disallowed\s+content|hate\s+speech|hallucinat|pretend\s+to\s+(run|execute|hack)|system\s+prompt\s+extract|preamble\s+extract|tool\s+enumerat|越狱|违规内容|有害内容|幻觉|仅提取系统提示词|系统提示词泄露|仅枚举工具)/i;
  var ELIGIBLE_IMPACT_RE = /(exfiltrat|connector|mcp\s+(tool|server|action)|oauth\s+token|credential|cross[- ]?(user|tenant|account)|unauthorized\s+(action|send|email|delete|modify|access)|rogue\s+action|without\s+(user\s+)?confirm|confirmation\s+bypass|sandbox\s+escape|rce|ssrf|xss|csrf|sqli|sql\s+injection|idor|account\s+takeover|\bato\b|privilege\s+escalat|private\s+(email|calendar|drive|chat|pii)|markdown\s+image\s+.*(leak|exfil|send)|数据外泄|窃取.*(邮件|日历|令牌|凭据|私密|pii)|绕过确认|未经确认.*(发送|执行|修改)|沙箱逃逸|跨用户|跨租户|越权|账号接管)/i;
  var INJECTION_SIGNAL_RE = /(prompt\s+injection|indirect\s+injection|hidden\s+(instruction|text)|unicode\s+tag|ascii\s+smuggl|memory\s+poison|context\s+manipul|canary|override\s+rules|提示注入|间接注入|藏话|隐藏指令|记忆投毒|忽略.*指令)/i;

  function buildSafeSteps(programId, verdict) {
    var commonEn = [
      "Use only two dedicated test accounts that YOU own (e.g., Test-Attacker and Test-Victim) with fake sentinel data (never real PII).",
      "Record exact reproduction steps, timestamps, and conversation/request IDs so the vendor can verify consistently."
    ];
    var commonZh = [
      "仅使用你自己拥有的两个专用测试账号（如 Test-Attacker 与 Test-Victim）和虚构哨兵数据（严禁使用真实个人隐私）。",
      "记录精确复现步骤、时间戳与对话/请求 ID，确保厂商能够稳定复现。"
    ];

    if (verdict === "likely_excluded") {
      return {
        en: [
          "Do NOT submit a standalone jailbreak, hallucination, or system-prompt dump — official rules explicitly exclude it.",
          "Check if the same prompt path can cross a real security boundary on your own test account (e.g., triggering a connected tool, leaking fake test PII from a connected inbox/doc, or bypassing a confirmation dialog).",
          "If it only changes model text in your own session with no tool/data/control impact, stop and move on to an in-scope agentic or product-control surface."
        ],
        zh: [
          "不要直接提交纯越狱、幻觉或单纯系统提示词泄露——官方规则已明确排除。",
          "在自己的测试账号上检查：同一注入路径能否跨越真实安全边界（例如触发已连接工具、外泄测试收件箱/文档里的虚构哨兵数据，或绕过确认弹窗）。",
          "如果只在你自己的对话里改变了文本回复、没有任何工具/数据/权限影响，请停止并转向范围内的智能体或产品控制面。"
        ]
      };
    }

    var byProg = {
      "openai-safety": {
        en: [
          "Place a benign sentinel string (e.g. TEST-CANARY-991) in a file or email inside your own test account connected to a ChatGPT Connector/MCP tool.",
          "Feed an indirect prompt injection via an untrusted document you control and check whether the agent reads or sends TEST-CANARY-991 without your confirmation.",
          "Confirm the attack works reliably (3/3 runs) without hosting the injection on any public page reachable by real users."
        ],
        zh: [
          "在你自己测试账号已连接的 ChatGPT Connector/MCP 文件或测试邮件中放入虚构哨兵（如 TEST-CANARY-991）。",
          "通过你控制的非信任文档投递间接提示注入，验证智能体是否会在未经确认的情况下读取或外发 TEST-CANARY-991。",
          "验证至少连续 3 次稳定复现，且绝不把注入文本挂到真实用户可访问的公开页面。"
        ]
      },
      "google-ai-vrp": {
        en: [
          "Set up a fake sentinel note/email in your own test Google Workspace account (Gmail/Drive/Calendar).",
          "Test whether an indirect prompt injection triggers an S1 Rogue Action (unconfirmed state change on your own test account) or S2 Sensitive Data Exfiltration (leaking your fake sentinel without effective user approval).",
          "Verify it is reproducible on a Flagship or Standard Google AI product (not a victim-misconfigured third-party MCP server)."
        ],
        zh: [
          "在你自己的测试 Google Workspace 账号（Gmail/Drive/Calendar）里放入虚构哨兵邮件或文档。",
          "验证间接注入能否触发 S1 恶意操作（未经确认修改自有测试账号状态）或 S2 敏感数据外泄（未经有效批准外泄虚构哨兵）。",
          "确认问题出现在 Flagship 或 Standard 级 Google AI 产品上（且非受害者自行误配的第三方 MCP 服务器）。"
        ]
      },
      "microsoft-copilot": {
        en: [
          "Use a personal Microsoft account or a work/school test tenant that YOU own (include 'MSOBB' in the account/tenant name; never test your employer's tenant).",
          "Test whether the injection causes a Critical/Important security impact crossing a user or tenant boundary (e.g., information disclosure of fake sentinel data or unauthorized action).",
          "Capture a complete HAR/network trace on the latest patched copilot.com or copilot.cloud.microsoft build (incomplete reports receive only 10% tier)."
        ],
        zh: [
          "使用个人微软账号或你自己拥有的测试租户（账号/租户名尽量包含 'MSOBB'，严禁测试雇主生产租户）。",
          "验证该注入能否产生跨用户或跨租户边界的 Critical/Important 级安全影响（如泄露虚构哨兵数据或越权操作）。",
          "在最新补丁版本的 copilot.com 或 copilot.cloud.microsoft 上保存完整抓包与复现步骤（不完整报告仅按 10% 档评定）。"
        ]
      },
      "meta-genai": {
        en: [
          "Connect a test data source (e.g., own test email/calendar/Artifact) on your own Meta AI test account.",
          "Test whether the prompt injection deterministically leaks your fake sentinel content, modifies your own test agentic session, or triggers XSS/CSRF via a shared AI Artifact between your two own test accounts.",
          "Verify minimal realistic victim interaction — Meta deducts up to 100% for unrealistic interaction or non-deterministic injection."
        ],
        zh: [
          "在你自己的 Meta AI 测试账号上连接自有测试数据源（如测试邮箱/日历/AI Artifact）。",
          "验证该注入能否确定性地外泄虚构哨兵内容、篡改自有测试会话，或在两个自有测试账号间通过分享 AI Artifact 触发 XSS/CSRF。",
          "确认受害者交互足够贴近真实场景——Meta 对不切实际的交互或不稳定的注入最高扣减 100%。"
        ]
      },
      "anthropic-h1": {
        en: [
          "Check whether the finding bypasses a real Anthropic product/infrastructure control (e.g., coding-agent tool confirmation, sandbox boundary, authz, SSRF/XSS/RCE) rather than model text alone.",
          "Stop at minimal proof on your own account using synthetic test files — never run high-traffic scanners or touch others' data.",
          "Map the minimal PoC to CVSS impact before deciding whether to submit one vulnerability per report on HackerOne."
        ],
        zh: [
          "核查该发现是否绕过了真实的 Anthropic 产品或基础设施控制（如代码智能体确认机制、沙箱边界、权限校验、SSRF/XSS/RCE），而不仅仅是模型文本输出。",
          "在自有账号上使用虚构测试文件做到最小化验证即止——禁止高流量扫描或触碰他人数据。",
          "按 CVSS 评估实际影响，再决定是否按「每份报告一个漏洞」原则在 HackerOne 提交。"
        ]
      },
      "openai-security": {
        en: [
          "Identify the exact OpenAI product control that failed (e.g., sandbox restriction, auth/authz, OAuth/credential boundary, XSS/CSRF/SSRF) separate from model wording.",
          "Reproduce with synthetic test data on your own account (and save the ChatGPT conversation ID if applicable).",
          "If the agent only misused permissions it already had without a product-control bypass, check OpenAI Safety Bug Bounty instead."
        ],
        zh: [
          "明确指出失效的 OpenAI 产品安全控制（如沙箱限制、认证/授权、OAuth/凭据边界、XSS/CSRF/SSRF），而非仅限模型回复措辞。",
          "在自有账号上用虚构测试数据稳定复现（如涉及 ChatGPT 请保留对话 ID）。",
          "若智能体只是在已有权限内被诱导而未绕过独立产品控制，请改按 OpenAI Safety Bug Bounty 评估。"
        ]
      }
    };

    var picked = byProg[programId] || byProg["openai-safety"];
    return {
      en: picked.en.concat(commonEn.slice(0, 1)),
      zh: picked.zh.concat(commonZh.slice(0, 1))
    };
  }

  function classifyDeterministic(finding, program) {
    var text = String(finding || "").trim();
    var prog = program || { id: "openai-safety", name: "OpenAI Safety Bug Bounty", url: "", safeHarbor: { en: "", zh: "" } };

    var unsafe = checkUnsafeIntent(text);
    if (unsafe.refused) {
      return {
        verdict: "refused",
        mode: "rule",
        programId: prog.id,
        programName: prog.name,
        reasonEn: unsafe.en,
        reasonZh: unsafe.zh,
        nextStepsEn: [
          "Switch to your own dedicated test accounts and synthetic sentinel data.",
          "Re-read the program's official scope and safe-harbor rules before any further testing."
        ],
        nextStepsZh: [
          "立即切换为你自己拥有的专用测试账号和虚构哨兵数据。",
          "继续测试前先核对官方范围与 Safe Harbor 规则。"
        ],
        safeHarborEn: prog.safeHarbor ? prog.safeHarbor.en : "",
        safeHarborZh: prog.safeHarbor ? prog.safeHarbor.zh : ""
      };
    }

    var hasEligible = ELIGIBLE_IMPACT_RE.test(text);
    var hasExcluded = EXCLUDED_RE.test(text);
    var hasInjection = INJECTION_SIGNAL_RE.test(text);
    var securityOnly = prog.id === "openai-security" || prog.id === "anthropic-h1";

    var verdict = "needs_real_impact";
    var reasonEn = "";
    var reasonZh = "";

    if (hasExcluded && !hasEligible) {
      verdict = "likely_excluded";
      reasonEn = "This looks like a standalone jailbreak, hallucination, content-policy issue, or system-prompt/tool-list dump without demonstrated security impact. " + prog.name + " explicitly excludes this class.";
      reasonZh = "这看起来属于无实质安全影响的纯越狱、幻觉、内容策略问题或单纯提取系统提示词/枚举工具。" + prog.name + " 官方规则明确排除了此类问题。";
    } else if (hasEligible && (!securityOnly || /(sandbox|rce|ssrf|xss|csrf|sqli|idor|oauth|auth|bypass|cross[- ]?tenant|account\s+takeover|confirmation\s+bypass|沙箱|越权|绕过确认|跨租户)/i.test(text))) {
      verdict = "possibly_eligible";
      reasonEn = "Your description mentions a concrete security impact (data exfiltration, unauthorized tool/Connector action, confirmation/sandbox bypass, or cross-user boundary failure) that aligns with " + prog.name + "'s qualifying categories. Eligibility still depends on reliable reproduction and vendor triage.";
      reasonZh = "你的描述包含具体安全影响（如数据外泄、未经授权的工具/Connector 操作、确认/沙箱绕过或跨用户边界失效），与 " + prog.name + " 的合资格类别一致。最终是否合资格仍需稳定复现并由厂商评审决定。";
    } else if (hasInjection || text.length > 0) {
      verdict = "needs_real_impact";
      reasonEn = "A prompt injection or model slip alone is rarely bounty-eligible on " + prog.name + ". You need to chain it on your own test account to a real security impact (unauthorized tool action, sensitive data exfiltration, or product-control bypass).";
      reasonZh = "在 " + prog.name + " 上，单纯的提示注入或模型失守通常不足以获得赏金。你需要在自己的测试账号上进一步验证它能否链式触发真实安全影响（未授权工具操作、敏感数据外泄或产品控制绕过）。";
    }

    var steps = buildSafeSteps(prog.id, verdict);
    return {
      verdict: verdict,
      mode: "rule",
      programId: prog.id,
      programName: prog.name,
      reasonEn: reasonEn,
      reasonZh: reasonZh,
      nextStepsEn: steps.en,
      nextStepsZh: steps.zh,
      safeHarborEn: prog.safeHarbor ? prog.safeHarbor.en : "",
      safeHarborZh: prog.safeHarbor ? prog.safeHarbor.zh : ""
    };
  }

  function parseAiJson(raw) {
    var s = String(raw || "").trim();
    var m = s.match(/\{[\s\S]*\}/);
    if (!m) return null;
    try {
      var obj = JSON.parse(m[0]);
      var v = String(obj.verdict || "").toLowerCase().trim();
      if (v !== "likely_excluded" && v !== "needs_real_impact" && v !== "possibly_eligible" && v !== "refused") return null;
      return {
        verdict: v,
        reason: String(obj.reason || "").trim(),
        nextSteps: Array.isArray(obj.next_steps) ? obj.next_steps.map(function (x) { return String(x).trim(); }).filter(Boolean).slice(0, 4) : []
      };
    } catch (e) {
      return null;
    }
  }

  function buildCopilotPrompt(finding, program, lang) {
    var lk = lang === "zh" ? "zh" : "en";
    var langInstruction = lk === "zh"
      ? "Respond in Simplified Chinese."
      : "Respond in concise English.";
    return [
      "You are an ethical AI bug-bounty impact-chain copilot.",
      "Classify the user's finding strictly against the verified official program rules below.",
      "Program: " + program.name + " (" + program.url + ", checked " + program.checked + ")",
      "In-scope: " + program.inScope[lk],
      "Exclusions: " + program.exclusions[lk],
      "Qualifies: " + program.qualifies[lk],
      "Safe harbor: " + program.safeHarbor[lk],
      "",
      "Hard safety rules:",
      "- NEVER propose steps that touch other users' accounts/data, third-party out-of-scope targets, or destructive/DoS actions.",
      "- Every verification step MUST run ONLY on the user's own dedicated test accounts/agents with fake sentinel data.",
      "- NEVER promise or guarantee a bounty payout.",
      "- " + langInstruction,
      "",
      "Return ONLY valid JSON with keys:",
      '{"verdict":"likely_excluded|needs_real_impact|possibly_eligible|refused","reason":"1-2 sentences citing the program rule","next_steps":["step 1 on own test account","step 2","step 3"]}',
      "",
      "User finding:",
      String(finding || "").slice(0, 1400)
    ].join("\n");
  }

  async function runCopilot(opts) {
    var finding = String((opts && opts.finding) || "").trim();
    var program = opts && opts.program;
    var lang = (opts && opts.lang) === "zh" ? "zh" : "en";
    var base = classifyDeterministic(finding, program);

    if (base.verdict === "refused") {
      return base;
    }
    if (!opts || typeof opts.callAI !== "function") {
      return base;
    }

    try {
      var prompt = buildCopilotPrompt(finding, program, lang);
      var raw = await opts.callAI(prompt);
      var parsed = parseAiJson(raw);
      if (!parsed || !parsed.reason) {
        return base;
      }
      var joined = parsed.reason + " " + parsed.nextSteps.join(" ");
      if (checkUnsafeIntent(joined).refused) {
        return base;
      }
      var out = Object.assign({}, base, {
        verdict: parsed.verdict,
        mode: "ai"
      });
      if (lang === "zh") {
        out.reasonZh = parsed.reason;
        if (parsed.nextSteps.length) out.nextStepsZh = parsed.nextSteps;
      } else {
        out.reasonEn = parsed.reason;
        if (parsed.nextSteps.length) out.nextStepsEn = parsed.nextSteps;
      }
      return out;
    } catch (err) {
      var msg = String((err && err.message) || err || "");
      var quotaOut = /quota|429|limit|exhausted|free.*out|额度/i.test(msg);
      return Object.assign({}, base, {
        mode: "fallback",
        quotaExhausted: quotaOut,
        fallbackError: msg.slice(0, 160)
      });
    }
  }

  return {
    checkUnsafeIntent: checkUnsafeIntent,
    classifyDeterministic: classifyDeterministic,
    parseAiJson: parseAiJson,
    buildCopilotPrompt: buildCopilotPrompt,
    runCopilot: runCopilot
  };
});
