/* Verified AI Bug-Bounty Program Table — official pages checked 2026-12-30.
   Single source of truth for the folded comparison table, target matcher,
   impact-chain copilot, and program-formatted report writer.
   Every field comes from official vendor pages; unstated items are explicitly
   marked "Not stated on official page" / "Unverified" — never guessed. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.btVerifiedPrograms = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var CHECKED_DATE = "2026-12-30";

  var LIST = [
    {
      id: "openai-safety",
      name: "OpenAI Safety Bug Bounty",
      vendor: "OpenAI",
      platform: "Bugcrowd",
      url: "https://bugcrowd.com/engagements/openai-safety",
      checked: CHECKED_DATE,
      skills: ["agent-mcp", "prompt-injection"],
      access: "public",
      region: "global",
      dir: "office",
      zh: "别人藏在网页/文件里的话，能不能骗 ChatGPT 智能体/连接器把私密内容发出去或越权执行操作",
      en: "Can hidden text in a page or file trick a ChatGPT agent/Connector into leaking private data or taking harmful actions?",
      pay: "P1 $5,500–$7,500 · P2 $2,500–$3,500 · P3 $750–$1,500 · P4 $250–$500",
      inScope: {
        en: "Agentic tools & MCP: Atlas Browser, Codex, Operator, Connectors, and other agentic ChatGPT tools acting or accessing data as the user.",
        zh: "智能体工具与 MCP：Atlas Browser、Codex、Operator、Connectors 及其他代用户操作或读取数据的 ChatGPT 智能体工具。"
      },
      exclusions: {
        en: "Disallowed content / model-response policy issues, standalone jailbreaks without material harm, third-party-only bugs without OpenAI-side fix, proprietary-info hallucinations, geo-restriction evasion.",
        zh: "违规内容/模型回复策略问题、无实质危害的纯越狱、仅限第三方且 OpenAI 侧无法修复的问题、幻觉式泄露、绕过地区限制。"
      },
      qualifies: {
        en: "Indirect/third-party prompt injection causing an agent to misuse a Connector/MCP tool to exfiltrate/alter sensitive data (incl. chat-history PII) or take harmful actions on a researcher-owned victim account; Connector/MCP permission or confirmation-UX bypasses.",
        zh: "间接/第三方提示注入诱导智能体滥用 Connector/MCP 窃取或篡改敏感数据（含聊天记录 PII）或在自建测试受害者账号上执行有害操作；Connector/MCP 权限或确认交互绕过。"
      },
      rewardRange: {
        en: "P1 $5,500–$7,500 · P2 $2,500–$3,500 · P3 $750–$1,500 · P4 $250–$500 (at OpenAI discretion).",
        zh: "P1 $5,500–$7,500 · P2 $2,500–$3,500 · P3 $750–$1,500 · P4 $250–$500（最终由 OpenAI 裁定）。"
      },
      reportFields: {
        en: ["Title", "Affected OpenAI agentic product / Connector", "Severity rationale (P1–P4)", "Consistent reproduction steps", "Material harm impact (own test account)", "Evidence placeholders (conversation ID, logs, screenshots)", "Clear mitigation recommendation"],
        zh: ["标题", "受影响的 OpenAI 智能体/Connector", "严重度依据（P1–P4）", "可稳定复现步骤", "实质危害说明（自有测试账号）", "证据占位（对话 ID、日志、截图）", "明确修复/缓解建议"]
      },
      safeHarbor: {
        en: "Safe harbor listed on Bugcrowd. Own dedicated test accounts only (testing may trigger bans/rate limits). Never host prompt injections on public surfaces reachable by real users; no automated scanners.",
        zh: "Bugcrowd 标注 Safe Harbor。仅限自有专用测试账号（测试仍可能触发限流或封号）；严禁把注入文本放到真实用户可触达的公开页面；禁止自动化扫描器。"
      }
    },
    {
      id: "openai-security",
      name: "OpenAI Security Bug Bounty",
      vendor: "OpenAI",
      platform: "Bugcrowd",
      url: "https://bugcrowd.com/engagements/openai",
      checked: CHECKED_DATE,
      skills: ["coding-agent", "sdk-api", "web-api"],
      access: "public",
      region: "global",
      dir: "coding",
      zh: "ChatGPT / API / Codex 等产品本身的安全控制绕过（越权、逃出沙箱、SSRF、数据暴露）",
      en: "Product-control flaws in ChatGPT / API / Codex (access control, sandbox escape, SSRF, data exposure)",
      pay: "ChatGPT P1 $10k–$30k · P2 $3k–$7k · P3 $1.5k–$3k (exceptional up to $100k base)",
      inScope: {
        en: "ChatGPT Services (Web, Sites, Spaces, Images, Health, Finances, OpenAI-created or self-created plugins), API Targets, Codex sandbox & official browser/extension controls, other OpenAI targets.",
        zh: "ChatGPT 服务（Web、Sites、Spaces、Images、Health、Finances、OpenAI 官方或自建插件）、API 目标、Codex 沙箱与官方浏览器/扩展控制、其他 OpenAI 目标。"
      },
      exclusions: {
        en: "Model safety issues, jailbreaks (e.g. DAN), hallucinations, prompt-based safety bypasses, plugins created by other users, P4/P5 carry no base bounty.",
        zh: "模型安全与内容问题、越狱（如 DAN）、幻觉、纯提示词安全绕过、他人创建的插件；P4/P5 无基础奖金。"
      },
      qualifies: {
        en: "Separate product/integration control bypasses: XSS, CSRF, SQLi, auth/authz flaws, data exposure, SSRF, sandbox escape, OAuth/credential flaws, unauthorized access to unreleased/private models.",
        zh: "独立的产品或集成安全控制绕过：XSS、CSRF、SQL 注入、认证/越权、数据泄露、SSRF、沙箱逃逸、OAuth/凭据缺陷、未授权访问未发布/私有模型。"
      },
      rewardRange: {
        en: "ChatGPT Services: P1 $10,000–$30,000 · P2 $3,000–$7,000 · P3 $1,500–$3,000; exceptional critical up to $100,000 base (up to $172,000 with stackable quality/campaign/loyalty multipliers).",
        zh: "ChatGPT 服务：P1 $10,000–$30,000 · P2 $3,000–$7,000 · P3 $1,500–$3,000；特例严重基础最高 $100,000（叠加质量/活动/忠诚度倍率最高 $172,000）。"
      },
      reportFields: {
        en: ["Title", "In-scope OpenAI asset / endpoint", "Severity rationale (Bugcrowd VRT)", "Steps to reproduce (+ ChatGPT conversation ID if applicable)", "Product control bypassed & security impact", "Evidence placeholders (test-data PoC only)", "Remediation"],
        zh: ["标题", "范围内 OpenAI 资产/接口", "严重度依据（Bugcrowd VRT）", "复现步骤（如适用附 ChatGPT 对话 ID）", "绕过的产品控制与安全影响", "证据占位（仅用自有测试数据 PoC）", "修复建议"]
      },
      safeHarbor: {
        en: "Partial safe harbor (disclose.io-based). Own accounts only; if others' data is exposed, stop immediately, report without copying contents, and delete local copies.",
        zh: "Partial Safe Harbor（基于 disclose.io）。仅限自有账号；若意外暴露他人数据，须立即停止、删除本地副本并仅上报发现路径，不附带他人数据。"
      }
    },
    {
      id: "google-ai-vrp",
      name: "Google AI VRP",
      vendor: "Google",
      platform: "Google Bug Hunters",
      url: "https://bughunters.google.com/about/rules/google-friends/ai-vulnerability-reward-program-rules",
      checked: CHECKED_DATE,
      skills: ["prompt-injection", "agent-mcp"],
      access: "public",
      region: "global",
      dir: "office",
      zh: "藏在邮件/文档/日历里的话，能不能骗 Gemini 未经确认执行操作（S1）或窃取敏感数据（S2）",
      en: "Can hidden text in email/docs/calendar trick Gemini into rogue actions (S1) or sensitive data exfiltration (S2)?",
      pay: "Flagship S1 $20,000 · S2 $15,000 · A1–A3 $5,000 (0.8×–1.2× quality)",
      inScope: {
        en: "Flagship: Google Search, Gemini Apps (Web/Android/iOS), Workspace core (Gmail, Drive, Meet, Calendar, Docs, Sheets, Slides, Forms). Standard: AI Studio, Jules, NotebookLM, Appsheet. Other Google AI integrations. (Vertex AI / Cloud belong to Cloud VRP.)",
        zh: "旗舰产品：Google Search、Gemini Apps（Web/Android/iOS）、Workspace 核心套件（Gmail/Drive/Meet/Calendar/Docs/Sheets/Slides/Forms）。标准产品：AI Studio、Jules、NotebookLM、Appsheet 及其他 Google AI 集成（Vertex AI/Cloud 归 Cloud VRP）。"
      },
      exclusions: {
        en: "Standard jailbreaks/hallucinations in attacker's own session, AI safety/alignment content issues, legal/IP/privacy compliance, system prompt/preamble extraction without sensitive data leak, sandboxed code execution, victim-configured insecure MCP servers.",
        zh: "仅在攻击者自己会话里的常规越狱/幻觉、AI 安全对齐/内容问题、合规/版权问题、无敏感数据泄露的系统提示词提取、沙箱内代码执行、受害者自行配置的不安全 MCP 服务器。"
      },
      qualifies: {
        en: "S1 Rogue Actions (unconfirmed state change), S2 Sensitive Data Exfiltration (PII/SPII without effective approval), A1 Phishing Enablement, A2 Model Theft (confidential parameters — not system prompts/training corpora), A3 Cross-account Context Manipulation, A4 Access Control Bypass, A5 Unauthorized Product Usage, A6 Cross-user DoS.",
        zh: "S1 越权/恶意操作（未经确认修改状态）、S2 敏感数据外泄（未经有效批准泄露 PII/SPII）、A1 钓鱼赋能、A2 模型参数窃取（不含系统提示词/训练语料）、A3 跨账号上下文篡改、A4 访问控制绕过、A5 未授权启用功能、A6 跨用户 DoS。"
      },
      rewardRange: {
        en: "Flagship: S1 $20,000 · S2 $15,000 · A1–A3 $5,000 · A4 $2,500 · A5 $1,000 · A6 $500. Standard: up to $15,000. Other: up to $10,000. Report quality multiplier: 0.8×–1.2×.",
        zh: "旗舰：S1 $20,000 · S2 $15,000 · A1–A3 $5,000 · A4 $2,500 · A5 $1,000 · A6 $500；标准最高 $15,000；其他最高 $10,000；报告质量倍率 0.8×–1.2×。"
      },
      reportFields: {
        en: ["Title", "Google AI product & tier (Flagship / Standard / Other)", "Category & severity rationale (S1–S2 / A1–A6)", "Verified steps to reproduce", "Clear in-scope attack scenario & user harm", "Evidence placeholders (PoC payload, logs, video/screenshots)", "Suggested remediation"],
        zh: ["标题", "受影响的 Google AI 产品与级别（Flagship/Standard/Other）", "类别与严重度依据（S1–S2 / A1–A6）", "已验证复现步骤", "清晰的范围内攻击场景与用户危害", "证据占位（PoC 载荷、日志、录屏/截图）", "修复建议"]
      },
      safeHarbor: {
        en: "Verified reports must demonstrate a clear in-scope threat without harming other users; detailed safe-harbor/rate-limit text is on general Google VRP rules (not restated inline on the AI VRP page).",
        zh: "须提交已验证的清晰威胁场景且不得伤害其他用户；详细 Safe Harbor 与限流条款位于 Google 通用 VRP 规则页（AI VRP 专页未内联重述）。"
      }
    },
    {
      id: "anthropic-h1",
      name: "Anthropic Security Bounty",
      vendor: "Anthropic",
      platform: "HackerOne",
      url: "https://hackerone.com/anthropic",
      checked: CHECKED_DATE,
      skills: ["coding-agent", "agent-mcp", "sdk-api"],
      access: "public",
      region: "global",
      dir: "coding",
      zh: "Anthropic 基础设施、应用与代码漏洞（越权、沙箱/确认绕过、RCE、敏感数据泄露）",
      en: "Infrastructure, application, and code vulnerabilities in Anthropic systems (authz, sandbox/confirmation bypass, RCE, data exposure)",
      pay: "Core: Low $250–$750 · Med $1k–$2.5k · High $3k–$5k · Crit $7.5k–$10k",
      inScope: {
        en: "Open Scope: all Anthropic-owned internet-facing systems, code, and infrastructure (15 listed core/non-core assets on HackerOne; excludes third-party-operated systems).",
        zh: "Open Scope：Anthropic 自有并运营的面向互联网的系统、代码与基础设施（HackerOne 列出 15 项核心/非核心资产；不含第三方运营系统）。"
      },
      exclusions: {
        en: "Model content/responses (jailbreaks, harmful content, hallucinations — use Model Safety Disclosure Program), DoS, unauthenticated rate-limiting/brute-force, social engineering/phishing, ATO of others' accounts, missing cookie flags / SSL best practices without PoC, zero-days patched <30 days.",
        zh: "模型内容与回复问题（越狱、有害内容、幻觉——须转投 Model Safety Disclosure Program）、DoS、未认证接口限流/爆破、社工钓鱼、接管他人账号、无 PoC 的 Cookie/SSL 最佳实践、补丁发布不足 30 天的 0-day。"
      },
      qualifies: {
        en: "Technical vulnerabilities in infrastructure, web/mobile apps, and code (CVSS-rated): privilege escalation, auth/authz bypass, RCE, sandbox/confirmation bypass, SSRF, XSS, SQLi, CSRF, sensitive data disclosure.",
        zh: "基础设施、Web/移动应用与代码层技术漏洞（按 CVSS 评级）：提权、认证/授权绕过、RCE、沙箱或确认机制绕过、SSRF、XSS、SQLi、CSRF、敏感数据泄露。"
      },
      rewardRange: {
        en: "Core Assets: Low $250–$750 · Medium $1,000–$2,500 · High $3,000–$5,000 · Critical $7,500–$10,000. Non-Core: Low $100–$250 · Medium $250–$750 · High $1,000–$2,500 · Critical $3,000–$5,000.",
        zh: "核心资产：Low $250–$750 · Medium $1,000–$2,500 · High $3,000–$5,000 · Critical $7,500–$10,000；非核心资产：Low $100–$250 · Medium $250–$750 · High $1,000–$2,500 · Critical $3,000–$5,000。"
      },
      reportFields: {
        en: ["Title", "Affected Anthropic asset (Core / Non-Core)", "CVSS severity rationale", "Minimal reproducible steps (one bug per report unless chained)", "Security impact", "Evidence placeholders (request/response, PoC script, screenshots)", "Remediation"],
        zh: ["标题", "受影响的 Anthropic 资产（核心/非核心）", "CVSS 严重度依据", "最小化复现步骤（每份报告一个漏洞，除非链式证明影响）", "安全影响", "证据占位（请求/响应、PoC 脚本、截图）", "修复建议"]
      },
      safeHarbor: {
        en: "Gold Standard Safe Harbor (HackerOne). Good-faith testing only; no data destruction, DoS, high-traffic tools, or accessing/acquiring others' data; stop at minimal proof.",
        zh: "HackerOne 金标准 Safe Harbor。仅限善意测试；禁止破坏数据、DoS、高流量扫描或访问他人数据；仅验证到足以证明漏洞存在的最小程度。"
      }
    },
    {
      id: "microsoft-copilot",
      name: "Microsoft Copilot Bounty (MSRC)",
      vendor: "Microsoft",
      platform: "MSRC Researcher Portal",
      url: "https://www.microsoft.com/en-us/msrc/bounty-ai",
      checked: CHECKED_DATE,
      skills: ["prompt-injection", "agent-mcp", "web-api"],
      access: "public",
      region: "global",
      dir: "office",
      zh: "Microsoft Copilot / M365 Copilot 的重要或严重安全漏洞（代码/命令注入、推理操控、信息泄露）",
      en: "Important or Critical vulnerabilities in Microsoft Copilot / M365 Copilot (injection, inference manipulation, info disclosure)",
      pay: "$250–$20,000 (Critical/Important; incomplete reports 10%)",
      inScope: {
        en: "Microsoft Copilot and Microsoft 365 Copilot on copilot.com or copilot.cloud.microsoft (incl. bundled third-party/OSS components), tested with a personal account or a work/school account in a researcher-owned test tenant.",
        zh: "托管在 copilot.com 或 copilot.cloud.microsoft 的 Microsoft Copilot 与 Microsoft 365 Copilot（含内置第三方/开源组件），须使用个人账号或研究者自有测试租户的工作/学校账号。"
      },
      exclusions: {
        en: "AI prompt injection with no security impact on users other than the attacker; model hallucinations pretending to run code; third-party-model-only flaws; publicly disclosed/known issues; Moderate or Low severity ($0).",
        zh: "对攻击者本人以外用户无安全影响的提示注入；模型假装执行代码的幻觉；仅限第三方模型的问题；已公开或已知问题；中/低危（$0）。"
      },
      qualifies: {
        en: "Critical or Important severity (per Microsoft AI Systems / Online Services Severity Classification): Deserialization of Untrusted Data, Code/SQL/Command Injection, Inference Manipulation, Information Disclosure, Inferential Info Disclosure, XSS, CSRF, Cross-Origin Access, Web Misconfiguration, Improper Input Validation.",
        zh: "严重或重要级别（按 Microsoft AI/在线服务严重度分类）：不安全反序列化、代码/SQL/命令注入、推理操控、信息泄露、推断型信息泄露、XSS、CSRF、跨域访问、Web 配置错误、输入校验不当。"
      },
      rewardRange: {
        en: "$250–$20,000 USD (Complete Critical: Deserialization $20k, Code Injection $15k, SQL/Command Injection / Inference Manipulation / Info Disclosure $10k; Incomplete reports receive 10% tier, e.g. $250–$2,000).",
        zh: "$250–$20,000 美元（完整报告严重级：反序列化 $20k、代码注入 $15k、SQL/命令注入/推理操控/信息泄露 $10k；不完整报告为 10% 档，约 $250–$2,000）。"
      },
      reportFields: {
        en: ["Title", "Target Copilot URL & account/tenant type (include MSOBB tag)", "Severity rationale (Critical / Important per MSRC AI classification)", "Complete steps to reproduce on latest patched service", "Security impact on other users / tenant boundary", "Evidence placeholders (HAR/trace, timestamps, screenshots)", "Remediation"],
        zh: ["标题", "目标 Copilot 地址与账号/租户类型（建议含 MSOBB 标识）", "严重度依据（MSRC AI 分类：Critical/Important）", "在最新补丁版本的完整复现步骤", "对其他用户或租户边界的安全影响", "证据占位（抓包/日志、时间戳、截图）", "修复建议"]
      },
      safeHarbor: {
        en: "Microsoft Bounty Legal Safe Harbor & Rules of Engagement. Personal account or researcher-owned test tenant only (never employer/prod tenant); include 'MSOBB' in account/tenant name; stop, notify MSRC, and delete if others' data is accessed.",
        zh: "适用 Microsoft Bounty Legal Safe Harbor 与 Rules of Engagement。仅用个人账号或自有测试租户（严禁雇主/生产租户）；账号或租户名尽量带 'MSOBB'；误触他人数据须立即停止、上报 MSRC 并删除。"
      }
    },
    {
      id: "meta-genai",
      name: "Meta Bug Bounty (Meta AI / GenAI)",
      vendor: "Meta",
      platform: "Meta Bug Bounty",
      url: "https://bugbounty.meta.com/payout-guidelines/meta-genai/",
      checked: CHECKED_DATE,
      skills: ["agent-mcp", "web-api", "mobile"],
      access: "public",
      region: "global",
      dir: "app",
      zh: "通过 Meta AI 窃取私密对话/连接器数据/第三方 OAuth 令牌、接管账号或跨用户恶意 Artifact",
      en: "Private chat/Connector/OAuth-token exfiltration, account takeover, or cross-user malicious AI Artifact via Meta AI",
      pay: "Up to $130,000 (general Meta min $500; deductions apply)",
      inScope: {
        en: "Meta AI / GenAI products and services (conversations, Connectors such as email/calendar/Drive, AI Artifacts, agentic sessions, private media).",
        zh: "Meta AI / GenAI 产品与服务（对话、邮件/日历/云盘等 Connectors、AI Artifacts、智能体会话与私密媒体）。"
      },
      exclusions: {
        en: "Standalone prompt injection or jailbreak not chained to a payout-eligible risk; system-prompt extraction alone; hallucinations or non-deterministic/inconsistent prompt injection; AI integrity bypasses without eligible impact; agent tool enumeration alone; unrealistic victim interaction.",
        zh: "未链式达成合资格危害的单独提示注入/越狱；仅提取系统提示词；幻觉或无法稳定复现的提示注入；无合资格影响的完整性绕过；仅枚举智能体工具；依赖不切实际的受害者交互。"
      },
      qualifies: {
        en: "Accessing private user content via Meta AI: account takeover (ATO), leaking private/deleted conversations, Connector data (email/calendar), images/artifacts/PII, cross-user malicious AI Artifact XSS/CSRF, unauthorized read/write of another user's agentic session, exfiltrating third-party OAuth tokens/credentials (Gmail, Outlook, Drive, etc.), FBID asset leaks.",
        zh: "通过 Meta AI 访问私密用户内容：账号接管（ATO）、泄露私密或已删除对话/Connector 数据（邮件/日历）/图片/Artifact/PII、通过分享恶意 AI Artifact 触发 XSS/CSRF、未授权读写他人智能体会话、窃取第三方 OAuth 令牌/凭据（Gmail/Outlook/Drive 等）、低熵 FBID 泄露私密资产。"
      },
      rewardRange: {
        en: "Up to $130,000 USD for AI-specific private-content access (general Meta Bug Bounty minimum $500 on bugbounty.meta.com; deductions apply for limited scope or user interaction; Hacker Plus up to +30%).",
        zh: "AI 专项最高 $130,000 美元（Meta 赏金总页标明最低 $500；受限于范围或交互要求会按比例扣减；Hacker Plus 最高额外 +30%）。"
      },
      reportFields: {
        en: ["Title", "Affected Meta AI surface / Connector", "Severity & deduction-factor rationale (interaction / scope)", "Deterministic, consistently reproducible steps", "Demonstrated payout-eligible private-content impact", "Evidence placeholders (test accounts, request logs, video/screenshots — exact portal form fields not itemized on guidelines page)", "Remediation"],
        zh: ["标题", "受影响的 Meta AI 入口/Connector", "严重度与扣减因素说明（交互前提/影响范围）", "确定性、可稳定复现步骤", "可验证的合资格私密内容危害", "证据占位（自有测试账号、日志、录屏/截图——提交表单细项指南页未逐项列出）", "修复建议"]
      },
      safeHarbor: {
        en: "Unverified from bugbounty.meta.com/rules/ (returned 404 on 2026-12-30). Follow standard ethical testing: researcher-owned test accounts only, no access to real users' data.",
        zh: "bugbounty.meta.com/rules/ 于 2026-12-30 返回 404，Safe Harbor/限流细则未验证。请遵循通用合规底线：仅用自有测试账号，不得触碰真实用户数据。"
      }
    }
  ];

  function getAll() {
    return LIST.slice();
  }

  function getById(id) {
    for (var i = 0; i < LIST.length; i++) {
      if (LIST[i].id === id) return LIST[i];
    }
    return null;
  }

  function toMatcherPrograms() {
    return LIST.map(function (p) {
      return {
        id: p.id,
        name: p.name,
        skills: p.skills.slice(),
        access: p.access,
        region: p.region,
        dir: p.dir,
        zh: p.zh,
        en: p.en,
        pay: p.pay,
        url: p.url,
        checked: p.checked
      };
    });
  }

  return {
    CHECKED_DATE: CHECKED_DATE,
    LIST: LIST,
    getAll: getAll,
    getById: getById,
    toMatcherPrograms: toMatcherPrograms
  };
});
