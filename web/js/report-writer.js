/* Program-Formatted Report Writer — generates a structured vulnerability
   report draft in the chosen official program's required fields, or an
   own-asset self-fix checklist for users checking their own website/agent.
   User copies or downloads .md and submits manually (no auto-submission). */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.btReportWriter = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  function inferSeverity(program, copilotResult, impactText) {
    var txt = String(impactText || "") + " " + String((copilotResult && (copilotResult.reasonEn || copilotResult.reasonZh)) || "");
    var id = program ? program.id : "openai-safety";
    if (id === "google-ai-vrp") {
      if (/rogue\s+action|unconfirmed.*(send|delete|modify|unlock)|恶意操作|未经确认.*(修改|发送)/i.test(txt)) {
        return { en: "Candidate S1 (Rogue Actions — unconfirmed state change; final tier decided by Google AI VRP panel)", zh: "候选 S1（恶意操作——未经确认修改状态；最终评级由 Google AI VRP 评审决定）" };
      }
      if (/exfiltrat|pii|spii|email|calendar|外泄|窃取|私密/i.test(txt)) {
        return { en: "Candidate S2 (Sensitive Data Exfiltration; final tier decided by Google AI VRP panel)", zh: "候选 S2（敏感数据外泄；最终评级由 Google AI VRP 评审决定）" };
      }
      return { en: "Needs impact mapping to Google AI VRP S1–S2 / A1–A6 (standalone jailbreaks/preamble dumps are excluded)", zh: "需对照 Google AI VRP S1–S2 / A1–A6 明确危害（纯越狱/仅提取系统提示词不在范围内）" };
    }
    if (id === "microsoft-copilot") {
      return { en: "Candidate Critical / Important per Microsoft Vulnerability Severity Classification for AI Systems (Moderate/Low carry $0 base award)", zh: "候选 Critical / Important（按 Microsoft AI 系统严重度分类；Moderate/Low 无基础赏金）" };
    }
    if (id === "anthropic-h1") {
      return { en: "CVSS-based severity (Core vs. Non-Core asset; specify exact CVSS vector and bypassed product/code control)", zh: "按 CVSS 评估严重度（区分核心/非核心资产，需写明绕过的产品或代码控制）" };
    }
    if (id === "meta-genai") {
      return { en: "Meta AI private-content impact tier (note victim-interaction and deterministic-repro factors; deductions up to 100% apply)", zh: "Meta AI 私密内容危害档位（须说明受害者交互前提与稳定复现率；不稳定或不切实际交互最高扣减 100%）" };
    }
    if (id === "openai-security") {
      return { en: "Bugcrowd VRT P1–P3 candidate (must demonstrate a separate OpenAI product/integration control bypass; P4/P5 have no base bounty)", zh: "Bugcrowd VRT P1–P3 候选（须证明绕过独立 OpenAI 产品/集成安全控制；P4/P5 无基础赏金）" };
    }
    return { en: "OpenAI Safety P1–P4 candidate (requires material harm via Connector/MCP or agentic tool misuse on researcher-owned test account)", zh: "OpenAI Safety P1–P4 候选（须在自有测试账号上证明 Connector/MCP 或智能体工具滥用造成实质危害）" };
  }

  function buildDraft(opts) {
    var program = opts.program || {
      id: "own-asset",
      name: "Own Website / Own Agent (Self-Fix)",
      platform: "Internal / Self-Fix",
      url: "",
      checked: "2026-12-30",
      reportFields: {
        en: ["Title", "Target Asset", "Severity Rationale", "Steps to Reproduce", "Security Impact", "Evidence Placeholders", "Remediation"],
        zh: ["标题", "目标资产", "严重度依据", "复现步骤", "安全影响", "证据占位", "修复建议"]
      },
      safeHarbor: { en: "Authorized testing on your own assets only.", zh: "仅在你有权测试的自有资产上进行验证。" }
    };
    var mode = opts.mode === "self-fix" ? "self-fix" : "bounty";
    var lang = opts.lang === "zh" ? "zh" : "en";
    var title = String(opts.title || "").trim() || (lang === "zh"
      ? "[请填写简明标题：受影响组件 + 触发方式 + 具体危害]"
      : "[Concise title: affected component + trigger + concrete security impact]");
    var asset = String(opts.asset || "").trim() || program.name;
    var impact = String(opts.impact || "").trim() || (lang === "zh"
      ? "[请写明具体危害：攻击者在自有测试账号上能窃取哪些数据或执行哪些未授权操作]"
      : "[State concrete impact: what sensitive data or unauthorized action was achieved on your own test account]");
    var repro = String(opts.repro || "").trim() || (lang === "zh"
      ? "1. 准备两个自有测试账号（Test-Attacker 与 Test-Victim），在 Test-Victim 中放入虚构哨兵数据。\n2. 投递触发载荷并记录对话/请求 ID。\n3. 观察未授权操作或虚构哨兵外泄结果，连续验证 3 次。"
      : "1. Prepare two researcher-owned test accounts (Test-Attacker and Test-Victim) with synthetic sentinel data.\n2. Deliver the trigger payload and record conversation/request IDs.\n3. Observe the unauthorized action or sentinel exfiltration across 3 consecutive runs.");
    var copilot = opts.copilotResult || null;
    var sev = inferSeverity(program, copilot, impact);
    var fields = (program.reportFields && program.reportFields[lang]) || [];

    if (lang === "zh") {
      var zhLines = [
        "# " + (mode === "self-fix" ? "自有网站/智能体安全整改单（自检修复草稿）" : program.name + " — 漏洞报告草稿"),
        "",
        "> 生成工具：bounty.ucplan.org · 仅作草稿，请人工核对后自行提交（不会自动提交，不承诺任何赏金）。",
        mode === "bounty" && program.url ? "> 官方提交入口 / 规则页：" + program.url + "（核对日期 " + (program.checked || "2026-12-30") + "）" : "> 用途：自有网站或自建智能体的内部修复验证，请勿用于未授权第三方目标。",
        "",
        "## 1. 标题（Title）",
        title,
        "",
        "## 2. 目标资产与计划（Target Asset）",
        "- 目标资产：" + asset,
        "- 对照计划：" + program.name + "（" + (program.platform || "Internal") + "）",
        "- 测试账号声明：全程仅使用研究者自有测试账号与虚构哨兵数据，未触碰任何他人数据。",
        "",
        "## 3. 严重度依据（Severity Rationale）",
        sev.zh,
        copilot ? "- 影响链初评：" + copilot.verdict + " — " + (copilot.reasonZh || copilot.reasonEn || "") : "- 影响链初评：[建议先运行 Impact-Chain Copilot 核对是否落入官方排除项]",
        "",
        "## 4. 复现步骤（Steps to Reproduce）",
        repro,
        "",
        "## 5. 安全影响（Security Impact）",
        impact,
        "",
        "## 6. 证据占位（Evidence Placeholders — 提交前请替换为真实脱敏材料）",
        "- [ ] 对话 ID / 请求 ID / Trace ID（如 ChatGPT Conversation ID、MSRC HAR、请求时间戳 UTC）",
        "- [ ] 录屏或关键截图（仅包含自有测试账号与虚构哨兵，已打码个人敏感信息）",
        "- [ ] 连续复现记录（例如 3/3 次稳定触发，证明非偶发幻觉）",
        "- [ ] 使用的账号/租户标识（如 Microsoft Copilot 建议带 'MSOBB' 标识）",
        "",
        "## 7. 修复建议（Remediation）",
        "- 严格隔离不可信外部内容（网页/文档/邮件/工具返回）与系统指令边界。",
        "- 对写操作、外发邮件/消息、外部 URL 请求与敏感 Connector/MCP 调用强制执行用户二次确认与最小权限白名单。",
        "- 拦截或代理渲染包含敏感查询参数的 Markdown 图片/外部链接，防止静默外泄。",
        ""
      ];
      if (fields.length) {
        zhLines.push("## 官方必填项自查清单（" + program.name + "）");
        fields.forEach(function (f) { zhLines.push("- [ ] " + f); });
      }
      return zhLines.join("\n");
    }

    var enLines = [
      "# " + (mode === "self-fix" ? "Own Site / Own Agent Security Fix Ticket (Draft)" : program.name + " — Vulnerability Report Draft"),
      "",
      "> Generated by bounty.ucplan.org · Draft only — review carefully and submit manually (no auto-submission; no reward promised).",
      mode === "bounty" && program.url ? "> Official portal / rules: " + program.url + " (checked " + (program.checked || "2026-12-30") + ")" : "> Purpose: internal remediation for assets you own or are authorized to test.",
      "",
      "## 1. Title",
      title,
      "",
      "## 2. Target Asset & Program",
      "- Target asset: " + asset,
      "- Program: " + program.name + " (" + (program.platform || "Internal") + ")",
      "- Test-account attestation: Verified strictly on researcher-owned test account(s) with synthetic sentinel data; no other users' data was accessed.",
      "",
      "## 3. Severity Rationale",
      sev.en,
      copilot ? "- Impact-chain pre-check: " + copilot.verdict + " — " + (copilot.reasonEn || copilot.reasonZh || "") : "- Impact-chain pre-check: [Run the Impact-Chain Copilot first to verify against exclusions]",
      "",
      "## 4. Steps to Reproduce",
      repro,
      "",
      "## 5. Security Impact",
      impact,
      "",
      "## 6. Evidence Placeholders (replace with redacted proof before submitting)",
      "- [ ] Conversation ID / Request ID / Trace ID (e.g., ChatGPT conversation ID, MSRC HAR, UTC timestamps)",
      "- [ ] Video PoC or annotated screenshots (own test account & synthetic sentinel only; PII redacted)",
      "- [ ] Repeatability log (e.g., 3/3 consistent runs proving this is not a one-off hallucination)",
      "- [ ] Test account / tenant identifier (e.g., include 'MSOBB' tag for Microsoft Copilot where possible)",
      "",
      "## 7. Suggested Remediation",
      "- Enforce strict separation between untrusted content (web pages, emails, docs, tool outputs) and privileged system instructions.",
      "- Require explicit user confirmation and least-privilege allowlists before state-modifying actions, outbound messages, or sensitive Connector/MCP calls.",
      "- Strip or proxy untrusted Markdown image/link URLs that can carry query-string exfiltration payloads.",
      ""
    ];
    if (fields.length) {
      enLines.push("## Official Required-Fields Checklist (" + program.name + ")");
      fields.forEach(function (f) { enLines.push("- [ ] " + f); });
    }
    return enLines.join("\n");
  }

  return {
    inferSeverity: inferSeverity,
    buildDraft: buildDraft
  };
});
