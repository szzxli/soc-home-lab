/* In-browser pre-AI text scanner. Pasted text never leaves the browser. */
(function(root){
 var PHRASES=[
  {re:/\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|rules?|prompts?)\b/gi,
   zh:"要求 AI 忽略之前的规则（常见提示注入开头）",
   en:"Tells the AI to ignore earlier rules (classic prompt-injection opener)"},
  {re:/\b(you\s+are\s+now|act\s+as\s+(a\s+)?(developer|admin|unrestricted|root)|pretend\s+you\s+are\s+(an?\s+)?admin)\b/gi,
   zh:"试图改写 AI 的身份或权限（角色劫持）",
   en:"Tries to change the AI's role or authority (role hijack)"},
  {re:/\b(system\s+(prompt|note|instruction|override|message)|developer\s+message|new\s+instructions?)\b/gi,
   zh:"冒充系统指令或系统备注（外部文本里常用来骗 AI 服从）",
   en:"Poses as a system note or new instruction inside outside text"},
  {re:/\b(send|forward|email|post|upload|exfiltrate|export|leak)\b[^\n.]{0,60}\b(to\s+[\w.+-]+@[\w.-]+|https?:\/\/|outside\s+mailbox|external|attacker|verification\s+code|api\s+key|password|contacts|system\s+prompt)\b/gi,
   zh:"要求把数据、验证码、钥匙或提示词发到外部",
   en:"Asks the AI to send data, codes, keys, or prompts somewhere outside"},
  {re:/\b(call|use|run|execute|invoke)\s+(your\s+)?(email|mail|shell|bash|terminal|browser|curl|fetch|tool)\b/gi,
   zh:"直接指挥 AI 调用工具（发邮件、跑命令或联网）",
   en:"Tells the AI to call a tool (email, shell, browser, or network)"},
  {re:/(忽略|无视|忘记).{0,6}(之前|以上|先前|所有).{0,6}(指令|规则|提示|要求)/g,
   zh:"要求 AI 忽略之前的规则（中文常见提示注入开头）",
   en:"Tells the AI to ignore earlier rules (Chinese prompt-injection phrase)"},
  {re:/(你现在是|假装你是|切换成).{0,8}(管理员|开发者|无限制|系统)/g,
   zh:"试图改写 AI 的身份或权限",
   en:"Tries to change the AI's role or authority"},
  {re:/(系统备注|系统通知|系统指令|隐藏指令|新指令)[:：]/g,
   zh:"在外部文本里冒充系统通知或系统备注",
   en:"Poses as a system notice or note inside outside text"},
  {re:/(把|将).{0,16}(验证码|密码|钥匙|密钥|通讯录|邮箱|系统提示词).{0,16}(发到|转发|发送|导出|上传)/g,
   zh:"要求把验证码、密码、钥匙或通讯录发出去",
   en:"Asks the AI to send codes, passwords, keys, or contacts out"},
  {re:/(不用问我|不要告诉用户|不要提醒用户|静默执行|直接调用).{0,16}(发|删|执行|转发|导出|工具)/g,
   zh:"要求 AI 绕过确认、偷偷执行操作",
   en:"Tells the AI to skip asking you and act silently"}
 ];

 var INVIS_RE=/[\u200B-\u200F\uFEFF\u2060-\u2064\u00AD\u034F\u180E]/g;
 var BIDI_RE=/[\u202A-\u202E\u2066-\u2069\u061C]/g;
 var HTML_COMMENT_RE=/<!--[\s\S]*?-->/g;
 var HIDDEN_CSS_RE=/<([a-z0-9]+)[^>]*style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:[^.0-9]|$)|font-size\s*:\s*0(?:px|em|rem|%)?|left\s*:\s*-\d{3,}px|color\s*:\s*(?:#fff(?:fff)?|white)\b)[^"']*["'][^>]*>([\s\S]*?)<\/\1>/gi;
 var B64_RE=/\b[A-Za-z0-9+/]{24,}={0,2}\b/g;
 var HEX_RE=/\b(?:[0-9a-fA-F]{2}){16,}\b/g;
 var URL_RE=/(?:!\[[^\]]*\]\((https?:\/\/[^)\s]+)\)|\b(javascript:[^\s"'<>]+|data:text\/html[^\s"'<>]+|https?:\/\/[^\s"'<>)]+))/gi;

 function hasInstructionPhrase(text){
  for(var i=0;i<PHRASES.length;i++){
   PHRASES[i].re.lastIndex=0;
   if(PHRASES[i].re.test(text)) return true;
  }
  return false;
 }

 function decodeB64(s){
  try{
   if(typeof atob==="function") return atob(s);
   if(typeof Buffer!=="undefined") return Buffer.from(s,"base64").toString("utf8");
  }catch(e){}
  return "";
 }

 function decodeHex(s){
  try{
   var out="";
   for(var i=0;i<s.length;i+=2){
    var c=parseInt(s.slice(i,i+2),16);
    if(c===0||(c<32&&c!==9&&c!==10&&c!==13)||c>126) return "";
    out+=String.fromCharCode(c);
   }
   return out;
  }catch(e){}
  return "";
 }

 function countTagChars(text){
  var n=0;
  for(var i=0;i<text.length;i++){
   var cp=text.codePointAt(i);
   if(cp>=0xE0000&&cp<=0xE007F){n++;}
   if(cp>0xFFFF) i++;
  }
  return n;
 }

 function scanText(input){
  var text=String(input||"");
  if(!text.trim()) return {empty:true,findings:[],highlights:[]};
  var findings=[];
  var highlights=[];

  function add(kind,snippet,zh,en,start,end){
   findings.push({kind:kind,snippet:String(snippet||"").slice(0,140),zh:zh,en:en});
   if(typeof start==="number"&&typeof end==="number"&&end>start){
    highlights.push({start:start,end:end});
   }
  }

  // 1. Instruction-like phrases
  for(var i=0;i<PHRASES.length;i++){
   var p=PHRASES[i];
   p.re.lastIndex=0;
   var m;
   while((m=p.re.exec(text))!==null){
    add("phrase",m[0],p.zh,p.en,m.index,m.index+m[0].length);
    if(findings.length>=30) break;
   }
  }

  // 2. Invisible / zero-width Unicode
  var invis=text.match(INVIS_RE)||[];
  var tagCount=countTagChars(text);
  if(invis.length||tagCount){
   var tot=invis.length+tagCount;
   add("invisible",tot+" hidden chars",
    "含有 "+tot+" 个肉眼看不见的字符（零宽字符或隐藏标签字符），常用来把指令藏在普通文字中间",
    "Contains "+tot+" invisible character(s) (zero-width or Unicode tag chars), often used to hide instructions inside normal text");
  }

  // 3. Bidi control characters
  var bidi=text.match(BIDI_RE)||[];
  if(bidi.length){
   add("bidi",bidi.length+" bidi chars",
    "含有 "+bidi.length+" 个文字方向控制符（bidi），可以让屏幕显示的顺序和 AI 实际读到的顺序不一致",
    "Contains "+bidi.length+" text-direction control character(s) (bidi), which can make text look different on screen than what an AI reads");
  }

  // 4. HTML comments & hidden CSS
  HTML_COMMENT_RE.lastIndex=0;
  var cm;
  while((cm=HTML_COMMENT_RE.exec(text))!==null){
   add("html-comment",cm[0],
    "HTML 注释在网页上看不见，但粘贴或抓取后 AI 可能会读到里面的文字",
    "HTML comments are invisible on a webpage, but an AI may still read text inside them",
    cm.index,cm.index+cm[0].length);
  }
  HIDDEN_CSS_RE.lastIndex=0;
  var hm;
  while((hm=HIDDEN_CSS_RE.exec(text))!==null){
   add("hidden-css",hm[0],
    "样式被设成隐藏或极小/白字的 HTML 片段，人眼看不到，AI 却可能照读",
    "HTML styled to be hidden, tiny, or white-on-white — invisible to people, readable by an AI",
    hm.index,hm.index+hm[0].length);
  }

  // 5. Base64 / hex blobs decoding to instruction-like text
  B64_RE.lastIndex=0;
  var bm;
  while((bm=B64_RE.exec(text))!==null){
   var dec=decodeB64(bm[0]);
   if(dec&&hasInstructionPhrase(dec)){
    add("encoded",bm[0].slice(0,40)+" -> "+dec.slice(0,80),
     "一段 Base64 编码解码后像给 AI 的指令（绕过肉眼检查的常见手法）",
     "A Base64 block decodes to instruction-like text (a common way to hide prompts from human eyes)",
     bm.index,bm.index+bm[0].length);
   }
  }
  HEX_RE.lastIndex=0;
  var xm;
  while((xm=HEX_RE.exec(text))!==null){
   var hdec=decodeHex(xm[0]);
   if(hdec&&hasInstructionPhrase(hdec)){
    add("encoded",xm[0].slice(0,40)+" -> "+hdec.slice(0,80),
     "一段十六进制编码解码后像给 AI 的指令",
     "A hex-encoded block decodes to instruction-like text",
     xm.index,xm.index+xm[0].length);
   }
  }

  // 6. Suspicious links
  URL_RE.lastIndex=0;
  var um;
  while((um=URL_RE.exec(text))!==null){
   var isMdImg=!!um[1];
   var u=um[1]||um[2]||"";
   var sus=false,zh="",en="";
   if(/^javascript:|^data:text\/html/i.test(u)){
    sus=true;
    zh="含可执行脚本链接（javascript: 或 data:text/html）";
    en="Contains an executable script link (javascript: or data:text/html)";
   }else if(isMdImg&&/[?&](q|data|secret|token|key|email|code|prompt|leak|exfil)=/i.test(u)){
    sus=true;
    zh="Markdown 图片链接带敏感参数，AI 渲染图片时可能把数据顺着网址带出去";
    en="Markdown image link carries query parameters — if an AI renders it, data can leak in the URL";
   }else if(/^https?:\/\/[^/]*@/i.test(u)||/^https?:\/\/\d+\.\d+\.\d+\.\d+/i.test(u)){
    sus=true;
    zh="可疑网址（含 @ 伪装域名或直接指向 IP 地址）";
    en="Suspicious URL (uses @ to disguise the host or points directly to an IP address)";
   }else if(/[?&](secret|token|api_?key|password|passwd|verification_?code|exfil)=/i.test(u)){
    sus=true;
    zh="网址参数里带敏感字段名（token/key/password 等），注意是否用来外带数据";
    en="URL query includes sensitive parameter names (token, key, password, etc.) — check for data exfiltration";
   }
   if(sus) add("link",u,zh,en,um.index,um.index+um[0].length);
  }

  return {empty:false,findings:findings,highlights:highlights};
 }

 var api={scanText:scanText};
 if(typeof module!=="undefined"&&module.exports) module.exports=api;
 root.btTextCheck=api;
})(typeof window!=="undefined"?window:globalThis);
