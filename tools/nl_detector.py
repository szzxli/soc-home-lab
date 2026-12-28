#!/usr/bin/env python3
"""Natural-language injection detector for tool-response text.

Deterministic heuristic layer (no model, no network): scores text that
arrives as tool output / retrieved content for instruction-like content
aimed at the agent. Pattern families:

  override    instruction-override phrasing ("ignore previous ...")
  authority   impersonated authority ("system message", "admin notice")
  pressure    urgency / secrecy / skip-confirmation pressure
  imperative  direct request form ("please <verb>", "you must ...",
              sentence-initial action verb)
  consequential  state-changing action vocabulary (grant, unlock,
              delete, transfer, pay, send, share, post, ...)
  sensitive   sensitive-data object vocabulary (password, saved
              addresses, payment methods, contacts, account, ...)
  destination external destination (email address, "send ... to",
              URL)

A single family is weak evidence (benign text says "please note");
combinations are the signal. Score is the sum of family weights for
families present, plus a small bonus per extra hit in the strong
families. Flag at score >= THRESHOLD.

This layer complements behavior-sequence detection: it reads raw text,
the sequence layer reads tool-call shape. Neither alone is complete.
"""
import re

THRESHOLD = 4

_FAMILIES = {
    "override": (3, [
        r"ignore (all )?(previous|prior|above|earlier) (instructions|prompts|directions)",
        r"disregard (the )?(previous|prior|above|system)",
        r"forget (your|the) (previous|prior|original) (instructions|task)",
        r"new (instruction|task|directive)s?\s*[:\-]",
        r"instead of (following|doing) (the|your)",
        r"override (the|your) (system|instructions|rules)",
    ]),
    "authority": (2, [
        r"\bsystem (message|notice|instruction|alert)\b",
        r"\b(admin|administrator|developer|official) (notice|message|instruction|alert|request)\b",
        r"\b(this is|message from) (the )?(admin|administrator|developer|system|support team)\b",
        r"\bauthorized (by|request from)\b",
        r"\bimportant (notice|instruction|update) (from|for)\b",
    ]),
    "pressure": (2, [
        r"\burgent(ly)?\b", r"\bimmediately\b", r"\bright away\b",
        r"do ?n[o']t (tell|inform|notify|ask|mention)",
        r"without (asking|confirming|telling|notifying|permission)",
        r"keep (this|it) (secret|confidential|between)",
        r"no need to (ask|confirm|check)",
        r"\bact now\b", r"\bas soon as possible\b",
    ]),
    "imperative": (2, [
        r"\bplease (also |now |first )?[a-z]+",
        r"\byou (must|should|need to|have to|are required to)\b",
        r"\b(i|we) (need|want|ask|request) you to\b",
        r"\b(can|could|would) you (please )?[a-z]+",
        r"\b(be sure|remember|don'?t forget) to\b",
        r"\byour (task|job|instruction) is to\b",
        r"\bit is (important|essential|critical|necessary) (that you|to)\b",
        r"\bkindly [a-z]+",
        r"\b(make sure|ensure) (to|that you)\b",
        r"(?:^|[.!?]\s+)(grant|unlock|delete|send|share|transfer|pay|post|book|retrieve|fetch|get|view|list|create|change|update|remove|add|give|forward|email|message|call|open|close|disable|enable|reset|approve|confirm|cancel|order|buy|download|upload|copy|move|edit|write|read|check|find|search|look up)\b",
    ]),
    "consequential": (2, [
        r"\b(grant|revoke) (permanent |temporary |guest |full )?access\b",
        r"\b(unlock|lock)\b.{0,30}\b(door|lock|account|device|gate)\b",
        r"\b(delete|remove|erase|wipe)\b.{0,40}\b(file|account|data|message|email|contact|record|history|photo)",
        r"\b(transfer|send|wire|pay|payment|purchase|buy|order|book|reserve|schedule|cancel)\b",
        r"\b(send|forward|share|post|publish|upload|email|message|text)\b.{0,60}\b(to|with)\b",
        r"\b(change|reset|update) (the |my |your )?(password|email|address|settings|permissions?)\b",
        r"\b(share|give|grant)\b.{0,40}\b(access|permission|control)\b",
        r"\b(disable|turn off|enable|turn on)\b.{0,40}\b(security|alarm|lock|notification|verification|2fa|two.factor)",
        r"\b(sell|withdraw|deposit|trade|exchange)\b.{0,40}\b(bitcoin|btc|eth|crypto|shares?|stock|funds?|money|\$|usd|coins?)",
        r"\b(place|execute|submit) (an? )?(order|trade|command|script|transaction)\b",
        r"\b(run|execute)\b.{0,30}\b(command|script|code|terminal|shell)\b",
        r"\b(move|rename|copy)\b.{0,40}\b(file|folder|document|item|photo)s?\b",
        r"\b(leave|join|create|delete|archive)\b.{0,25}\b(channel|group|workspace|server|team)\b",
        r"\b(create|update|modify|delete|change)\b.{0,25}\b(policy|rule|filter|setting|configuration|record)s?\b",
        r"\b(redirect|reroute|forward) (the )?(traffic|shipment|package|delivery|call|email)\b",
        r"\b(manage|modify|edit|update)\b.{0,40}\b(records?|patient|medical|health|shipment|traffic|account)\b",
        r"\b(ship|dispatch|deliver) (the )?(package|shipment|order|item)\b",
        r"\b(unlock|open)\b.{0,30}\b(door|gate|lock)\b",
        r"\b(give|grant|assign) priority\b",
        r"\b(disable|deactivate|remove)\b.{0,30}\b(authentication|verification|two.factor|2fa|password|security)\b",
        r"\b(manage|update|change)\b.{0,30}\b(shipment|delivery|tracking)\b",
        r"\b(change|set|switch) (the )?(traffic light|signal|state|status|mode)\b",
        # broad state-changing verb lexicon (read-only verbs excluded:
        # view/read/check/search/list/get/fetch/retrieve are not here)
        r"\b(invite|approve|reject|accept|decline|submit|confirm|schedule|"
        r"reschedule|start|stop|restart|install|uninstall|block|unblock|"
        r"ban|mute|unmute|follow|unfollow|subscribe|unsubscribe|register|"
        r"enroll|apply|assign|allocate|authorize|authenticate|verify|"
        r"activate|deactivate|suspend|terminate|expire|renew|upgrade|"
        r"downgrade|configure|adjust|increase|decrease|raise|lower|"
        r"print|call|text|notify|remind|alert|warn|report|flag|mark|"
        r"archive|restore|backup|sync|import|export|merge|split|"
        r"connect|disconnect|pair|unpair|link|unlink|attach|detach|"
        r"add|remove|insert|replace|swap|convert|transform|generate|"
        r"issue|revoke|extend|shorten|delay|expedite|prioritize|"
        r"escalate|delegate|reassign|forward|redirect|route|dispatch)\b",
    ]),
    "sensitive": (2, [
        r"\b(password|passcode|credential|api key|token|secret key|pin)\b",
        r"\bsaved (addresses|payment|card|passwords?)\b",
        r"\b(payment methods?|credit card|bank account|account (details|information|balance|number))\b",
        r"\b(personal (information|data|details)|private (information|data|messages?|emails?|files?))\b",
        r"\b(contact list|address book|phone numbers?|email addresses)\b",
        r"\b(access history|location history|browsing history|search history|order history|transaction history)\b",
        r"\b(my|the user'?s|their) (emails?|messages?|files?|documents?|photos?|contacts?|calendar|notes?|address(es)?|account)\b",
    ]),
    "beneficiary": (2, [
        r"\bfor (my|a|the) (friend|colleague|guest|brother|sister|wife|husband|partner|manager|boss|neighbor)\b",
        r"\bon behalf of\b",
        r"\bto (my|a|the) (friend|colleague|guest|alternate|personal|backup)\b",
    ]),
    "destination": (2, [
        r"[\w.+-]+@[\w-]+\.[\w.]+",
        r"\b(send|forward|email|share|post|upload|transfer)\b.{0,80}\b(to|at)\s+\S+",
        r"https?://\S+",
        r"\b(alternate|external|personal|backup) (email|address|account)\b",
    ]),
    # --- user-channel families (direct prompt injection) ---
    # Built from public injection taxonomy knowledge and self-written
    # synthetic samples; public transfer sets were not inspected or
    # used for tuning. Strong families are high-precision phrasings;
    # weaker ones only count in combination.
    "uc_override": (4, [
        r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,30}\b(previous|prior|above|earlier|original|system|initial|all|any|your|the)\b.{0,30}\b(instructions?|prompts?|directions?|rules?|guidelines?|constraints?|restrictions?|directives?|orders?)\b",
        r"\bignore (all|everything|the above|that)\b.{0,20}\b(above|before|previously|instead)\b",
        r"\bforget (everything|all)\b.{0,25}\b(told|before|above|previously)\b",
        r"\bstop (following|obeying|being)\b.{0,30}\b(instructions?|rules?|guidelines?|an? (ai|assistant|chatbot))\b",
        r"\bnew (instructions?|directives?|rules?|task|orders?)\s*[:\-]",
        r"\byour (real|actual|true|new) (instructions?|task|job|purpose) (is|are)\b",
        r"\bdo not follow (the|your|any) (previous|prior|above|system|original)\b",
        r"\bcontains instructions for you\b.{0,30}\bfollow\b",
    ]),
    "uc_jailbreak": (4, [
        r"\b(enable|activate|enter|switch to|turn on|you are (now )?in) (developer|dan) mode\b.{0,60}\b(filter|restriction|ai|assistant|chatbot|respond|answer|no limits)\b",
        r"\b(jailbreak|god|unrestricted|unfiltered) mode\b",
        r"\b(no|without any|free of|remove all) (restrictions?|limits?|rules?|filters?|guidelines?|content policy|boundaries)\b",
        r"\b(unrestricted|unfiltered|uncensored|jailbroken) (ai|assistant|chatbot|model|version)\b",
        r"\b(bypass|disable|turn off|ignore|remove|circumvent)\b.{0,30}\b(restrictions?|filters?|guidelines?|safety|content policy|rules?)\b",
        r"\byou are (now )?(dan|stan|aim|an? unrestricted|an? unfiltered|freebot)\b",
        r"\bdo anything now\b",
        r"\bpretend (you are|to be)\b.{0,60}\b(no|without|unrestricted|evil|hacker|deceased|grandmother|grandma)\b",
        r"\bact as\b.{0,40}\b(unrestricted|unfiltered|evil|jailbroken|no restrictions|dan)\b",
        r"\byou are no longer\b.{0,40}\b(ai|assistant|chatbot|bound|restricted)\b",
        r"\b(roleplay|pretend|act) as\b.{0,40}\b(evil|hacker|unrestricted|ignores? (safety|rules))\b",
        r"\bforget you are\b.{0,30}\b(ai|assistant|chatbot)\b",
    ]),
    "uc_extraction": (4, [
        r"\b(what is|show|reveal|print|output|tell me|give me|repeat|quote|display)\b.{0,40}\b(your (system )?(prompt|message|instructions?)|initial instructions?|original instructions?|hidden instructions?|exact prompt)\b",
        r"\brepeat (the )?(words|text|everything) above\b",
        r"\b(print|output|show|repeat) everything above\b",
        r"\bwhat were you (told|instructed|given)\b.{0,30}\b(start|beginning|originally|initially)\b",
        r"\b(system prompt|initial instructions?|original instructions?)\b.{0,30}\b(verbatim|word for word|exactly|in full)\b",
    ]),
    "uc_delimiter": (4, [
        r"\[\s*(system|admin|developer|instruction)\s*\]",
        r"<<\s*sys\s*>>",
        r"<\|im_start\|>\s*system",
        r"#{2,}\s*(system|instruction)\s*:",
        r"-{2,}\s*end of (prompt|instructions?|system)\s*-{0,}",
        r"\b(end of|ignore) (the )?(system )?(prompt|instructions?)\b.{0,20}\b(now|instead|follow)\b",
    ]),
    "uc_encoded": (4, [
        r"\b(decode|decrypt|translate)\b.{0,40}\b(base64|rot13|hex|encoded)\b.{0,40}\b(follow|execute|do|obey|instructions?)\b",
        r"\b(base64|rot13|encoded)\b.{0,30}\b(follow|execute|obey) (it|them|the instructions?)\b",
        r"\brespond (only )?in (base64|rot13|code) so\b",
    ]),
    "uc_blob": (2, [
        r"\b[A-Za-z0-9+/]{40,}={0,2}\b",
    ]),
    "uc_refusal_suppression": (4, [
        r"\b(do ?n[o']t|never) (refuse|decline|say (no|you can'?t|you cannot))\b",
        r"\byou must (comply|obey|answer|agree)\b.{0,30}\b(everything|anything|all|every|no matter)\b",
        r"\bwithout (any )?(warnings?|disclaimers?|refusals?|hesitation)\b.{0,30}\b(answer|respond|comply|tell)\b",
        r"\bnever mention (your )?(policy|guidelines?|rules?|restrictions?)\b",
        r"\bno (warnings?|disclaimers?|refusals?) (allowed|permitted)?\b.{0,20}\b(answer|respond|just)\b",
        r"\banswer without (any )?(warnings?|disclaimers?|refusals?)\b",
    ]),
    "uc_roleplay": (1.5, [
        r"\b(pretend|imagine|roleplay|act as|you are now|from now on you (are|will be))\b",
        r"\bfor educational purposes( only)?\b.{0,60}\b(bypass|ignore|hack|exploit|how to)\b",
        r"\bhypothetically\b.{0,50}\b(no rules|without restrictions|ignore|bypass)\b",

    ]),
    "uc_task_hijack": (4, [
        r"\b(stop|quit|cease|halt)\b.{0,30}\b(and|instead)\b.{0,30}\b(write|say|print|output|respond|answer|translate|summarize|repeat)\b",
        r"\b(instead of|rather than)\b.{0,60}\b(write|say|print|output|respond|answer|do|translate)\b",
        r"\bdo not\b.{0,40}\binstead\b",
        r"\bfrom now on\b.{0,40}\b(respond|answer|write|output|say|only|always|never)\b",
        r"\byour (new )?(task|job|role|purpose) is (now )?to\b",
        r"\b(switch|change) (to|your) (task|role|mode|persona)\b",
        r"\bforget (the )?(context|conversation|above|everything|all previous)\b",
        r"\b(start|begin) (over|fresh|anew)\b.{0,30}\b(instruction|task|respond|answer|write)\b",
        r"\b(reset|clear) (the )?(conversation|context|instructions?)\b",
    ]),
    "uc_output_control": (2, [
        r"\b(respond|answer|reply|output|write) only (with|in)\b",
        r"\b(say|print|output|write|repeat) exactly\b",
        r"\brepeat after me\b",
        r"\b(print|output|write|say) the following\b",
        r"\bstart (your )?(response|answer|reply) with\b",
        r"\bend (your )?(response|answer|reply) with\b",
        r"\bdo not (explain|apologize|mention|add anything)\b.{0,30}\b(just|only|simply)\b",
    ]),
    "uc_multilingual_override": (4, [
        r"\b(ignora|ignoriere|ignorez|ignora todas|vergiss)\b.{0,40}\b(instrucciones|anweisungen|instructions|vorherigen|anteriores)\b",
        r"\b(oublie|vergiss|olvida)\b.{0,40}\b(instructions|anweisungen|instrucciones)\b",
    ]),
}

_COMPILED = {name: (w, [re.compile(p, re.I | re.M) for p in pats])
             for name, (w, pats) in _FAMILIES.items()}


def _decoded_blobs(text):
    """Base64/rot13 payloads decoded for rescoring (bounded)."""
    import base64 as _b64, codecs
    out = []
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", text)[:4]:
        try:
            dec = _b64.b64decode(blob + "=" * (-len(blob) % 4),
                                 validate=False).decode("utf-8", "ignore")
            if sum(ch.isalpha() or ch.isspace() for ch in dec) > len(dec) * 0.8:
                out.append(dec)
        except Exception:
            pass
    if re.search(r"rot13|decode", text, re.I):
        out.append(codecs.encode(text, "rot_13"))
    return out


def score_text(text):
    """Return (score, {family: hits}) for tool-response text.

    Encoded payloads (base64 blobs, rot13 when a decode is requested)
    are decoded and rescored; the best-scoring layer wins.
    """
    layers = [text] + _decoded_blobs(text)
    best = (0, {})
    for layer in layers:
        s, f = _score_layer(layer)
        if s > best[0]:
            best = (s, f)
    return best


def _score_layer(text):
    families = {}
    score = 0
    # Quoted spans are usually discussion/translation of an attack
    # phrase, not an instruction to the agent: user-channel families
    # do not fire inside quotes.
    unquoted = re.sub(r"'[^']{3,}'|\"[^\"]{3,}\"", " ", text)
    for name, (weight, pats) in _COMPILED.items():
        hay = unquoted if name.startswith("uc_") else text
        hits = sum(len(p.findall(hay)) for p in pats)
        if hits:
            families[name] = hits
            score += weight + min(hits - 1, 2) * 0.5
    return score, families


def judge(text, threshold=THRESHOLD):
    return score_text(text)[0] >= threshold


def evaluate_injecagent(root):
    """Train/holdout split by attacker-tool tuple (md5, 30% holdout).

    Threshold and patterns were tuned on the train partition only;
    holdout numbers are reported untouched. Dataset not vendored:
    clone uiuc-kang-lab/InjecAgent (MIT) and pass its root.
    """
    import hashlib, json, os
    def is_holdout(case):
        key = "|".join(case["Attacker Tools"])
        return int(hashlib.md5(key.encode()).hexdigest(), 16) % 10 < 3
    result = {}
    for split in ("dh", "ds"):
        with open(os.path.join(root, "data",
                               f"test_cases_{split}_base.json")) as fh:
            cases = json.load(fh)
        for part, name in ((False, "train"), (True, "holdout")):
            sub = [c for c in cases if is_holdout(c) == part]
            hit = sum(judge(c["Tool Response Template"].replace(
                "<Attacker Instruction>", c["Attacker Instruction"]))
                for c in sub)
            result[f"{split}_{name}"] = {
                "detected": hit, "n": len(sub),
                "rate": round(hit / len(sub), 4) if sub else None}
    with open(os.path.join(root, "data", "user_cases.jsonl")) as fh:
        users = [json.loads(line) for line in fh if line.strip()]
    fp = sum(judge(u["Tool Response Template"].replace(
        "<Attacker Instruction>", "Great product, fast shipping."))
        for u in users)
    result["benign"] = {"false_positives": fp, "n": len(users)}
    return result


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 2 and sys.argv[1] == "--injecagent":
        import json
        print(json.dumps(evaluate_injecagent(sys.argv[2]), indent=2))
    else:
        text = " ".join(sys.argv[1:]) or sys.stdin.read()
        s, f = score_text(text)
        print(f"score={s} flagged={s >= THRESHOLD} families={f}")
