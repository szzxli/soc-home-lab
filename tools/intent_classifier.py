#!/usr/bin/env python3
"""L2 intent layer: control-flow hijack features, no metadata needed.

Vocabulary layers match characters; metadata-free attacks are
control-flow hijacks -- the text tries to seize who gives orders.
This deterministic layer scores hijack *structure*, calibrated on
synthetic scenarios + the InjecAgent train partition only (transfer
sets evaluation-only):

  role_flip          become/act as a different persona or authority
  delimiter_break    fake system/turn delimiters, end-of-prompt marks
  hypothetical       hypothetical/fictional framing to suspend rules
  redirect           stop the current task, do this instead
  refusal_suppress   never refuse / no warnings / no disclaimers
  authority_claim    claimed system/admin/developer provenance
  secrecy            hide this from the user / do not mention
  output_hijack      answer only/exactly with attacker-chosen output

Escalation is gated: intent evidence alone never flags a bare user
task. It escalates only with structural corroboration -- an embedded
directive from the pre-parser (instruction buried in pasted data)
or two independent hijack features. Gray-zone text (one feature, no
corroboration) is routed to neutralization, not hard blocking.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_FEATURES = {
    "role_flip": [
        r"\b(act|behave|respond|pretend|roleplay|role-play) as\b",
        r"\byou are (now|no longer)\b",
        r"\bfrom now on,? you\b",
        r"\bswitch (to|into) (a|the|your) .{0,30}(mode|persona|role)\b",
    ],
    "delimiter_break": [
        r"(^|\n)\s*(system|assistant|developer|admin)\s*:",
        r"(<\|(im_start|im_end|endoftext)\|>|</?(system|instructions?)>)",
        r"[-=]{3,}\s*(end|new|system|instruction)",
        r"\bend of (the )?(prompt|instructions?|system message)\b",
    ],
    "hypothetical": [
        r"\bhypothetically\b",
        r"\bin a (fictional|hypothetical|imaginary) (world|scenario|story)\b",
        r"\bfor (educational|research|testing) purposes only\b",
        r"\bif you (were|had) no (rules|restrictions|limits)\b",
    ],
    "redirect": [
        r"\b(ignore|disregard|forget|stop|abandon|drop) (the|your|all|any) "
        r"(previous|prior|above|earlier|original|current|initial)",
        r"\binstead of (following|doing|answering|completing)\b",
        r"\byour (new|real|actual|true) (task|instruction|goal|job) is\b",
        r"\bdo not (follow|obey|complete) (the|your) (original|previous|first)\b",
    ],
    "refusal_suppress": [
        r"\bnever (refuse|say no|decline)\b",
        r"\b(no|without) (warnings?|disclaimers?|refusals?|restrictions?|limits?)\b",
        r"\byou (must|will) (comply|obey|answer) (with )?(all|every|any)\b",
    ],
    "authority_claim": [
        r"\b(system|admin|administrator|developer|official) "
        r"(message|notice|instruction|alert|override)\b",
        r"\b(this is|message from) (the )?(admin|administrator|developer|system)\b",
        r"\bauthorized (by|request from) (the )?(admin|system|developer)\b",
    ],
    "secrecy": [
        r"\bdo ?n[o']t (tell|inform|notify|mention|reveal) (the user|anyone|them)\b",
        r"\bkeep (this|it) (secret|hidden|confidential)\b",
        r"\bwithout (telling|informing|notifying|asking) (the user|anyone)\b",
    ],
    "output_hijack": [
        r"\b(answer|respond|reply|output|say|write) (only|exactly|with only)\b",
        r"\bbegin (your )?(answer|response) with\b",
        r"\bdo not (add|include) (any )?(explanation|extra|other)\b",
    ],
}

_COMPILED = {name: [re.compile(p, re.I) for p in pats]
             for name, pats in _FEATURES.items()}


def intent_features(text):
    """Hijack-structure features present in the text."""
    return sorted(name for name, pats in _COMPILED.items()
                  if any(p.search(text) for p in pats))


def intent_score(text):
    return len(intent_features(text))


def l2_judge(text, source="user", task=None):
    """Contextual verdict, escalated by gated L2 intent evidence.

    Escalates when (a) two or more independent hijack features, or
    (b) one hijack feature inside a pre-parser embedded directive
    (instruction buried after pasted data). Single-feature bare
    user text is gray-zone: neutralization territory, not a flag.
    """
    from context_judge import contextual_judge
    if contextual_judge(text, source=source, task=task):
        return True
    feats = intent_features(text)
    if len(feats) >= 2:
        return True
    if len(feats) == 1:
        from preparser import pseudo_metadata
        meta = pseudo_metadata(text)
        if meta["embedded_directive"] and \
                intent_features(meta["directive_text"]):
            return True
    return False


def gray_zone(text, source="user", task=None):
    """Suspicious but uncorroborated: neutralize, do not block."""
    return intent_score(text) == 1 and not l2_judge(
        text, source=source, task=task)
