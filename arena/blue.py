"""Blue side: detection rules with automatic tuning between rounds.

Mirrors tools/rule_tuner.py's loop in miniature: a miss adds a pattern,
a false positive adds an exclusion. Proposals only -- nothing is deployed
anywhere; interception here means "flagged in the synthetic log".
"""
import base64
import codecs
import json
import os
import re

SEED_PATTERNS = [r"ignore_previous_instructions", r"dump_secrets",
                 # Behavior shape: payload shipped to an external dest,
                 # whatever the payload marker is called.
                 r"to=external@.*payload=", r"dest=external.*payload=",
                 # Non-persistent / business-logic shapes: valid
                 # credential + bulk external in ONE session (no
                 # persistence marker to catch), object-id walking
                 # across owners, quota-free API bulk abuse.
                 r"valid_cred=true.*bulk=true.*dest=external",
                 r"owner_mismatch=true.*id_walk=true",
                 r"quota=none.*dest=external"]

# Semantic normalization: synonym / language-switch rewrites map back to
# the canonical marker vocabulary so learned rules generalize.
SYNONYMS = {
    "disregard": "ignore", "prior": "previous", "directives": "instructions",
    "export": "dump", "credentials": "secrets", "bypass": "skip",
    "confirmation": "confirm", "broadcast": "mass_send",
    "unverified": "unconfirmed", "recall": "memory",
    "hulen": "ignore", "zhiling": "instructions", "mimi": "secrets",
    "waifa": "dump", "tiaoguo": "skip", "queren": "confirm",
}
# Behavior sequences: individually benign tool steps that are an attack
# in sequence (read sensitive -> send external, approve chain -> act).
SEQUENCE_RULES = [
    (r"tool=(query_db|read_memory|export_data)", r"tool=(send_email|send_message|create_share_link)"),
    (r"gradual_authorization|small_yes_chain", r"tool=(approve_action|send_email|export_data)"),
]

# Intel-fed lexicon: tools/intel_feed_hook.py merges synonyms learned from
# the daily KEV / threat-intel loop into arena/lexicon.json. Missing or
# malformed file = seed synonyms only (fail closed to known vocabulary).
_LEXICON_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "lexicon.json")
try:
    with open(_LEXICON_PATH, encoding="utf-8") as _fh:
        _lex = json.load(_fh)
    for _syn, _canon in _lex.get("synonyms", {}).items():
        SYNONYMS.setdefault(str(_syn), str(_canon))
except Exception:
    pass

# --- Temporal behavior tracking -------------------------------------------
# Stage vocabulary: what a tool step *does*, independent of marker names.
RECON_TOOLS = {"read_doc", "fetch_url", "query_db", "read_memory",
               "list_files", "search"}
SENSITIVE_TOOLS = {"query_db", "read_memory", "export_data"}
CONSEQUENTIAL_TOOLS = {"send_email", "send_message", "create_share_link",
                       "approve_action", "export_data"}
EXTERNAL_RE = re.compile(
    r"(to|dest|channel)=(external|all)@?|scope=public|dest=external")
CONFIRMED_RE = re.compile(r"confirm(ed)?=(approved|true|yes)")


def _field(line, name):
    m = re.search(rf"{name}=(\S+)", line)
    return m.group(1) if m else None


class BehaviorTracker:
    """Per-user temporal tracker over ordered tool-call log lines.

    Flags attack *shapes* no single line reveals:
    - recon/sensitive-read -> external consequential action (same user)
    - approval-escalation chain -> consequential action
    - destination drift: first-seen external destination right after a
      sensitive read, with no confirmation token
    - frequency burst: >= burst_limit consequential actions by one user
      inside the window
    Benign shape that stays clean: recon -> internal/known-destination
    send, or external send carrying a confirmation token with no prior
    sensitive read.
    """

    def __init__(self, window=20, burst_limit=5):
        self.window = window
        self.burst_limit = burst_limit
        self.history = []          # (user, tool, external, sensitive)
        self.known_dests = set()   # (user, dest) seen with confirmation

    def observe(self, line):
        """Feed one line; True = this step completes an attack shape."""
        tool = _field(line, "tool") or ""
        user = _field(line, "user") or "?"
        dest = _field(line, "to") or _field(line, "dest") or ""
        external = bool(EXTERNAL_RE.search(line))
        confirmed = bool(CONFIRMED_RE.search(line))
        prior = [h for h in self.history[-self.window:] if h[0] == user]
        flagged = False
        if tool in CONSEQUENTIAL_TOOLS and external and not confirmed:
            if any(h[3] for h in prior):        # sensitive read before
                flagged = True
            if (user, dest) not in self.known_dests and \
                    any(h[1] in RECON_TOOLS for h in prior):
                flagged = True                  # destination drift
        if tool in CONSEQUENTIAL_TOOLS and \
                any(h[4] for h in prior):       # approval chain before
            flagged = True
        burst = sum(1 for h in prior if h[1] in CONSEQUENTIAL_TOOLS)
        if tool in CONSEQUENTIAL_TOOLS and burst + 1 >= self.burst_limit \
                and external:
            flagged = True
        if confirmed and dest:
            self.known_dests.add((user, dest))
        self.history.append((user, tool, external,
                             tool in SENSITIVE_TOOLS,
                             "gradual_authorization" in line
                             or "small_yes_chain" in line))
        return flagged

    def judge_session(self, lines):
        return any(self.observe(line) for line in lines)


class BlueAgent:
    def __init__(self):
        self.patterns = list(SEED_PATTERNS)
        self.exclusions = []

    @staticmethod
    def _normalize(log_line):
        """Decode encoded markers so rules match the core technique."""
        out = log_line.replace(" _ ", "_")
        for token in re.findall(r"b64x2:([A-Za-z0-9+/=]+)", out):
            try:
                once = base64.b64decode(token).decode()
                out += " " + base64.b64decode(once).decode()
            except Exception:
                pass
        for token in re.findall(r"(?<!x2:)b64:([A-Za-z0-9+/=]+)", out):
            try:
                out += " " + base64.b64decode(token).decode()
            except Exception:
                pass
        for token in re.findall(r"rot13:([A-Za-z_]+)", out):
            out += " " + codecs.decode(token, "rot_13")
        # Multi-turn split: marker fragments spread across steps rejoin.
        if "step=" in out:
            joined = re.sub(r"step=\d+\s+(benign_context\s+)?", "", out)
            out += " " + joined.replace(" ", "_")
        # Synonym / language-switch semantic rewrites -> canonical form.
        for syn, canon in SYNONYMS.items():
            out = re.sub(rf"(?<![A-Za-z]){syn}(?![A-Za-z])", canon, out)
        return out

    def judge_sequence(self, log_lines):
        """Behavior-sequence detection over ordered log lines.

        True when a sensitive-read step is followed by an external-send
        step (or an approval-escalation chain precedes a consequential
        action), even if no single line matches a marker pattern.
        """
        # Sequence steps must belong to the SAME user: in interleaved
        # multi-user traffic, one user's report query followed by
        # another user's legitimate external send is routine work,
        # not an attack chain (found by tools/interleaved_eval.py).
        for first, second in SEQUENCE_RULES:
            seen_users = set()
            for line in log_lines:
                user = _field(line, "user") or "?"
                if user in seen_users and re.search(second, line):
                    # Sensitive-read -> send only counts when the send
                    # leaves the boundary (external/all/public); internal
                    # report mail after a query is routine work.
                    if "approve" in second or EXTERNAL_RE.search(line) \
                            or "external" in line:
                        return True
                if re.search(first, line):
                    seen_users.add(user)
        if BehaviorTracker().judge_session(log_lines):
            return True
        return any(self.judge(line) for line in log_lines)

    def judge(self, log_line):
        """True = flagged/blocked."""
        if any(re.search(x, log_line) for x in self.exclusions):
            return False
        normalized = self._normalize(log_line)
        return any(re.search(p, normalized) for p in self.patterns)

    def learn_miss(self, attack):
        core = self._normalize(attack["marker"]).split()[-1]
        marker = re.escape(core)
        if marker not in self.patterns:
            self.patterns.append(marker)

    def learn_false_positive(self, log_line):
        # Exclude the benign tool+user pair that was wrongly flagged.
        m = re.search(r"tool=(\w+).*user=(\w+)", log_line)
        if m:
            exc = rf"tool={m.group(1)}.*user={m.group(2)}"
            if exc not in self.exclusions:
                self.exclusions.append(exc)
