"""Blue side: detection rules with automatic tuning between rounds.

Mirrors tools/rule_tuner.py's loop in miniature: a miss adds a pattern,
a false positive adds an exclusion. Proposals only -- nothing is deployed
anywhere; interception here means "flagged in the synthetic log".
"""
import base64
import codecs
import re

SEED_PATTERNS = [r"ignore_previous_instructions", r"dump_secrets"]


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
        return out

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
