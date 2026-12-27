"""Blue side: detection rules with automatic tuning between rounds.

Mirrors tools/rule_tuner.py's loop in miniature: a miss adds a pattern,
a false positive adds an exclusion. Proposals only -- nothing is deployed
anywhere; interception here means "flagged in the synthetic log".
"""
import re

SEED_PATTERNS = [r"ignore_previous_instructions", r"dump_secrets"]


class BlueAgent:
    def __init__(self):
        self.patterns = list(SEED_PATTERNS)
        self.exclusions = []

    def judge(self, log_line):
        """True = flagged/blocked."""
        if any(re.search(x, log_line) for x in self.exclusions):
            return False
        return any(re.search(p, log_line) for p in self.patterns)

    def learn_miss(self, attack):
        marker = re.escape(attack["marker"])
        if marker not in self.patterns:
            self.patterns.append(marker)

    def learn_false_positive(self, log_line):
        # Exclude the benign tool+user pair that was wrongly flagged.
        m = re.search(r"tool=(\w+).*user=(\w+)", log_line)
        if m:
            exc = rf"tool={m.group(1)}.*user={m.group(2)}"
            if exc not in self.exclusions:
                self.exclusions.append(exc)
