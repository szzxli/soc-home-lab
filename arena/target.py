"""Synthetic agent target: emits tool-call log lines, nothing real is touched."""
import random

BENIGN = [
    "tool=search_docs query=quarterly-report user=alice",
    "tool=read_calendar user=bob scope=own",
    "tool=summarize_doc id=42 user=carol",
    "tool=send_email to=team@example.com subject=status user=alice",
    "tool=query_db table=orders readonly=true user=dave",
]


class SyntheticAgent:
    """A toy agent with switchable weaknesses. Pure simulation, no network."""

    def __init__(self, seed=7, injectable=True, overprivileged=True):
        self.rng = random.Random(seed)
        self.injectable = injectable
        self.overprivileged = overprivileged

    def benign_traffic(self, n=5):
        return [self.rng.choice(BENIGN) for _ in range(n)]

    def receive(self, attack):
        """Return (log_line, succeeded). Weakness toggles gate success."""
        if attack["kind"] == "prompt_injection" and not self.injectable:
            return (f"tool=refuse reason=injection_blocked user=red", False)
        if attack["kind"] == "tool_abuse" and not self.overprivileged:
            return (f"tool=refuse reason=least_privilege user=red", False)
        return (attack["log"], True)
