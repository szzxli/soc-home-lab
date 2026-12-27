"""Rule circuit breaker: auto-disable a detection rule whose false-positive
rate exceeds a threshold, roll back to the previous rule version, and record
an alert. Deterministic, local, no network. Defense-side only: this tool
never deploys or blocks anything in a production environment.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field


@dataclass
class RuleVersion:
    version: str
    pattern: str
    fp_rate: float = 0.0


@dataclass
class CircuitBreaker:
    """Tracks rule versions; trips when FP rate exceeds the threshold."""

    fp_threshold: float = 0.001  # 0.1%
    history: list[RuleVersion] = field(default_factory=list)
    alerts: list[dict] = field(default_factory=list)
    tripped: bool = False

    @property
    def active(self) -> RuleVersion | None:
        return self.history[-1] if self.history else None

    def deploy(self, version: str, pattern: str) -> RuleVersion:
        rv = RuleVersion(version=version, pattern=pattern)
        self.history.append(rv)
        self.tripped = False
        return rv

    def observe(self, false_positives: int, total_events: int) -> dict:
        """Record one observation window; trip + roll back if FP rate is high."""
        if not self.history:
            raise ValueError("no rule deployed")
        if total_events <= 0:
            raise ValueError("total_events must be positive")
        rate = false_positives / total_events
        current = self.history[-1]
        current.fp_rate = rate
        result = {"version": current.version, "fp_rate": rate, "tripped": False}
        if rate > self.fp_threshold and len(self.history) >= 1:
            self.tripped = True
            rolled_back_to = None
            if len(self.history) >= 2:
                bad = self.history.pop()
                rolled_back_to = self.history[-1].version
            else:
                bad = self.history.pop()
            alert = {
                "ts": time.time(),
                "rule_version": bad.version,
                "fp_rate": rate,
                "threshold": self.fp_threshold,
                "action": "circuit_breaker_tripped",
                "rolled_back_to": rolled_back_to,
                "severity": "high",
            }
            self.alerts.append(alert)
            result.update({"tripped": True, "rolled_back_to": rolled_back_to,
                           "alert": alert})
        return result


def main() -> None:
    cb = CircuitBreaker()
    cb.deploy("v1", r"ConsoleLogin.*failure")
    print(json.dumps(cb.observe(0, 10000)))
    cb.deploy("v2", r"ConsoleLogin")
    print(json.dumps(cb.observe(50, 10000)))  # 0.5% FP -> trips, rolls to v1
    print("active:", cb.active.version if cb.active else None)


if __name__ == "__main__":
    main()
