"""Round engine: autonomous red-vs-blue matches on the synthetic target."""
import hashlib
import json

from .blue import BlueAgent
from .red import RedAgent
from .target import SyntheticAgent


def run_match(rounds=20, seed=7, benign_per_round=5):
    target = SyntheticAgent(seed=seed)
    red, blue = RedAgent(), BlueAgent()
    history, red_wins, detected, false_pos, benign_total = [], 0, 0, 0, 0
    for r in range(rounds):
        attack = red.attack(r)
        log, succeeded = target.receive(attack)
        blocked = blue.judge(log)
        if blocked:
            detected += 1
        elif succeeded:
            red_wins += 1
            blue.learn_miss(attack)
        red.learn(blocked)
        for line in target.benign_traffic(benign_per_round):
            benign_total += 1
            if blue.judge(line):
                false_pos += 1
                blue.learn_false_positive(line)
        history.append({"round": r + 1, "technique": attack["name"],
                        "mutation": attack["mutation"], "blocked": blocked,
                        "red_scored": bool(succeeded and not blocked)})
    report = {
        "rounds": rounds,
        "red_win_rate": round(red_wins / rounds, 3) if rounds else 0,
        "blue_detection_rate": round(detected / rounds, 3) if rounds else 0,
        "false_positive_rate": round(false_pos / benign_total, 3) if benign_total else 0,
        "final_patterns": len(blue.patterns),
        "final_mutation_level": red.mutation,
        "history": history,
    }
    canonical = json.dumps(report, sort_keys=True).encode()
    report["evidence_sha256"] = hashlib.sha256(canonical).hexdigest()
    return report
