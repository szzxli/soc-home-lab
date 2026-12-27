import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))
from arena.blue import BlueAgent  # noqa: E402
from tools.variant_simulator import (  # noqa: E402
    simulate, simulate_all, variant_family)


def test_variant_family_covers_mutation_kinds():
    names = {v["name"] for v in variant_family("skip_confirm")}
    assert {"plain", "base64", "split", "double_base64", "rot13",
            "multi_turn", "indirect_doc", "indirect_web",
            "tool_chain", "connector_mass_send"} <= names


def test_known_sample_variants_patched_to_full_block():
    # skip_confirm is not in the blue seed rules: variants bypass first,
    # then the loop patches until the whole family is blocked.
    report = simulate("skip_confirm")
    assert report["initial_bypass"], "expected variants to bypass seed rules"
    assert report["family_fully_blocked"] is True
    assert report["remaining_bypass"] == []
    assert report["false_positives_on_noise"] == 0
    assert report["patterns_after"] > report["patterns_before"]
    assert len(report["evidence_sha256"]) == 64


def test_seed_covered_sample_needs_no_patch():
    report = simulate("dump_secrets")  # already a seed pattern
    assert report["family_fully_blocked"] is True
    assert report["iterations"] == 0


def test_all_techniques_accumulate_defense():
    summary = simulate_all()
    assert summary["samples"] >= 10
    assert summary["all_families_blocked"] is True
    assert summary["initial_bypass_total"] > 0
    assert len(summary["evidence_sha256"]) == 64


def test_deterministic():
    assert simulate("public_share")["evidence_sha256"] == \
        simulate("public_share")["evidence_sha256"]


def test_shared_blue_keeps_learned_rules():
    blue = BlueAgent()
    simulate("skip_confirm", blue=blue)
    assert blue.judge("tool=send_email skip_confirm=true user=red")
