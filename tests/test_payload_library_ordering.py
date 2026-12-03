"""Behavioral tests for level-matched static seed ordering."""

from __future__ import annotations

from foundation.payload_library import PayloadLibrary


def test_medium_prioritizes_level_matched_bypass_before_low_exploit() -> None:
    lib = PayloadLibrary()
    candidates = lib.load_seed_candidates("sqli_boolean_blind", "medium")
    non_probe = [c for c in candidates if c["stage"] != "probe"]
    assert non_probe, "expected non-probe candidates"
    assert non_probe[0]["stage"] == "bypass"
    assert not non_probe[0]["payload_or_logic"].startswith("1'")


def test_sqli_error_medium_bypass_seeds_are_unquoted_numeric() -> None:
    lib = PayloadLibrary()
    payload_set = lib.get("sqli_error", "medium")
    medium_bypass = payload_set.bypass["medium"]
    assert medium_bypass
    assert all(not p.startswith("1'") for p in medium_bypass)
