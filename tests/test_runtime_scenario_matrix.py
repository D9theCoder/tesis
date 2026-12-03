"""Hybrid payload smoke coverage, one method per surface.

Selection, payload queueing and validation are covered by the focused unit
tests and the full offline method E2E matrix. This file keeps only the hybrid
payload path dispatchable per surface through the real runtime graph.
"""

import pytest

from tests.test_method_agents_e2e import run_control

CASES = ("sqli_union", "ac_vertical_escalation", "bf_dictionary")


@pytest.mark.parametrize("method", CASES)
def test_hybrid_payload_coordinate_dispatches(monkeypatch, method):
    """Each surface reaches its method with a generated hybrid candidate."""
    artifact, fixture = run_control(
        monkeypatch, method, "low", "positive",
        condition="akg_guided_hybrid", payload_mode="hybrid",
    )

    assert artifact["config"]["payload_mode"] == "hybrid"
    assert fixture.payload_generations >= 1
    assert f"{method}_confirmed" in artifact["confirmed_vulns"]
