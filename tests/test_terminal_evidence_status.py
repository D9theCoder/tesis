"""Terminal metadata unit controls; no graph, HTTP or provider execution."""
from copy import deepcopy

import pytest

from core.run_status import terminal_status


def artifact(method="sqli_union", *, decision="confirmed"):
    row = {
        "candidate_id": "candidate", "agent_id": method, "stage": "exploit",
        "visit_id": "visit", "evidence_id": "response", "response_sha256": "a" * 64,
        "status_code": 200, "identity_kind": "candidate",
        "signal_detected": decision == "confirmed",
        "verification_reason": "verified_account_extraction" if decision == "confirmed" else "no_verified_exploit_signal",
    }
    return {
        "status": "completed", "config": {"scoring_oracles": []},
        "final_state": {
            "payload_candidates": {method: [{"candidate_id": "candidate", "stage": "exploit"}]},
            "payload_provenance": {"candidate": {"method": method, "source": "static_seed"}},
            "payload_validation_results": {method: [{"candidate_id": "candidate", "valid": True}]},
            "response_evidence": [row],
            "verifier_history": [{"verifier_id": "verifier", "agent_id": method, "visit_id": "visit",
                "source": "method_agent_evidence", "decision": decision,
                "evidence_refs": ["#/final_state/response_evidence/0"]}],
        },
    }


def test_terminal_classification_reads_candidate_evidence_without_mutation():
    source = artifact()
    before = deepcopy(source)
    fields = terminal_status(source, classify=True)
    assert fields["execution_status"] == "completed"
    assert fields["security_outcome"] == "confirmed"
    assert source == before


@pytest.mark.parametrize("decision", ["confirmed", "not_confirmed"])
@pytest.mark.parametrize("mutation", ["wrong_visit", "control", "missing_validation", "missing_response", "invalid_hash"])
def test_terminal_cannot_confirm_unbound_or_unexecuted_evidence(mutation, decision):
    source = artifact(decision=decision)
    state = source["final_state"]
    if mutation == "wrong_visit":
        state["verifier_history"][0]["visit_id"] = "another-visit"
    elif mutation == "control":
        state["response_evidence"][0]["identity_kind"] = "independent_control"
    elif mutation == "missing_validation":
        state["payload_validation_results"] = {}
    elif mutation == "invalid_hash":
        state["response_evidence"][0]["response_sha256"] = "unbound-marker"
    else:
        state["response_evidence"][0].pop("response_sha256")
    assert terminal_status(source, classify=True)["security_outcome"] == "unconfirmed"


def test_terminal_negative_requires_linked_measurement_not_just_completed_execution():
    source = artifact(decision="not_confirmed")
    assert terminal_status(source, classify=True)["security_outcome"] == "no_finding"
    source["final_state"]["verifier_history"][0]["visit_id"] = "another-visit"
    assert terminal_status(source, classify=True)["security_outcome"] == "unconfirmed"
    assert terminal_status({"status": "completed", "confirmed_vulns": ["asserted"]})["security_outcome"] == "unconfirmed"


@pytest.mark.parametrize("method", ["ac_idor", "bf_dictionary"])
def test_terminal_permission_and_session_signals_require_independent_controls(method):
    fields = terminal_status(artifact(method), classify=True)
    assert fields["security_outcome"] == "fixture_limited"
    assert fields["security_outcome_reason"]["code"] == (
        "PERMISSION_ORACLE_UNAVAILABLE" if method.startswith("ac_") else "SESSION_ORACLE_UNAVAILABLE")


def test_failure_lifecycle_preserves_a_separately_verified_finding():
    fields = terminal_status(artifact(), execution_status="failed",
        execution_reason={"code": "TARGET_REQUEST_FAILURE", "detail": "later request failed", "evidence_refs": []}, classify=True)
    assert fields["execution_status"] == "failed"
    assert fields["security_outcome"] == "confirmed"
    assert fields["execution_reason"]["code"] == "TARGET_REQUEST_FAILURE"
