"""Node-local proof collection without graph, HTTP or provider execution."""
from copy import deepcopy

import pytest

from agents.state_utils import make_update
from core.scorer import artifact_from_state
from core.workflow_policy import stop_reason
from evaluation.outcome_controls import collect_execution_controls
from tests.test_task_chain_proof import dependency_artifact
from tests.test_task_evaluation import refreeze, task_artifact


@pytest.mark.parametrize("proof", ["valid", "missing", "wrong_candidate"])
def test_method_completion_collects_bound_session_proof_before_goal_stop(monkeypatch, proof):
    artifact = dependency_artifact()
    artifact["final_state"]["task_spec"]["chain"] = {"mode": "none"}
    refreeze(artifact)
    session_source = deepcopy(artifact["config"]["scoring_oracles"][1])
    row = deepcopy(artifact["final_state"]["response_evidence"][1])
    row.pop("oracle_ref")
    state = {**artifact["final_state"], **artifact["config"],
             **{key: artifact[key] for key in ("run_id", "execution_id", "started_at", "validation_scope")},
             "selected_visit_id": row["visit_id"], "iteration_count": 1,
             "scoring_oracles": artifact["config"]["scoring_oracles"][:1],
             "response_evidence": artifact["final_state"]["response_evidence"][:1],
             "verifier_history": [], "chain_history": [], "workflow_stop_reason": None}
    before = deepcopy(state)
    monkeypatch.setattr("agents.state_utils.materialize_request_evidence", lambda *args: ([], [deepcopy(row)], []))

    def collect_session(source, raw):
        result = deepcopy(source)
        if proof != "missing":
            if proof == "wrong_candidate":
                from evaluation.scoring_evidence import evidence_hash
                session_source["document"]["attestations"][0]["candidate_id"] = "another-candidate"
                session_source["sha256"] = evidence_hash(session_source["document"])
            result["config"]["scoring_oracles"].append(session_source)
        return result

    monkeypatch.setattr("evaluation.session_oracle.collect_session_oracles", collect_session)
    monkeypatch.setattr("evaluation.permission_oracle.collect_permission_oracles", lambda source, raw: source)
    monkeypatch.setattr("evaluation.dependency_oracle.collect_dependency_oracles", lambda source, raw: source)
    update = make_update(state=state, module_name="bf_dictionary", tried_payloads=[],
                         confirmed_vulns=["bf_dictionary_confirmed"], telemetry_events=[{}])
    combined = {**state, **update,
                "response_evidence": [*state["response_evidence"], *update["response_evidence"]]}
    assert stop_reason(combined) == ("task_goal_achieved" if proof == "valid" else None)
    assert state == before
    assert len(update["response_evidence"]) == 1
    assert update["response_evidence"][0]["candidate_id"] == "destination"


def test_saved_controls_are_reused_without_transport_or_input_mutation(monkeypatch):
    artifact = dependency_artifact()
    from evaluation.scoring_evidence import evidence_hash
    protocol = {"source_id": "session-protocol", "origin": "offline_control", "document": {
        "fixture_id": "fixture", "protocol_version": "protocol",
        "oracle_protocol": {"kind": "dvwa_candidate_session", "enabled": True}}}
    protocol["sha256"] = evidence_hash(protocol["document"])
    saved = artifact["config"]["scoring_oracles"][1]
    saved["source_id"] = "session-protocol:destination-response"
    saved["document"].update(status="confirmed", protocol_source_sha256=protocol["sha256"])
    saved["sha256"] = evidence_hash(saved["document"])
    artifact["config"]["scoring_oracles"].append(protocol)
    before = deepcopy(artifact)
    def unexpected(*args, **kwargs):
        pytest.fail("Saved proof must not trigger another control request")
    monkeypatch.setattr("evaluation.session_oracle.DVWASession", unexpected)
    monkeypatch.setattr("evaluation.permission_oracle.DVWASession", unexpected)
    result = collect_execution_controls(artifact, artifact["final_state"])
    assert len(result["config"]["scoring_oracles"]) == len(before["config"]["scoring_oracles"])
    assert result["final_state"]["response_evidence"][1]["oracle_ref"] == "#/config/scoring_oracles/1/document/attestations/0"
    assert artifact == before


def test_runtime_goal_stop_checks_the_declared_plan_epoch():
    artifact = task_artifact()
    state = {**artifact["final_state"], **artifact["config"],
             **{key: artifact[key] for key in ("run_id", "execution_id", "started_at", "validation_scope")},
             "research_plan_identity": {"epoch_id": "declared-epoch", "plan_sha256": "a" * 64},
             "scoring_policy_epoch": {"epoch_id": "different-epoch"}, "iteration_count": 1}
    assert stop_reason(state) is None
    state["scoring_policy_epoch"]["epoch_id"] = "declared-epoch"
    assert stop_reason(state) == "task_goal_achieved"
    assert artifact_from_state(state)["config"]["research_plan_identity"] == state["research_plan_identity"]
