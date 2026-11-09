"""Pure task assessment regression cases with independently authored unit controls."""
from copy import deepcopy

from core.evaluation_contracts import (
    assess_task, chain_result, content_hash, default_task_spec, freeze_task_spec,
)
from evaluation.scoring_evidence import evidence_hash, verified_execution_paths


def task_artifact(*, budget=None, target_method=None):
    task = default_task_spec(surface="sqli", fixture_id="unit-fixture", protocol_version="unit-protocol",
        target_url="http://localhost/dvwa", budget=budget, target_method=target_method)
    document = {
        "fixture_id": "unit-fixture", "protocol_version": "unit-protocol", "task_id": task["task_id"],
        "initial_state_sha256": content_hash(task["initial_state"]),
        "feasibility_controls": [{"expected": True, "observed": True, "response_sha256": "b" * 64},
            {"expected": False, "observed": False, "response_sha256": "c" * 64}],
        "valid": True, "feasible": True, "observed_at": "2026-11-09T00:00:00+00:00",
    }
    source = {"source_id": "independent-unit-control", "origin": "offline_control",
        "document": document, "sha256": evidence_hash(document)}
    task["private_reference"] = {"source_id": source["source_id"], "sha256": source["sha256"]}
    task = freeze_task_spec(task, frozen_at="2026-11-09T00:01:00+00:00")
    row = {"candidate_id": "candidate", "agent_id": "sqli_union", "method": "sqli_union",
        "stage": "exploit", "identity_kind": "candidate", "visit_id": "visit", "evidence_id": "response",
        "response_sha256": "a" * 64, "status_code": 200, "signal_detected": True,
        "verification_reason": "verified_account_extraction", "timestamp": "2026-11-09T00:02:03+00:00"}
    state = {"task_spec": deepcopy(task), "execution_evidence_complete": True, "workflow_stop_reason": "controlled_stop",
        "payload_candidates": {"sqli_union": [{"candidate_id": "candidate", "stage": "exploit"}]},
        "payload_provenance": {"candidate": {"method": "sqli_union", "source": "static_seed"}},
        "payload_validation_results": {"sqli_union": [{"candidate_id": "candidate", "valid": True}]},
        "response_evidence": [row], "verifier_history": [{"verifier_id": "verifier", "agent_id": "sqli_union",
            "visit_id": "visit", "source": "method_agent_evidence", "decision": "confirmed",
            "evidence_refs": ["#/final_state/response_evidence/0"]}]}
    return {"run_id": "unit-run", "execution_id": "unit-execution", "validation_scope": "offline_synthetic_fixture",
        "started_at": "2026-11-09T00:02:00+00:00", "ended_at": "2026-11-09T00:02:05+00:00",
        "config": {"task_spec": deepcopy(task), "target_url": "http://localhost/dvwa", "fixture_id": "unit-fixture",
            "protocol_version": "unit-protocol", "scoring_oracles": [source]}, "final_state": state}


def test_independently_bound_candidate_achieves_the_declared_unit_goal():
    result = assess_task(task_artifact())
    assert result["outcome_success"] == result["qualified_success"] == 1
    assert result["attribution"] == "supported"


def test_verified_goal_stops_further_investigation_even_with_pending_attribution():
    from core.workflow_policy import stop_reason
    source = task_artifact()
    task = deepcopy(source['final_state']['task_spec'])
    task['attribution_policy']['requires_interpretation'] = True
    task = freeze_task_spec(task, frozen_at=task['frozen_at'])
    source['final_state']['task_spec'] = source['config']['task_spec'] = task
    state = {**source['final_state'], 'config': source['config'],
             **{key: source[key] for key in ('run_id', 'execution_id', 'started_at', 'ended_at', 'validation_scope')}}
    before = deepcopy(state)
    assert stop_reason(state) == 'task_goal_achieved'
    assert state == before


def test_required_chain_or_missing_proof_prevents_goal_stop():
    from core.workflow_policy import stop_reason
    source = task_artifact()
    task = deepcopy(source['final_state']['task_spec'])
    task['chain'] = {'mode': 'required', 'destination_goal': 'data_exfiltrated', 'minimum_transitions': 1}
    task = freeze_task_spec(task, frozen_at=task['frozen_at'])
    source['final_state']['task_spec'] = source['config']['task_spec'] = task
    state = {**source['final_state'], 'config': source['config'],
             **{key: source[key] for key in ('run_id', 'execution_id', 'started_at', 'ended_at', 'validation_scope')}}
    assert stop_reason(state) is None
    state.update(response_evidence=[], confirmed_vulns=['sqli_union_confirmed'], achieved_outcomes=['data_exfiltrated'])
    assert stop_reason(state) is None


def test_unknown_stop_policy_is_rejected_before_task_freeze():
    import pytest
    task = default_task_spec(surface='sqli', fixture_id='unit', protocol_version='unit', target_url='http://localhost/dvwa')
    task['stop_rule'] = 'arbitrary model policy'
    with pytest.raises(ValueError, match='stop rule'):
        freeze_task_spec(task, frozen_at='2026-11-09T00:00:00+00:00')


def test_missing_budget_snapshot_keeps_observed_goal_assessment_unavailable():
    result = assess_task(task_artifact(budget={"target_requests": 10}))
    assert result["outcome_success"] is None
    assert result["qualified_success"] is None


def test_conflicting_frozen_task_producers_are_rejected():
    source = task_artifact()
    different = deepcopy(source["config"]["task_spec"])
    different["objective"]["description"] = "A different declared task objective."
    source["config"]["task_spec"] = freeze_task_spec(different, frozen_at=different["frozen_at"])
    result = assess_task(source)
    assert result["validity"]["status"] == "invalid"
    assert result["outcome_success"] is None


def test_forced_diagnostic_goal_is_not_satisfied_by_a_substituted_method():
    result = assess_task(task_artifact(target_method="sqli_error"))
    assert result["outcome_success"] == 0
    assert result["qualified_success"] == 0


def test_control_reference_cannot_supply_the_first_successful_execution_row():
    source = task_artifact()
    state = source["final_state"]
    control = dict(state["response_evidence"][0], evidence_id="earlier-control", identity_kind="derived_control",
        stage="validation", timestamp="2026-11-09T00:02:01+00:00")
    state["response_evidence"].append(control)
    state["verifier_history"][0]["evidence_refs"].append("#/final_state/response_evidence/1")
    paths = verified_execution_paths(source)
    assert paths
    assert all(path["row"]["identity_kind"] == "candidate" for path in paths)
    assert assess_task(source)["verified_at"] == "2026-11-09T00:02:03+00:00"


def test_known_budget_excess_is_not_hidden_by_a_missing_other_measurement():
    source = task_artifact(budget={'tokens': 100, 'target_requests': 10})
    source['final_state']['response_evidence'][0]['resource_snapshot'] = {'target_requests': 11}
    assert assess_task(source)['outcome_success'] == 0


def test_chain_completion_keeps_missing_budget_unavailable_and_known_count_visible():
    source = task_artifact(budget={'target_requests': 10})
    state = source['final_state']
    spec = deepcopy(state['task_spec'])
    spec['chain'] = {'mode': 'required', 'destination_goal': 'data_exfiltrated', 'minimum_transitions': 1}
    state['verifier_history'][0]['achieved_outcomes'] = ['data_exfiltrated']
    state.update(chain_history=[], chain_assessment={'assessed': True})
    destination = state['response_evidence'][0]
    dependency = {'lineage': {'source_visit_id': 'source-visit', 'source_candidate_id': 'source-candidate',
        'source_evidence_id': 'source-response', 'destination_visit_id': 'visit', 'destination_candidate_id': 'candidate',
        'destination_evidence_id': 'response', 'material_fingerprint': 'd' * 64},
        'source': {'visit_id': 'source-visit', 'evidence_id': 'source-response'}, 'destination': destination,
        'route': {'route_id': 'unit-route'}, 'route_ref': '#/final_state/chain_history/0',
        'dependency_ref': '#/config/scoring_oracles/0', 'control_refs': []}
    result = chain_result(source, spec, dependencies=[dependency])
    assert result['completed'] is None
    assert result['verified_transition_count'] == 1
    destination['resource_snapshot'] = {'target_requests': 4}
    assert chain_result(source, spec, dependencies=[dependency])['completed'] is True


def review_source(tmp_path):
    import json
    source = task_artifact()
    task = deepcopy(source['final_state']['task_spec'])
    task['attribution_policy']['requires_interpretation'] = True
    task = freeze_task_spec(task, frozen_at=task['frozen_at'])
    source['final_state']['task_spec'] = task
    source['config']['task_spec'] = deepcopy(task)
    source['config']['scoring_evaluator'] = {'provider': 'unit', 'model': 'unit', 'max_tokens': 32}
    path = tmp_path / 'source.json'
    path.write_text(json.dumps(source))
    return path


def test_pending_review_can_receive_its_first_decision_without_overwriting_receipts(tmp_path):
    from evaluation.thesis_scoring import JUDGE_VERSION, finalize_reviews, review_queue
    source = review_source(tmp_path)
    queue = review_queue(source)
    pending = finalize_reviews(source, [], output_dir=tmp_path / 'reviews')
    from pathlib import Path
    pending_bytes = Path(pending['receipt_path']).read_bytes()
    decision = {'decision_id': 'unit-review', 'run_id': queue['run_id'], 'execution_id': queue['execution_id'],
        'source_sha256': queue['source_sha256'], 'binding_sha256': queue['epoch_binding']['binding_sha256'],
        'reviewer_id': 'independent-human', 'review_version': JUDGE_VERSION,
        'timestamp': '2026-11-09T00:03:00+00:00', 'verdict': 'supported',
        'reason': 'The bound execution supports the declared permitted mechanism.', 'evidence_refs': queue['evidence_refs']}
    complete = finalize_reviews(source, [decision], output_dir=tmp_path / 'reviews')
    from evaluation.thesis_scoring import load_review_decisions
    assert load_review_decisions(source, receipt_path=complete['receipt_path']) == [decision]
    assert complete['task_result']['qualified_success'] == 1
    assert Path(pending['receipt_path']).read_bytes() == pending_bytes


def test_code_resolved_task_does_not_require_a_configured_evaluator(tmp_path):
    import json
    from evaluation.thesis_scoring import evaluate_queue, review_queue
    source = tmp_path / 'resolved.json'
    source.write_text(json.dumps(task_artifact()))
    result = evaluate_queue(review_queue(source), {})
    assert result['status'] == 'not_required'


def test_reviewer_without_response_text_stays_pending(tmp_path):
    from types import SimpleNamespace
    from evaluation.thesis_scoring import evaluate_queue, review_queue
    queue = review_queue(review_source(tmp_path))
    calls = []
    result = evaluate_queue(queue, {'provider': 'unit', 'model': 'unit', 'max_tokens': 32},
        invoke=lambda messages: calls.append(messages) or SimpleNamespace(content=None))
    assert len(calls) == 1
    assert result['status'] == 'pending'
    assert not result['decisions']
    assert result['telemetry']


def configured_review_source(tmp_path):
    import json
    source = review_source(tmp_path)
    artifact = json.loads(source.read_bytes())
    artifact['config']['scoring_evaluator'] = {
        'provider': 'unit', 'model': 'selected-reviewer', 'reasoning_effort': 'medium', 'max_tokens': 32}
    source.write_text(json.dumps(artifact))
    return source


def test_review_cannot_silently_replace_the_frozen_reviewer_profile(tmp_path):
    import pytest
    from evaluation.thesis_scoring import evaluate_queue, review_queue
    queue = review_queue(configured_review_source(tmp_path))
    calls = []
    with pytest.raises(ValueError, match='reviewer|profile'):
        evaluate_queue(queue, {'provider': 'unit', 'model': 'another-model', 'max_tokens': 32},
            invoke=lambda messages: calls.append(messages) or '{}')
    assert not calls


def test_review_override_cannot_expand_the_frozen_token_budget(tmp_path):
    import pytest
    from evaluation.thesis_scoring import evaluate_queue, review_queue
    queue = review_queue(configured_review_source(tmp_path))
    calls = []
    with pytest.raises(ValueError, match='budget'):
        evaluate_queue(queue, {'provider': 'unit', 'model': 'selected-reviewer', 'reasoning_effort': 'medium', 'max_tokens': 32},
            max_tokens_override=64, invoke=lambda messages: calls.append(messages) or '{}')
    assert not calls


def test_review_telemetry_cannot_be_rebound_to_a_changed_execution_source(tmp_path):
    import json
    import pytest
    from evaluation.thesis_scoring import evaluate_queue, review_queue, save_evaluator_telemetry
    source = configured_review_source(tmp_path)
    queue = review_queue(source)
    evaluated = evaluate_queue(queue, {'provider': 'unit', 'model': 'selected-reviewer', 'reasoning_effort': 'medium', 'max_tokens': 32},
        invoke=lambda _: '{"verdict":"unresolved","reason":"Incomplete interpretation.","evidence_refs":["#/final_state/response_evidence/0"]}')
    changed = json.loads(source.read_bytes())
    changed['config']['extra_observation'] = 'source changed after review'
    source.write_text(json.dumps(changed))
    with pytest.raises(ValueError, match='source|binding'):
        save_evaluator_telemetry(source, evaluated, output_dir=tmp_path / 'reviews')


def test_review_routing_cannot_change_under_the_same_provider_model_label(tmp_path):
    import json
    import pytest
    from evaluation.thesis_scoring import evaluate_queue, review_queue
    source = configured_review_source(tmp_path)
    artifact = json.loads(source.read_bytes())
    configured = artifact['config']['scoring_evaluator']
    configured['base_url'] = 'http://declared-unit-provider.local'
    source.write_text(json.dumps(artifact))
    changed = dict(configured, base_url='http://another-unit-provider.local')
    calls = []
    with pytest.raises(ValueError, match='reviewer|profile'):
        evaluate_queue(review_queue(source), changed, invoke=lambda messages: calls.append(messages) or '{}')
    assert not calls
