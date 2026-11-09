"""Pure continuation policy units replacing hidden automatic destination probes."""
from copy import deepcopy

import pytest

from core.chaining_coordinator import (continuation_frontier, continuation_context, reconsideration_allowed,
    evaluate_chain_route, chain_adapter_gaps, _chain_candidates)
from tests.test_task_chain_proof import dependency_artifact


def state_for_continuation(condition='linear_hybrid', ready=True):
    artifact = dependency_artifact()
    state = artifact['final_state']
    state.update(experiment_condition=condition, current_surface='sqli', iteration_count=1, max_iterations=5,
        stop_policy='coverage', coverage_target=1.0, attempted_agents=['sqli_union'],
        confirmed_vulns=['sqli_union_confirmed'], achieved_outcomes=['credentials_extracted'],
        found_credentials=[{'username': 'fixture-user', 'password': 'unit-only', 'representation': 'plaintext',
            'source_candidate_id': 'candidate', 'source_visit_id': 'visit', 'source_evidence_id': 'response'}],
        observations={'no_rate_limit': ready}, precondition_status={'no_rate_limit': 'true' if ready else 'unknown'})
    state['verifier_history'] = state['verifier_history'][:1]
    state['chain_history'] = []
    return state


def test_linear_has_shared_material_capability_without_automatic_graph_choice():
    state = state_for_continuation()
    frontier = continuation_frontier(state)
    assert any(r['target_agent'] == 'bf_dictionary' for r in frontier)
    assert _chain_candidates(state) == []
    assert evaluate_chain_route(state)[0] == 'orchestrator'
    row = next(r for r in frontier if r['target_agent'] == 'bf_dictionary')
    state['continuation_request'] = {'source': row['source'], 'target_method': row['target_agent'], 'context_sha256': row['context_sha256']}
    next_agent, event = evaluate_chain_route(state)
    assert next_agent == 'bf_dictionary'
    assert event['planning_source'] == 'linear_planner'


def test_akg_can_prioritize_the_same_permitted_material_adapter():
    state = state_for_continuation('akg_guided_hybrid')
    assert evaluate_chain_route(state)[0] == 'bf_dictionary'
    assert chain_adapter_gaps() == []


def test_unknown_destination_gate_requests_investigation_without_execution():
    state = state_for_continuation('akg_guided_hybrid', ready=False)
    frontier = continuation_frontier(state)
    assert frontier[0]['destination_status'] == 'investigate'
    assert evaluate_chain_route(state)[0] == 'orchestrator'


@pytest.mark.parametrize('change', ['hash', 'missing_candidate', 'wrong_visit', 'missing_response', 'model_claim'])
def test_unusable_or_unbound_source_cannot_enable_continuation(change):
    state = state_for_continuation('akg_guided_hybrid')
    credential = state['found_credentials'][0]
    if change == 'hash': credential['representation'] = 'password_hash'
    if change == 'missing_candidate': credential.pop('source_candidate_id')
    if change == 'wrong_visit': credential['source_visit_id'] = 'other'
    if change == 'missing_response': credential['source_evidence_id'] = 'other'
    if change == 'model_claim': state['verifier_history'][0]['source'] = 'model_assertion'
    assert continuation_frontier(state) == []


def test_reconsideration_needs_a_changed_context_and_remains_bounded():
    state = state_for_continuation()
    method, source = 'bf_dictionary', 'credentials_extracted'
    context = continuation_context(state, method, source)
    state['continuation_history'] = [{'method': method, 'context_sha256': context}]
    assert reconsideration_allowed(state, method, source) is False
    state['method_session_fingerprints'] = {method: 'fresh-context'}
    assert reconsideration_allowed(state, method, source) is True
    state['iteration_count'] = state['max_iterations']
    assert reconsideration_allowed(state, method, source) is False


def test_duplicate_logs_do_not_create_a_changed_context():
    state = state_for_continuation()
    context = continuation_context(state, 'bf_dictionary', 'credentials_extracted')
    state['telemetry_events'] = [{'event': 'same-result'}] * 4
    assert continuation_context(state, 'bf_dictionary', 'credentials_extracted') == context


def test_duplicate_credential_and_same_truth_measurement_do_not_enable_retries():
    state = state_for_continuation()
    context = continuation_context(state, 'bf_dictionary', 'credentials_extracted')
    state['continuation_history'] = [{'method': 'bf_dictionary', 'context_sha256': context}]
    state['found_credentials'] *= 3
    state['observation_facts'] = [{'fact_id': 'later-label', 'method': 'bf_dictionary', 'status': 'true'}]
    assert reconsideration_allowed(state, 'bf_dictionary', 'credentials_extracted') is False


def test_task_visit_budget_can_be_tighter_than_framework_default():
    state = state_for_continuation()
    state['task_spec']['budget']['visits'] = 1
    assert reconsideration_allowed(state, 'bf_dictionary', 'credentials_extracted') is False


def test_unrelated_new_material_does_not_reopen_an_unchanged_destination():
    state = state_for_continuation()
    context = continuation_context(state, 'bf_dictionary', 'credentials_extracted')
    state['continuation_history'] = [{'method': 'bf_dictionary', 'context_sha256': context}]
    state['found_credentials'].append({'source_evidence_id': 'unrelated', 'source_candidate_id': 'other',
        'source_visit_id': 'other-visit', 'username': 'other', 'password': 'unit-only', 'representation': 'plaintext'})
    assert reconsideration_allowed(state, 'bf_dictionary', 'credentials_extracted') is False
