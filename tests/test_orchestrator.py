"""Decision-owner units: stop, request measurements and select supported contexts."""
import json
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from agents.orchestrator import orchestrator
from tests.test_discovery import state_for, action, measured_state
from foundation import discovery as tools


def model(monkeypatch, decision):
    monkeypatch.setattr('agents.orchestrator.current_call_context', lambda: None)
    monkeypatch.setattr('agents.orchestrator.get_llm', lambda *_args, **_kw: SimpleNamespace(invoke=lambda _m: SimpleNamespace(content=json.dumps(decision))))


def test_budget_stop_never_calls_provider(monkeypatch):
    state = state_for()
    state.update(iteration_count=1, max_iterations=1)
    monkeypatch.setattr('agents.orchestrator.get_llm', lambda *_: pytest.fail('budget stop called provider'))
    assert orchestrator(state)['workflow_stop_reason'] == 'budget_exhausted'


def test_action_budget_stops_before_provider(monkeypatch):
    state = state_for()
    state.update(discovery_settings={'max_actions': 1}, discovery_actions=[{'action_id': 'already'}])
    monkeypatch.setattr('agents.orchestrator.get_llm', lambda *_: pytest.fail('budget stop called provider'))
    assert orchestrator(state)['workflow_stop_reason'] == 'discovery_action_budget_exhausted'


@pytest.mark.parametrize('condition', ['linear_hybrid', 'akg_guided_hybrid'])
def test_unknown_measurement_is_requested_without_execution(monkeypatch, condition):
    state = state_for()
    state['experiment_condition'] = condition
    model(monkeypatch, action(state))
    result = orchestrator(state)
    assert result['next_agent'] == 'discovery'
    assert result['discovery_request']['method'] == 'sqli_union'
    assert 'selected_method' not in result and 'task_result' not in result
    assert result['discovery_actions'][0]['origin'] == 'model_orchestrator'


def test_forced_method_identity_survives_model_requested_measurement_and_selection(monkeypatch):
    state, _ = measured_state(monkeypatch)
    model(monkeypatch, action(state, kind='select'))
    result = orchestrator(state)
    assert result['next_agent'] == 'payload_candidate_builder'
    assert result['selected_method'] == 'sqli_union'
    assert result['selection_history'][0]['decision_origin'] == 'forced'
    assert result['iteration_count'] == 1
    assert 'task_result' not in result


def test_missing_measure_context_id_is_filled_from_the_supplied_method_row(monkeypatch):
    state = state_for()
    decision = action(state)
    decision.pop('context_id')
    model(monkeypatch, decision)
    result = orchestrator(state)
    assert result['next_agent'] == 'discovery'
    assert result['discovery_request']['method'] == 'sqli_union'
    assert result['discovery_request']['context_id'] == tools.discovery_context_id(state, 'sqli_union')


def test_structurally_invalid_action_is_retried_once(monkeypatch):
    state = state_for()
    decisions = [{}, action(state)]
    calls = []
    def invoke(_messages):
        calls.append(1)
        return SimpleNamespace(content=json.dumps(decisions[len(calls) - 1]))
    monkeypatch.setattr('agents.orchestrator.current_call_context', lambda: None)
    monkeypatch.setattr('agents.orchestrator.get_llm',
                        lambda *_args, **_kwargs: SimpleNamespace(invoke=invoke))
    result = orchestrator(state)
    assert len(calls) == 2
    assert result['next_agent'] == 'discovery'
    assert result['discovery_request']['method'] == 'sqli_union'


def test_structural_type_error_is_retried_once(monkeypatch):
    state = state_for()
    bad = {**action(state), 'reason_code': ['not-a-string']}
    good = action(state)
    decisions = [bad, good]
    calls = []
    def invoke(_messages):
        calls.append(1)
        return SimpleNamespace(content=json.dumps(decisions[len(calls) - 1]))
    monkeypatch.setattr('agents.orchestrator.current_call_context', lambda: None)
    monkeypatch.setattr('agents.orchestrator.get_llm',
                        lambda *_args, **_kwargs: SimpleNamespace(invoke=invoke))
    result = orchestrator(state)
    assert len(calls) == 2
    assert result['next_agent'] == 'discovery'


def test_semantic_action_rejection_is_not_retried(monkeypatch):
    state = state_for()
    decision = action(state)
    decision['method'] = 'xss'
    calls = []
    def invoke(_messages):
        calls.append(1)
        return SimpleNamespace(content=json.dumps(decision))
    monkeypatch.setattr('agents.orchestrator.current_call_context', lambda: None)
    monkeypatch.setattr('agents.orchestrator.get_llm',
                        lambda *_args, **_kwargs: SimpleNamespace(invoke=invoke))
    result = orchestrator(state)
    assert len(calls) == 1
    assert result['workflow_stop_reason'] == 'invalid_discovery_action'


def test_model_cannot_select_unmeasured_method(monkeypatch):
    state = state_for()
    model(monkeypatch, action(state, kind='select'))
    result = orchestrator(state)
    assert result['next_agent'] == 'scorer'
    assert result['selection_rejections'][0]['reason_code'] == 'precondition_investigation_required'


def test_provider_error_is_controlled_stop_without_bulk_fallback(monkeypatch):
    state = state_for()
    monkeypatch.setattr('agents.orchestrator.get_llm', lambda *_args, **_kw: (_ for _ in ()).throw(RuntimeError('provider error')))
    result = orchestrator(state)
    assert result['workflow_stop_reason'] == 'provider_failure'
    assert not result.get('fallback_events')
    assert result['discovery_results'][0]['request_executed'] is False


def test_malformed_action_is_rejected_without_fallback(monkeypatch):
    state = state_for()
    model(monkeypatch, {'action': 'shell', 'tool': 'arbitrary', 'reason_code': 'invalid'})
    result = orchestrator(state)
    assert result['workflow_stop_reason'] == 'invalid_discovery_action'
    assert result['discovery_results'][0]['requested_action']['action'] == 'shell'
    assert not result.get('fallback_events')


def test_runtime_schema_rejection_retains_the_rejected_action_without_executing_it(monkeypatch):
    from llm.runtime import LLMOutputError
    payload = action(state_for())
    payload['reason_code'] = 'x' * 241
    error = LLMOutputError('reason_code must be a short non-empty string', text=json.dumps(payload))
    runtime = SimpleNamespace(invoke=MagicMock(side_effect=error))
    context = SimpleNamespace(records=[], runtime=runtime)
    monkeypatch.setattr('agents.orchestrator.current_call_context', lambda: context)
    result = orchestrator(state_for())
    assert result['workflow_stop_reason'] == 'invalid_discovery_action'
    assert result['discovery_results'][0]['requested_action'] == payload
    assert result['discovery_results'][0]['request_executed'] is False
    assert not result.get('discovery_actions')


def test_cross_surface_forced_method_is_infeasible(monkeypatch):
    state = state_for('ac_idor')
    state['current_surface'] = 'sqli'
    monkeypatch.setattr('agents.orchestrator.get_llm', lambda *_: pytest.fail('out-of-scope target called provider'))
    result = orchestrator(state)
    assert result['next_agent'] == 'scorer'
    assert result['workflow_stop_reason'] == 'no_permitted_investigation'


def test_ineligible_selection_is_reported_as_rejected(monkeypatch):
    state, _ = measured_state(monkeypatch)
    model(monkeypatch, action(state, kind='select'))
    monkeypatch.setattr('agents.orchestrator.eligible_methods', lambda _state: [])
    result = orchestrator(state)
    assert result['selection_rejections']
    assert result['discovery_results'][-1]['status'] == 'rejected'
    assert not result.get('selection_history')


def test_budget_expiring_during_model_call_stops_before_tool_dispatch(monkeypatch):
    state = state_for()
    decision = action(state)
    expired = False
    def invoke(_messages):
        nonlocal expired
        expired = True
        return SimpleNamespace(content=json.dumps(decision))
    monkeypatch.setattr('agents.orchestrator.current_call_context', lambda: None)
    monkeypatch.setattr('agents.orchestrator.get_llm', lambda *_args, **_kwargs: SimpleNamespace(invoke=invoke))
    deadline = lambda _state: 'discovery_time_budget_exhausted' if expired else None
    monkeypatch.setattr('agents.orchestrator.discovery_stop_reason', deadline)
    monkeypatch.setattr('foundation.discovery.discovery_stop_reason', deadline)
    result = orchestrator(state)
    assert result['workflow_stop_reason'] == 'discovery_time_budget_exhausted'
    assert result['next_agent'] == 'scorer'
    assert not result.get('discovery_request')
    assert result['discovery_results'][0]['request_executed'] is False
    assert result['discovery_results'][0]['requested_action'] == decision


def test_route_from_orchestrator_unknown_agent_defaults_to_scorer():
    from core.graph_builder import route_from_orchestrator

    assert route_from_orchestrator({'next_agent': 'not_a_real_node'}) == 'scorer'


def test_payload_validator_does_not_route_rejected_candidate_to_method_agent():
    from core.graph_builder import route_from_payload_validator

    state = {
        'selected_method': 'ac_force_browse',
        'payload_candidates': {'ac_force_browse': [{'candidate_id': 'blocked-candidate'}]},
        'payload_validation_results': {'ac_force_browse': [{
            'candidate_id': 'blocked-candidate',
            'valid': False,
            'reason': 'out_of_scope_target',
        }]},
    }
    assert route_from_payload_validator(state) == 'chaining_router'
