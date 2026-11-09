"""Unit regressions for the coordinated prerequisite/evaluation cutover."""
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock
import pytest

from core.evaluation_contracts import assess_task, content_hash, execution_task_spec, validate_task_spec
from core.scorer import build_score_report
from core.state import new_default_state
from core.workflow_policy import stop_reason
from evaluation.reporter import finalize_execution_evidence, publish_task_result
from evaluation.research_metrics import milestone_resources, compute_run_metrics
from tests.test_task_evaluation import task_artifact, refreeze


def test_default_headless_catalog_allows_a_frozen_diagnostic_task(tmp_path):
    from tesis.headless import _common_kwargs
    from tests.test_task_configuration import load
    config = load(tmp_path, {})
    kwargs = _common_kwargs(config, output_dir=tmp_path)
    names = ('task_spec', 'task_catalog', 'target_url', 'fixture_id', 'protocol_version', 'target_method', 'max_iterations')
    task = execution_task_spec(**{key: kwargs[key] for key in names}, surface='sqli', security_level='low',
                               frozen_at='2026-11-09T00:00:00+00:00')
    assert task['objective']['kind'] == 'one_finding'
    assert task['private_reference'] == {}
    assert task['budget']['visits'] == config.iterations
    with pytest.raises(ValueError, match='omits this coordinate'):
        execution_task_spec(task_catalog={'sqli:high': task}, surface='sqli', security_level='low',
                            target_url=config.target_url, frozen_at=task['frozen_at'])
    with pytest.raises(ValueError, match='resume requires'):
        execution_task_spec(task_catalog={}, surface='sqli', security_level='low', target_url=config.target_url,
                            frozen_at=task['frozen_at'], resume=True)


def test_terminal_report_retains_metadata_without_mutating_state():
    state = new_default_state()
    state['summary'] = {'execution_status': 'completed'}
    report = build_score_report(state)
    report['summary'].update(reason='terminal')
    assert state['summary'] == {'execution_status': 'completed'}
    assert report['task_result']['outcome_success'] is None


@pytest.mark.parametrize('status,expected', [('completed', 0), ('failed', None), ('interrupted', None)])
def test_terminal_collection_resolves_default_completeness_without_fabricating_success(status, expected):
    artifact = task_artifact(success=False)
    artifact['execution_status'] = status
    artifact['final_state'] = {**new_default_state(), **artifact['final_state'], 'execution_evidence_complete': None}
    artifact['final_state'].update({key: artifact['config'][key] for key in ('target_url', 'fixture_id', 'protocol_version', 'scoring_oracles')})
    publish_task_result(artifact)
    assert artifact['task_result']['outcome_success'] == expected
    assert artifact['final_state']['execution_evidence_complete'] is (status == 'completed')
    artifact['final_state']['execution_evidence_complete'] = False
    publish_task_result(artifact)
    assert artifact['task_result']['outcome_success'] is None


def test_completed_collection_closes_empty_chain_without_upgrading_missing_dependency_proof():
    artifact = task_artifact(success=False)
    state = {**new_default_state(), **artifact['final_state'], 'execution_evidence_complete': None,
             'chain_assessment': {'status': 'insufficient_evidence', 'assessed': False}}
    artifact['final_state'] = state
    state['task_spec']['chain'] = {'mode': 'required', 'minimum_transitions': 1, 'destination_goal': 'sqli_confirmed'}
    refreeze(artifact)
    finalize_execution_evidence(state, 'completed')
    assert assess_task(artifact)['chain']['completed'] is False
    state['chain_history'] = [{'status': 'executed', 'route_id': 'missing-proof'}]
    assert assess_task(artifact)['chain']['completed'] is None


def test_enabled_dependency_collection_handles_empty_history_without_retired_imports():
    from evaluation.dependency_oracle import collect_dependency_oracles
    document = {'fixture_id': 'fixture', 'protocol_version': 'protocol',
                'oracle_protocol': {'kind': 'dvwa_causal_dependency', 'enabled': True}}
    artifact = {'config': {'fixture_id': 'fixture', 'protocol_version': 'protocol', 'scoring_oracles': [
        {'source_id': 'dependency', 'origin': 'operator_fixture', 'document': document, 'sha256': content_hash(document)}]},
        'final_state': {'chain_history': []}}
    original = deepcopy(artifact)
    assert collect_dependency_oracles(artifact, {}) == original
    assert artifact == original


@pytest.mark.parametrize('budget,reason', [({'provider_requests': 1}, 'task_provider_request_budget_exhausted'),
                                         ({'tokens': 5}, 'task_token_budget_exhausted')])
def test_known_frozen_provider_budgets_stop_before_another_decision(budget, reason):
    state = new_default_state()
    state['task_spec'] = {'budget': budget}
    state['llm_call_receipts'] = [{'call_id': 'spent', 'provider_requests': 1, 'max_retries': 0,
                                 'provider_usage': {'input_tokens': 3, 'output_tokens': 2}}]
    assert stop_reason(state) == reason


def test_yaml_round_trip_preserves_frozen_fractional_duration_budget():
    from tesis.config_loader import dump_yaml_config, parse_yaml_config
    artifact = task_artifact()
    artifact['final_state']['task_spec']['budget'] = {'elapsed_seconds': 1.5}
    refreeze(artifact)
    task = artifact['final_state']['task_spec']
    parsed = parse_yaml_config(dump_yaml_config({'task_spec': task}))['task_spec']
    assert validate_task_spec(parsed) == task
    parsed['budget']['elapsed_seconds'] = True
    with pytest.raises(ValueError, match='finite positive'):
        validate_task_spec(parsed)


@pytest.mark.parametrize('delay', [0, 1])
def test_goal_milestone_uses_the_budget_admitted_response(delay):
    from datetime import datetime, timedelta
    artifact = task_artifact()
    state = artifact['final_state']
    state['task_spec']['budget'] = {'provider_requests': 2}
    refreeze(artifact)
    first = state['response_evidence'][0]
    later = {**first, 'evidence_id': 'later-response', 'timestamp': (datetime.fromisoformat(first['timestamp']) + timedelta(seconds=delay)).isoformat(),
             'resource_snapshot': {'provider_requests': 1}}
    state['response_evidence'].append(later)
    state['verifier_history'][0]['evidence_refs'].append('#/final_state/response_evidence/1')
    artifact['task_result'] = assess_task(artifact)
    assert artifact['task_result']['verified_at'] == later['timestamp']
    milestone = milestone_resources(artifact)['declared_goal']
    assert milestone['evidence_id'] == 'later-response'
    assert milestone['resource_snapshot']['provider_requests'] == 1


def test_surface_chain_goal_keeps_its_verified_milestone():
    from tests.test_task_chain_proof import dependency_artifact
    artifact = dependency_artifact()
    artifact['final_state']['task_spec']['chain']['destination_goal'] = 'brute_force_confirmed'
    refreeze(artifact)
    artifact['task_result'] = assess_task(artifact)
    assert artifact['task_result']['chain']['completed'] is True
    assert milestone_resources(artifact)['completed_chain']['evidence_id'] == 'destination-response'


def test_actual_route_selection_is_counted_as_a_route():
    artifact = {'final_state': {'selection_history': [{'decision_origin': 'route', 'selection_source': 'akg_guidance'}]}}
    metrics = compute_run_metrics(artifact)['values']
    assert metrics['route_selection_decisions'] == 1
    assert metrics['model_selection_decisions'] == 0


@pytest.mark.parametrize('changed', [None, 'principal', 'protocol', 'missing_positive'])
def test_denied_permission_endpoint_requires_matching_current_independent_controls(monkeypatch, changed):
    from foundation import recon
    from foundation.readiness import readiness_gate, build_readiness
    from foundation.preconditions import make_observation_fact
    from tests.test_discovery import state_for
    state = state_for('ac_vertical_escalation')
    state['readiness'] = build_readiness(state=state, login_ok=True, requested_level='low', observed_level='low',
        endpoints=[], requested_principal='admin', observed_principal='admin', token_present=None,
        setup_state='minimal_setup', measured_session_fingerprint='a' * 64)
    context = {'method': 'ac_vertical_escalation', 'principal_id': 'gordonb', 'context_id': 'context:current',
               'source_evidence_ids': []}
    inspected = {'endpoints': [], 'response_evidence': [], 'observation_facts': [], 'discovery_evidence_refs': ['page:denied'],
                 'readiness': recon._inspection_readiness(state, [], crawl_ok=False)}
    monkeypatch.setattr(recon, 'inspect_page', lambda *_args, **_kw: deepcopy(inspected))
    protocol_hash = 'd' * 64
    monkeypatch.setattr(recon, '_permission_protocol_source', lambda _state: ({'sha256': protocol_hash}, {}))
    common = {'status': 'sent', 'object_id': '/vulnerabilities/authbypass/', 'protocol_source_sha256': protocol_hash}
    controls = [{**common, 'control_id': 'admin-reference', 'principal_id': 'admin', 'http_status': 200,
                 'expected_principal_role': 'admin', 'control_outcome': 'allowed'},
                {**common, 'control_id': 'nonadmin-reference', 'principal_id': 'gordonb', 'http_status': 403,
                 'expected_principal_role': 'nonadmin', 'control_outcome': 'denied'}]
    if changed == 'principal': controls[1]['principal_id'] = 'other-user'
    if changed == 'protocol': controls[1]['protocol_source_sha256'] = 'e' * 64
    if changed == 'missing_positive': controls = controls[1:]
    fact = make_observation_fact('role_based_access_present', True, source='matched_permission_control',
                                method='ac_vertical_escalation', context_id=context['context_id'])
    monkeypatch.setattr(recon, '_measure_requested_role_boundary', lambda *_args: {'control_events': controls, 'observation_facts': [fact]})
    measured = recon.measure_prerequisite(state, SimpleNamespace(), 'ac_vertical_escalation', context=context, action_id='measure-current')
    gate = readiness_gate({**state, **measured}, method='ac_vertical_escalation')
    assert (gate['decision'] == 'allow') is (changed is None)
    if changed is None:
        assert measured['endpoints'][0]['access'] == 'denied'
        assert measured['endpoints'][0]['context_id'] == context['context_id']


def test_inspected_page_satisfies_method_readiness_even_with_declared_handlers(monkeypatch):
    import httpx
    from foundation import recon
    from foundation.readiness import build_readiness, readiness_gate
    from tests.test_discovery import state_for
    state = state_for('ac_idor')
    state['security_level'] = 'medium'
    state['readiness'] = build_readiness(
        state=state, login_ok=True, requested_level='medium', observed_level='medium', endpoints=[],
        requested_principal='admin', observed_principal='admin', token_present=None,
        setup_state='minimal_setup')
    url = 'http://localhost/dvwa/vulnerabilities/authbypass/'
    response = httpx.Response(200, text='<html><body>handler only</body></html>',
                              request=httpx.Request('GET', url))
    session = SimpleNamespace(http=SimpleNamespace(get=MagicMock(return_value=response),
                                                   cookies={'PHPSESSID': 'unit-cookie'}))
    monkeypatch.setattr(recon, 'parse_forms', lambda *_args, **_kwargs: ([], []))
    monkeypatch.setattr(recon, 'discover_declared_handlers', lambda *_args, **_kwargs: ([], True))
    result = recon.inspect_page(state, session, url, action_id='inspect-1',
        context={'method': 'ac_idor', 'context_id': 'context:unit', 'principal_id': 'admin',
                 'source_evidence_ids': []})
    assert any('/vulnerabilities/authbypass/' in path
               for path in result['readiness']['endpoints']['observed'])
    assert readiness_gate(result, method='ac_idor')['decision'] == 'allow'


@pytest.mark.parametrize('change', [None, 'negative_signal', 'http_error', 'other_endpoint', 'unbound_control'])
def test_idor_probe_proves_api_readiness_when_the_parent_page_is_denied(monkeypatch, change):
    from foundation import recon
    from foundation.readiness import build_readiness, readiness_gate
    from tests.test_discovery import state_for
    state = state_for('ac_idor')
    state['readiness'] = build_readiness(state=state, login_ok=True, requested_level='low',
        observed_level='low', endpoints=[], requested_principal='admin', observed_principal='admin',
        token_present=None, setup_state='minimal_setup')
    before = deepcopy(state)
    inspected = {'endpoints': [], 'response_evidence': [], 'observation_facts': [],
                 'discovery_evidence_refs': ['page:denied'],
                 'readiness': recon._inspection_readiness(state, [], crawl_ok=False)}
    monkeypatch.setattr(recon, 'inspect_page', lambda *_args, **_kw: deepcopy(inspected))
    monkeypatch.setattr(recon, '_probe_with_catalog_controls', lambda *_args, **_kw: ({}, None))
    row = {'agent_id': 'ac_idor', 'endpoint': 'http://localhost/dvwa/vulnerabilities/authbypass/get_user_data.php',
           'identity_kind': 'independent_control', 'control_id': 'catalog-control',
           'validation_relation': 'independent_control', 'status_code': 200,
           'signal_detected': True, 'response_sha256': 'a' * 64}
    if change == 'negative_signal': row['signal_detected'] = False
    if change == 'http_error': row['status_code'] = 500
    if change == 'other_endpoint': row['endpoint'] = 'http://localhost/dvwa/index.php'
    if change == 'unbound_control': row.pop('control_id')
    monkeypatch.setattr('agents.state_utils.materialize_request_evidence', lambda *_args: ([], [row], []))
    context = {'method': 'ac_idor', 'principal_id': 'gordonb', 'context_id': 'context:current', 'source_evidence_ids': []}
    measured = recon.measure_prerequisite(state, SimpleNamespace(), 'ac_idor', context=context, action_id='measure-current')
    gate = readiness_gate({**state, **measured}, method='ac_idor')
    assert (gate['decision'] == 'allow') is (change is None)
    if change is None:
        assert measured['endpoints'][0]['evidence_refs'] == ['#/final_state/response_evidence/0']
    assert state == before


@pytest.mark.parametrize('truth', [True, False])
def test_replay_acquires_fresh_measured_context_and_preserves_its_source(monkeypatch, truth):
    from evaluation.payload_replay import prepare_replay_context
    from foundation import discovery
    from foundation.preconditions import make_observation_fact, observation_update
    from tests.test_discovery import state_for
    from tests.support import measured_session_state
    from foundation.session_manager import session_fingerprint
    source = state_for()
    session = SimpleNamespace(http=SimpleNamespace(cookies={'PHPSESSID': 'unit-cookie'}),
                              _principal_id='admin', close=MagicMock())
    old_store = discovery.DiscoverySessionStore()
    source = measured_session_state(source, 'sqli_union', session, old_store)
    original = deepcopy(source)
    monkeypatch.setattr('foundation.session_manager.open_configured_principal_session', lambda *_args: (session, 'admin', None))
    def measure(state, action, current, context):
        fact = make_observation_fact(discovery.precondition_keys_for_method('sqli_union')[0], truth,
            source='discovery_tool', method='sqli_union', context_id=context['context_id'],
            fixture_id=state['fixture_id'], protocol_version=state['protocol_version'], security_level='low',
            principal_id='admin', session_fingerprint=session_fingerprint(current), session_scope='session',
            evidence_refs=['fresh:response'])
        return {**observation_update(state, [fact], method='sqli_union'), 'observation_facts': [fact],
                'discovery_evidence_refs': ['fresh:response']}
    monkeypatch.setattr(discovery, '_measure', measure)
    fresh_store = discovery.DiscoverySessionStore()
    if not truth:
        with pytest.raises(discovery.DiscoveryContextUnavailable):
            prepare_replay_context(source, 'sqli_union', fresh_store)
    else:
        replay = prepare_replay_context(source, 'sqli_union', fresh_store)
        assert fresh_store.available(replay, replay['discovery_contexts']['sqli_union'])
        assert replay['execution_id'] != source['execution_id']
        assert replay['discovery_results'][0]['status'] == 'measured'
    assert source == original
    session.close.assert_called_once()
