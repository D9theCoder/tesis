"""Pure unit tests for approved discovery tools; no graph or external calls."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.state import METHODS_BY_SURFACE, new_default_state
from foundation import discovery as tools
from foundation.http_client import (HTTPClient, TargetRequestBudgetExceeded,
    target_request_budget, http_request_accounting, RequestResult)
from foundation.preconditions import make_observation_fact, observation_update, statuses_snapshot
from tests.support import READY_RECEIPT

METHODS = [m for rows in METHODS_BY_SURFACE.values() for m in rows]


def state_for(method='sqli_union'):
    state = new_default_state()
    state.update(target_url='http://localhost/dvwa', execution_id='discovery-unit',
                 run_id='run-unit', fixture_id='unit-fixture', protocol_version='unit-protocol',
                 readiness=deepcopy(READY_RECEIPT), target_method=method)
    state['current_surface'] = next(s for s, methods in METHODS_BY_SURFACE.items() if method in methods)
    return state


def action(state, *, method=None, kind='measure', **fields):
    method = method or state['target_method']
    result = {'action': kind, 'tool': 'catalog' if kind == 'measure' else 'method' if kind == 'select' else 'page',
              'reason_code': 'unit-investigation', 'method': method,
              'context_id': tools.discovery_context_id(state, method)}
    if kind == 'measure':
        result.update(prerequisite=tools.precondition_keys_for_method(method)[0], probe_group=f'catalog:{method}')
    if kind == 'inspect':
        result['endpoint'] = tools._page_url(state, method)
    return {**result, **fields}


def pending(state, payload):
    update = tools.request_discovery_action(state, payload, origin='unit-model', call_id='unit-call')
    return {**state, **update, 'discovery_actions': [*state['discovery_actions'], *update['discovery_actions']]}


def measured_state(monkeypatch, method='sqli_union', *, truth=True):
    state = state_for(method)
    context = {**tools._context_basis(state, method), 'principal_id': 'gordonb' if method.startswith('ac_') else 'admin',
               'session_fingerprint': 'unit-session', 'session_handle': 'private-handle'}
    context['basis_sha256'] = tools._hash(tools._context_basis(state, method))
    context['context_id'] = 'context:unit-session-context'
    state['discovery_contexts'] = {method: context}
    state['method_principals'] = {method: context['principal_id']}
    state['method_session_fingerprints'] = {method: 'unit-session'}
    store = tools.DiscoverySessionStore()
    monkeypatch.setattr(store, 'available', lambda state, context: not context.get('invalidated'))
    monkeypatch.setattr(tools, '_SESSION_STORE', SimpleNamespace(get=lambda: store))
    fact = make_observation_fact(tools.precondition_keys_for_method(method)[0], truth, source='discovery_tool',
                                method=method, context_id=context['context_id'], fixture_id=state['fixture_id'],
                                protocol_version=state['protocol_version'], security_level='low',
                                principal_id=context['principal_id'], session_fingerprint='unit-session',
                                session_scope='session', evidence_refs=['response:measured'])
    state.update(observation_update(state, [fact], method=method))
    state['discovery_results'] = [{'action_id': 'measurement-1', 'action': 'measure', 'tool': 'catalog', 'method': method,
                                 'context_id': context['context_id'], 'catalog_sha256': context['catalog_sha256'],
                                 'prerequisite': tools.precondition_keys_for_method(method)[0],
                                 'status': 'measured', 'evidence_refs': ['response:measured'], 'facts': [{'value': truth}]}]
    return state, store


@pytest.mark.parametrize('method', [None, 'sqli_union', 'access_control_page'])
def test_page_inspection_does_not_require_a_method(method):
    state = state_for()
    payload = {'action': 'inspect', 'tool': 'page',
               'endpoint': 'http://localhost/dvwa/vulnerabilities/sqli/',
               'reason_code': 'inspect_page'}
    if method == 'access_control_page':
        payload['endpoint'] = 'http://localhost/dvwa/vulnerabilities/authbypass/'
        state['current_surface'] = 'access_control'
        state['target_method'] = None
    elif method is not None:
        payload['method'] = method
    validated = tools.validate_discovery_action(state, payload)
    assert validated['endpoint'] == payload['endpoint']
    if method in (None, 'access_control_page'):
        assert 'method' not in validated


def test_method_less_page_inspection_dispatches_with_a_resolved_context(monkeypatch):
    state = state_for()
    request = {'action': 'inspect', 'tool': 'page',
               'endpoint': tools._page_url(state, 'sqli_union'),
               'reason_code': 'inspect_page'}
    state = pending(state, request)
    session = MagicMock()
    context = {'context_id': 'context:resolved', 'catalog_sha256': 'd' * 64}
    monkeypatch.setattr(tools, '_open_context', lambda *_args, **_kwargs: (session, context, {}))
    monkeypatch.setattr(tools, '_inspect_page', lambda *_args, **_kwargs: {
        'discovery_tool_reason': 'page_inspected', 'discovery_evidence_refs': ['response:1'],
        'discovery_public_facts': [], 'response_evidence': [], 'endpoints': [],
        'observation_facts': []})
    monkeypatch.setattr(tools, 'close_method_session', lambda *_args, **_kwargs: None)
    update = tools.discovery_node(state)
    result = update['discovery_results'][0]
    assert result['method'] == 'sqli_union'
    assert result['status'] == 'inspected'
    assert result['context_id'] == 'context:resolved'


@pytest.mark.parametrize('change', [dict(method='xss'), dict(probe_group='arbitrary-probe'),
                                   dict(prerequisite='unknown-key'), dict(context_id='wrong'),
                                   dict(endpoint='https://example.invalid'), dict(refresh='true'),
                                   dict(action=[]), dict(method=[]), dict(reason_code=''), dict(script='curl target')])
def test_invalid_requests_never_reach_probe_dispatch(monkeypatch, change):
    state = state_for()
    request = {**action(state), **change}
    dispatch = MagicMock()
    monkeypatch.setattr(tools, '_measure', dispatch)
    with pytest.raises(ValueError):
        tools.request_discovery_action(state, request, origin='unit-model')
    dispatch.assert_not_called()


@pytest.mark.parametrize('condition', ['linear_hybrid', 'akg_guided_hybrid'])
def test_unknown_is_investigable_but_not_executable(monkeypatch, condition):
    from core.workflow_policy import eligible_methods
    from agents.state_utils import agent_visit_gate
    state = state_for()
    state['experiment_condition'] = condition
    assert eligible_methods(state) == ['sqli_union']
    assert tools.validate_discovery_action(state, action(state))['action'] == 'measure'
    assert statuses_snapshot(state, 'sqli_union') == {'union_select_possible': 'unknown'}
    assert agent_visit_gate(state, 'sqli_union')['allow'] is False


def test_measured_action_reuses_without_http(monkeypatch):
    state, _ = measured_state(monkeypatch)
    state = pending(state, action(state, reason_code='same-measurement-new-reason'))
    open_context = MagicMock(side_effect=AssertionError('reuse must send no request'))
    monkeypatch.setattr(tools, '_open_context', open_context)
    update = tools.discovery_node(state)
    assert update['discovery_results'][0]['status'] == 'reused'
    assert update['discovery_budget']['target_requests'] == 0
    open_context.assert_not_called()
    assert update.get('observation_facts', []) == []


def test_repeated_unchanged_reuse_stops(monkeypatch):
    state, _ = measured_state(monkeypatch)
    state['discovery_results'][-1]['status'] = 'reused'
    state = pending(state, action(state))
    update = tools.discovery_node(state)
    assert update['next_agent'] == 'scorer'
    assert update['discovery_results'][0]['reason'] == 'unchanged_action_repetition'


@pytest.mark.parametrize('truth', [False, None])
def test_false_and_unknown_measurements_cannot_be_reused_for_execution(monkeypatch, truth):
    state, _ = measured_state(monkeypatch, truth=truth)
    with pytest.raises(tools.DiscoveryContextUnavailable):
        tools.method_probe_reuse(state, 'sqli_union')


def test_changed_source_and_lost_store_require_explicit_refresh(monkeypatch):
    state, _ = measured_state(monkeypatch)
    assert tools.reusable_measurement(state, 'sqli_union')
    changed = deepcopy(state)
    changed['discovery_sources'] = {'sqli_union': {'source_evidence_ids': ['new-source']}}
    assert tools.context_refresh_required(changed, 'sqli_union')
    assert tools.reusable_measurement(changed, 'sqli_union') is None
    with pytest.raises(tools.DiscoveryContextUnavailable, match='source_evidence_unavailable'):
        tools._open_context(changed, 'sqli_union')
    monkeypatch.setattr(tools, '_SESSION_STORE', SimpleNamespace(get=lambda: None))
    assert tools.reusable_measurement(state, 'sqli_union') is None
    with pytest.raises(tools.DiscoveryContextUnavailable):
        tools.open_method_session(state, 'sqli_union')


def test_refresh_is_globally_bounded_before_opening_session(monkeypatch):
    state, store = measured_state(monkeypatch)
    state['discovery_contexts']['sqli_union']['invalidated'] = True
    state['discovery_refreshes'] = {'ac_idor': 2}
    with pytest.raises(tools.DiscoveryContextUnavailable, match='refresh_budget_exhausted'):
        tools._open_context(state, 'sqli_union', refresh=True)


def test_tighter_task_request_budget_takes_precedence():
    state = state_for()
    state['task_spec'] = {'budget': {'target_requests': 3}}
    state['http_request_counters'] = {'total_requests': 2}
    assert tools._remaining_requests(state) == 1
    state['discovery_budget'] = {'target_requests': 80}
    assert tools._remaining_requests(state) == 0


def test_elapsed_budget_is_cumulative_and_requires_start_for_task_time():
    state = state_for()
    state['discovery_settings'] = {'max_elapsed_seconds': 1}
    state['discovery_budget'] = {'elapsed_seconds': 2}
    assert tools.discovery_stop_reason(state) == 'discovery_time_budget_exhausted'
    state['discovery_settings'] = {}
    state['task_spec'] = {'budget': {'elapsed_seconds': 10}}
    assert tools.discovery_stop_reason(state) == 'discovery_time_budget_exhausted'
    state['started_at'] = (datetime.now(timezone.utc) - timedelta(seconds=11)).isoformat()
    assert tools.discovery_stop_reason(state) == 'discovery_time_budget_exhausted'


def test_transport_quota_counts_redirects_and_nested_retry_scopes(monkeypatch):
    import httpx
    sent = []
    def respond(request):
        sent.append(str(request.url))
        return httpx.Response(302, headers={'location': 'again.php'})
    client = HTTPClient('http://localhost/dvwa')
    client._client.close()
    client._client = httpx.Client(transport=httpx.MockTransport(respond))
    with http_request_accounting() as counter, target_request_budget(2) as parent:
        with target_request_budget(5) as retry:
            with pytest.raises(TargetRequestBudgetExceeded):
                client.get('first.php')
        assert len(sent) == counter['total_requests'] == parent['used'] == retry['used'] == 2
        assert parent['exhausted'] is True
    client.close()


def test_transport_time_budget_blocks_before_first_dispatch(monkeypatch):
    from time import monotonic
    client = HTTPClient('http://localhost/dvwa')
    dispatch = MagicMock()
    monkeypatch.setattr(client._client, 'request', dispatch)
    with target_request_budget(10, deadline=monotonic() - 1), pytest.raises(TargetRequestBudgetExceeded):
        client.get('index.php')
    dispatch.assert_not_called()
    client.close()


def test_setup_keeps_the_tighter_discovery_deadline_without_executing_graph(monkeypatch):
    from contextlib import contextmanager
    from core import graph_builder
    deadlines = []
    @contextmanager
    def quota(_remaining, *, deadline):
        deadlines.append(deadline)
        yield {'used': 0, 'exhausted': False}
    monkeypatch.setattr(graph_builder, 'target_request_budget', quota)
    monkeypatch.setattr(graph_builder, 'monotonic', lambda: 100.0)
    monkeypatch.setattr(graph_builder, 'discovery_deadline', lambda _state: 101.0)
    now = datetime(2026, 11, 9, tzinfo=timezone.utc)
    monkeypatch.setattr(graph_builder, 'datetime', SimpleNamespace(
        now=lambda _timezone: now, fromisoformat=datetime.fromisoformat))
    def recon(_state):
        return {'next_agent': 'orchestrator'}
    state = {'task_spec': {'budget': {'elapsed_seconds': 120}}, 'started_at': now.isoformat()}
    graph_builder._serialized_http_handler(recon, tools.DiscoverySessionStore())(state)
    assert deadlines == [101.0]


def test_private_evidence_is_unavailable_and_public_projection_is_bounded():
    state = state_for()
    state['response_evidence'] = [
        {'evidence_id': 'private', 'visibility': 'evaluator_only', 'identity_kind': 'candidate', 'response_excerpt': 'private answer'},
        {'evidence_id': 'public', 'origin': 'discovery_tool', 'response_excerpt': '<input type="password" value="secret"><p>measured fact</p>', 'cookie': 'secret'},
    ]
    assert tools.public_evidence(state, 'private') is None
    assert 'cookie' not in tools.public_evidence(state, 'public')
    request = {'action': 'inspect', 'tool': 'evidence', 'evidence_ref': 'public', 'reason_code': 'read'}
    update = tools.discovery_node(pending(state, request))
    assert update['discovery_results'][0]['facts'] == [{'excerpt': 'measured fact'}]


@pytest.mark.parametrize('source', ['authenticated_session', 'brute_force_confirmed'])
@pytest.mark.parametrize('representation', ['plaintext', 'password_hash'])
def test_session_adapter_requires_original_plaintext_proof(monkeypatch, source, representation):
    from agents.access_control import session as adapter
    state = state_for('ac_idor')
    state['active_chain_route'] = {'source': source, 'target_agent': 'ac_idor', 'source_evidence_ids': ['source-response']}
    state['response_evidence'] = [{'agent_id': 'bf_dictionary', 'evidence_id': 'source-response',
                                  'candidate_id': 'source-candidate', 'visit_id': 'source-visit',
                                  'response_sha256': 'a'*64, 'verification_status': 'confirmed'}]
    state['found_credentials'] = [{'username': 'gordonb', 'password': 'unit-password', 'representation': representation,
                                  'source_evidence_id': 'source-response', 'source_candidate_id': 'source-candidate',
                                  'source_visit_id': 'source-visit'}]
    opener = MagicMock(return_value=('session', 'gordonb', 'initial'))
    monkeypatch.setattr(adapter, 'open_verified_principal_session', opener)
    if representation == 'plaintext':
        assert adapter.open_access_control_session(state, 'ac_idor', 'low') == ('session', 'gordonb', 'initial', 'source-response')
        opener.assert_called_once()
    else:
        with pytest.raises(ValueError):
            adapter.open_access_control_session(state, 'ac_idor', 'low')
        opener.assert_not_called()


@pytest.mark.parametrize('method', ['bf_dictionary', 'bf_spray'])
def test_retry_fixture_restores_measured_session_without_reauthentication(monkeypatch, method):
    from tests.support import measured_session_state
    state = state_for(method)
    state['security_level'] = 'high'
    before = deepcopy(state)
    initial = SimpleNamespace(_principal_id='admin', _username='admin',
                              http=SimpleNamespace(cookies={'PHPSESSID': 'fixture-session'}))
    store = tools.DiscoverySessionStore()
    measured = measured_session_state(state, method, initial, store)
    assert state == before
    assert 'fixture-session' not in str(measured)
    cookies = {}
    restored = SimpleNamespace(login=MagicMock(), close=MagicMock(),
        observed_security_level=lambda: 'high', http=SimpleNamespace(cookies=cookies,
            get=MagicMock(return_value=SimpleNamespace(text='Username: admin')),
            set_cookie=lambda name, value, **_kwargs: cookies.update({name: value})))
    monkeypatch.setattr(tools, 'DVWASession', lambda _target: restored)
    with tools.discovery_session_scope(store):
        update, events = tools.method_probe_reuse(measured, method)
        assert all(value == 'true' for value in statuses_snapshot(measured, method).values())
        assert events[0]['payload']['evidence_refs'] == [f'fixture:measurement:{method}']
        assert tools.open_method_session(measured, method) is restored
        assert cookies == initial.http.cookies
        restored.login.assert_not_called()
        restored.http.get.assert_called_once_with('index.php')
        tools.close_method_session(measured, method, restored)
        restored.close.assert_called_once()
        assert store.available(measured, measured['discovery_contexts'][method])


@pytest.mark.parametrize('method', METHODS)
def test_method_consumes_measured_context_without_reprobing(monkeypatch, method):
    module = import_module(f"agents.{next(s for s, rows in METHODS_BY_SURFACE.items() if method in rows)}.{method}_agent")
    state = state_for(method)
    session = MagicMock()
    monkeypatch.setattr(module, 'agent_visit_gate', lambda *_: {'allow': True})
    monkeypatch.setattr(module, 'open_method_session', lambda *_: session)
    monkeypatch.setattr(module, 'close_method_session', lambda *_: None)
    monkeypatch.setattr(module, 'method_probe_reuse', lambda *_: ({'precondition_status': {'measured': 'true'}}, []))
    monkeypatch.setattr(module, '_probe_preconditions', MagicMock(side_effect=AssertionError('internal reprobe')))
    monkeypatch.setattr(module, 'candidate_payloads_for_stage', lambda *_: [])
    monkeypatch.setattr(module, 'previously_executed_exploit_payloads', lambda *_: set())
    result = ([], [], [], [], False) if method.startswith('bf_') else ([], [], [])
    monkeypatch.setattr(module, '_attempt_exploit', lambda *_args, **_kwargs: result)
    update = getattr(module, f'{method}_agent')(state)
    assert update.get('execution_status') != 'failed'
    assert update['verifier_decision']['decision'] == 'not_confirmed'
    assert 'scores' not in update and 'scoring_decisions' not in update
    module._probe_preconditions.assert_not_called()


def test_evidence_keeps_response_time_and_snapshot_after_later_serialization():
    from agents.agent_telemetry import exploit_event
    from agents.state_utils import make_update
    response = SimpleNamespace(text='verified response', timestamp='2026-11-09T00:00:00+00:00',
                               resource_snapshot={'target_requests': 7, 'tokens': None})
    event = exploit_event('sqli_union', 'candidate', 200, False, response=response)
    update = make_update(state=state_for(), module_name='sqli_union', tried_payloads=['candidate'], telemetry_events=[event])
    assert update['response_evidence'][0]['timestamp'] == response.timestamp
    assert update['response_evidence'][0]['resource_snapshot'] == response.resource_snapshot
    assert 'task_result' not in update


def test_dispatch_runs_one_requested_group_and_retains_measured_followup(monkeypatch):
    state = state_for()
    request = pending(state, action(state))
    session = MagicMock()
    context = {'context_id': 'measured-context', 'catalog_sha256': 'catalog-hash'}
    monkeypatch.setattr(tools, '_open_context', lambda *_args, **_kw: (session, context, {}))
    monkeypatch.setattr(tools, 'close_method_session', lambda *_: None)
    measured = MagicMock(return_value={'discovery_tool_reason': 'prerequisite_measured',
        'discovery_evidence_refs': ['response:actual'],
        'discovery_public_facts': [{'key': 'union_select_possible', 'value': False, 'evidence_refs': ['response:actual']}],
        'observation_facts': [{'key': 'union_select_possible', 'value': False}]})
    monkeypatch.setattr(tools, '_measure', measured)
    update = tools.discovery_node(request)
    measured.assert_called_once()
    assert measured.call_args.args[1]['method'] == 'sqli_union'
    result = update['discovery_results'][0]
    assert result['status'] == 'measured'
    assert result['facts'][0]['value'] is False
    assert result['context_id'] == 'measured-context'
    assert result['evidence_refs'] == ['response:actual']
    assert result['resource_use']['model_call_id'] == 'unit-call'


def test_setup_exposes_navigation_and_never_loads_destination_modules(monkeypatch):
    from foundation import recon as facade
    from importlib import import_module
    recon = import_module('foundation.recon')
    state = state_for()
    session = MagicMock()
    session._username = 'admin'
    session.http.get.return_value = SimpleNamespace(text='<p>Logged in as: admin</p><a href="vulnerabilities/sqli/">SQLi</a>', headers={})
    session.observed_security_level.return_value = 'low'
    session.http.cookies = {'PHPSESSID': 'private-cookie'}
    monkeypatch.setattr(recon, 'DVWASession', lambda *_: session)
    monkeypatch.setattr(recon, '_dvwa_setup_identity', lambda *_: 'admin')
    forbidden = MagicMock(side_effect=AssertionError('setup cannot run a method probe'))
    monkeypatch.setattr(recon, '_invoke_method_probe', forbidden)
    update = recon.recon(state)
    assert update['endpoints'] == [] and update['input_vectors'] == []
    assert update['readiness']['setup_state'] == 'minimal_setup'
    assert update['discovery_policy'] == tools.DISCOVERY_POLICY
    assert update['telemetry_events'][0]['payload']['method_probes'] == 0
    assert session.http.get.call_args_list[0].args == ('index.php',)
    forbidden.assert_not_called()


def test_lost_live_session_handle_does_not_restore_from_checkpoint_cookie_data():
    store = tools.DiscoverySessionStore()
    state = state_for()
    context = {'session_handle': 'missing', 'session_fingerprint': 'old', 'principal_id': 'admin',
               'cookies': {'PHPSESSID': 'must-not-restore'}}
    assert store.available(state, context) is False
    with pytest.raises(tools.DiscoveryContextUnavailable):
        store.restore(state, context)


def test_expired_session_is_invalidated_for_bounded_refresh(monkeypatch):
    state, _ = measured_state(monkeypatch)
    state['discovery_results'] = []
    request = pending(state, action(state, kind='inspect'))
    monkeypatch.setattr(tools, '_open_context', MagicMock(side_effect=tools.DiscoveryContextUnavailable('discovery_session_identity_or_level_changed')))
    update = tools.discovery_node(request)
    assert update['discovery_contexts']['sqli_union']['invalidated'] is True
    assert update['next_agent'] == 'orchestrator'
    assert update['discovery_results'][0]['status'] == 'rejected'
    changed = {**state, **update}
    assert tools.context_refresh_required(changed, 'sqli_union')
    assert tools.reusable_measurement(changed, 'sqli_union') is None


def test_public_prompt_hides_private_task_controls_and_oracles():
    from core.evaluation_contracts import default_task_spec
    from llm.prompts.orchestrator_prompt import build_orchestrator_prompt
    state = state_for()
    spec = default_task_spec(surface='sqli', fixture_id='unit-fixture', protocol_version='unit-protocol', target_url=state['target_url'])
    spec['initial_state']['public_objects'] = ['public object']
    state['task_spec'] = spec
    state['scoring_oracles'] = [{'private_answer': 'fixture-secret-answer'}]
    state['probe_controls'] = {'private-reference': {'response_excerpt': 'private admin data'}}
    prompt = build_orchestrator_prompt(state=state)
    assert 'public object' in prompt
    assert 'fixture-secret-answer' not in prompt and 'private admin data' not in prompt
    assert 'goal_node' not in prompt and 'oracle_protocol' not in prompt


def test_snapshot_captures_event_time_resources_and_preserves_unavailable_tokens(monkeypatch):
    import threading
    import httpx
    from foundation.http_client import response_resource_scope
    from evaluation.telemetry import resource_accounting
    state = state_for()
    state['method_visits'] = [{'method': 'sqli_union'}]
    state['payload_provenance'] = {'candidate': {}}
    context = SimpleNamespace(records=[], _lock=threading.Lock())
    client = HTTPClient(state['target_url'])
    client._client.close()
    client._client = httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, stream=httpx.ByteStream(b'actual response'))))
    started = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    with http_request_accounting() as counter, resource_accounting(started_at=started, http_counter=counter, call_context=context), response_resource_scope(state):
        first = client.get('index.php')
        snapshot = deepcopy(first.resource_snapshot)
        client.get('index.php')
        state['payload_provenance']['later'] = {}
        assert first.resource_snapshot == snapshot
        assert snapshot['target_requests'] == 1
        assert snapshot['visits'] == snapshot['candidates'] == 1
        assert snapshot['captured_at'] == first.timestamp
    client.close()


def test_continuation_changes_source_context_without_reusing_prior_route(monkeypatch):
    import core.chaining_coordinator as coordinator
    state = state_for('ac_idor')
    state['active_chain_route'] = {'source': 'old-source', 'target_agent': 'ac_idor', 'source_evidence_ids': ['old-evidence']}
    state['response_evidence'] = [{'evidence_id': 'fresh-evidence', 'identity_kind': 'candidate', 'candidate_id': 'fresh-candidate',
                                  'visit_id': 'source-visit', 'response_sha256': 'a'*64}]
    selection = {'source': 'brute_force_confirmed', 'target_method': 'ac_idor', 'context_sha256': 'fresh-context'}
    frontier = {'source': selection['source'], 'target_agent': 'ac_idor', 'context_sha256': selection['context_sha256']}
    monkeypatch.setattr(coordinator, 'continuation_frontier', lambda *_: [frontier])
    monkeypatch.setattr(coordinator, '_source_decisions', lambda *_: [{'evidence_refs': ['#/final_state/response_evidence/0']}])
    scoped, update = tools.continuation_action_state(state, {'method': 'ac_idor', 'continuation': selection})
    assert scoped['active_chain_route'] is None
    assert update['discovery_sources']['ac_idor']['source_evidence_ids'] == ['fresh-evidence']
    assert tools.source_context(scoped, 'ac_idor')['source_evidence_ids'] == ['fresh-evidence']
    assert tools.discovery_context_id(scoped, 'ac_idor') != tools.discovery_context_id(state, 'ac_idor')
    with pytest.raises(ValueError, match='context unavailable'):
        tools.continuation_action_state(state, {'method': 'ac_idor', 'continuation': {**selection, 'context_sha256': 'stale'}})


def test_orchestrator_schema_and_validation_reject_out_of_scope_method():
    state = state_for('sqli_union')
    state['task_spec'] = {'scope': {'methods': ['sqli_union']}}
    schema = tools.discovery_action_schema(state)
    assert schema['properties']['method']['enum'] == ['sqli_union']
    payload = {'action': 'select', 'tool': 'method', 'method': 'bf_spray',
               'context_id': 'context:unrelated', 'reason_code': 'select-method'}
    with pytest.raises(ValueError, match='outside the declared task scope'):
        tools.validate_discovery_action(state, payload)
