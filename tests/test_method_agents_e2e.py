"""Artifact-backed graph controls; only external transport/provider are faked.

Failure inventory: docs/completed/METHOD_AGENTS_FAILURE_CONTROLS_2026-09-29.md.
Fixture ground truth is literal data/status, independent of agent verifiers.
"""
from datetime import timedelta
import importlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
pytestmark = pytest.mark.e2e

from core.state import METHODS_BY_SURFACE
from evaluation.runner import run_single_engagement
from tesis.runtime_events import redact_secrets
from tests.support import install_fixture_runtime

EVIDENCE = Path(os.environ.get(
    'TESIS_METHOD_AGENTS_EVIDENCE_DIR',
    'results/validation/method-agents-2026-09-29/offline',
))
CASES = [(surface, method) for surface, methods in METHODS_BY_SURFACE.items() for method in methods]
HASH = '5f4dcc3b5aa765d61d8327deb882cf99'


class Fixture:
    def __init__(self, method, level, control):
        self.method, self.level, self.control = method, level, control
        self.generation = control
        if control.startswith("generated_"):
            self.control = "positive"
        if control.startswith('generated_false'):
            self.control = 'mixed_predicates'
        self.clock = 100.0
        self.requests = []
        self.stored = {}
        self.baselines = 0
        self.provider_calls = 0
        self.boolean_attempts = {}
        self.payload_generations = 0
        self.decisions = 0
        self.authenticated = {}
        if control == "repeat_method":
            self.control = "positive"
        seeds = __import__('foundation.payload_library', fromlist=['PayloadLibrary']).PayloadLibrary().load_seed_candidates(method, level)
        self.probes = {s['payload_or_logic'] for s in seeds if s['stage'] == 'probe'}
        self.error_probes = {
            s['payload_or_logic'] for s in
            __import__('foundation.payload_library', fromlist=['PayloadLibrary'])
                .PayloadLibrary().load_seed_candidates('sqli_error', level)
            if s['stage'] == 'probe'
        } if control == 'repeat_method' else set()

    def request(self, client, verb, url, **kwargs):
        data = dict(kwargs.get('params') or kwargs.get('data') or {})
        content = kwargs.get('content')
        if content is not None and not data:
            try:
                decoded = json.loads(content) if isinstance(content, (str, bytes)) else content
            except (TypeError, ValueError):
                decoded = None
            if isinstance(decoded, dict):
                data = dict(decoded)
        cookie_id = __import__('urllib.parse', fromlist=['unquote']).unquote(client.cookies.get('id') or '') if self.level == 'high' else None
        if cookie_id:
            data['id'] = cookie_id
        url = str(url)
        path = httpx.URL(url).path
        if path.endswith("login.php") and verb == "GET":
            client.cookies.set("PHPSESSID", f"fixture-{id(client)}", path="/")
        session = client.cookies.get('PHPSESSID') or f'fixture-{id(client)}'
        self.requests.append({'session': session, 'verb': verb, 'url': url, 'data': data, 'cookie_id': cookie_id})
        body, status, delay = self.body(session, verb, path, data)
        self.clock += delay
        headers = {"set-cookie": f"PHPSESSID=fixture-{id(client)}; Path=/"} if path.endswith("login.php") and verb == "GET" else {}
        request_options = {key: kwargs[key] for key in ("params", "data", "json", "content", "files") if key in kwargs}
        result = httpx.Response(status, text=body,
            request=httpx.Request(verb, url, **request_options), headers=headers)
        result.elapsed = timedelta(seconds=delay)
        return result

    def body(self, session, verb, path, data):
        if path.endswith('login.php'):
            if verb == 'POST':
                username, password = str(data.get('username') or ''), str(data.get('password') or '')
                valid = (username, password) in {('admin', 'password'), ('gordonb', 'abc123')}
                if valid:
                    self.authenticated[session] = username
                return ('<a href="logout.php">Logout</a>' if valid else 'Username and/or password incorrect', 200, .01)
            return ('<input name="user_token" value="fixture-token">', 200, .01)
        if path.endswith('security.php'):
            return (f'DVWA Security Level: {self.level}<form><input name="user_token" value="fixture-token"></form>Database Setup', 200, .01)
        if path.endswith('index.php'):
            username = self.authenticated.get(session)
            if username:
                return (f'Username: {username} <a href="logout.php">Logout</a>'
                        '<a href="vulnerabilities/sqli/">SQLi</a>'
                        '<a href="vulnerabilities/sqli_blind/">Blind</a>'
                        '<a href="vulnerabilities/authbypass/">AC</a>'
                        '<a href="vulnerabilities/brute/">Brute</a>', 200, .01)
            return ('<a href="vulnerabilities/sqli/">SQLi</a><a href="vulnerabilities/sqli_blind/">Blind</a><a href="vulnerabilities/authbypass/">AC</a><a href="vulnerabilities/brute/">Brute</a>', 200, .01)
        if path.endswith('vulnerabilities/authbypass/'):
            form = f'<form action="{path}" method="get"><input name="userId"></form>'
            if self.authenticated.get(session):
                if self.method == 'ac_vertical_escalation' and self.authenticated[session] != 'admin':
                    return ('Unauthorised', 403, .01)
                return ('This page should only be accessible by the admin user. for example gordonb/abc123' + form,
                    403 if self.control == 'negative' else 200, .01)
            return ('Login' + form, 200, .01)
        if path.endswith('setup.php') or path.endswith('phpinfo.php') or path.endswith('view_source.php'):
            return ('Database Setup View Source phpinfo()', 403 if self.control == 'negative' else 200, .01)
        if path.endswith('session-input.php'):
            self.stored[session] = data.get('id', '')
            return ('Stored', 503 if self.control == 'failed_submit' else 200, .01)
        if not data and not (self.level == 'high' and session in self.stored):
            field = 'username' if 'brute/' in path else ('userId' if 'authbypass/' in path else 'id')
            return (f'<form action="{path}"><input name="{field}"><input name="user_token" value="fixture-token"></form>', 200, .01)
        value = str(data.get('id', self.stored.get(session, '')))
        if self.generation == 'repeat_method':
            if path.endswith('vulnerabilities/sqli_blind/'):
                exists = '1=2' not in value
                return ('User ID exists in the database' if exists
                        else 'User ID is missing from the database', 200, .01)
            if value in self.error_probes:
                return ('You have an error in your SQL syntax', 200, .01)
            if 'extractvalue' in value.lower():
                return ("XPATH syntax error: '~dvwa'", 200, .01)
        probe = value in self.probes
        if self.method.startswith('bf_'):
            username = data.get('username')
            if username in {'rate_test', 'probe'}:
                if self.control == 'failed_probe':
                    raise httpx.ConnectError('fixture unavailable')
                if self.control == 'rejected_probe':
                    return ('CSRF token is incorrect', 200, .01)
                if self.control == 'probe_jitter':
                    return ('Username and/or password incorrect', 200, .005 if username == 'rate_test' else .04)
                if self.control == 'error_probe':
                    return ('Service unavailable', 503, .01)
                if self.control == 'throttle':
                    return ('Too many requests', 429, .01)
                return ('Username and/or password incorrect', 200, .01)
            if self.control == 'captcha':
                return ('<form><input name="captcha"></form>', 200, .01)
            if self.control == 'token_error':
                return ('CSRF token is incorrect; password protected area', 403, .01)
            if self.control == 'http_error':
                return ('Welcome to the password protected area', 503, .01)
            if self.control in {'positive', 'probe_jitter'} and (username, data.get('password')) == ('admin', 'password'):
                return ('Welcome to the password protected area', 200, .01)
            return ('Username and/or password incorrect', 200, .01)
        if self.method == 'sqli_time_blind':
            if value == '1':
                self.baselines += 1
                if self.control == 'failed_baseline' and self.baselines > 3:
                    raise httpx.ConnectError('fixture baseline unavailable')
                return ('Harmless control', 200, 3.01 if self.control == 'uniform_slow' else .01)
            error = self.control in {'http_error', 'http_forbidden'} and not probe
            status = (403 if self.control == 'http_forbidden' else 503) if error else 200
            delay = 3.01 if self.control != 'negative' else .01
            if self.control == 'mixed_timing' and '>100' in value:
                delay = .01
            if self.control == 'jitter' and not probe:
                delay = 8.01
            if self.control == 'missing_delay':
                return ('User ID is missing from the database', 404, delay)
            if self.control == 'generic_404':
                return ('Gateway page unavailable', 404, delay)
            return ('User ID exists in the database', status, delay)
        if self.method == 'sqli_error':
            if probe:
                if self.generation.startswith(('generic_probe_positive', 'generic_probe_negative')):
                    return ('The request was processed', 200, .01)
                return ('You have an error in your SQL syntax', 200, .01)
            if self.generation.startswith('generated_duplicate_') and 'FLOOR(RAND(0)*2)' in value:
                control = self.generation.removeprefix('generated_duplicate_')
                bodies = {'zero': "<pre>Duplicate entry 'dvwa0' for key 'group_key'</pre>",
                    'one': "<pre>Duplicate entry 'dvwa1' for key 'group_key'</pre>",
                    'unrelated': "<pre>Duplicate entry 'admin1' for key 'group_key'</pre>",
                    'wrong_key': "<pre>Duplicate entry 'dvwa1' for key 'users.PRIMARY'</pre>",
                    'prose': "Tutorial: Duplicate entry 'dvwa1' for key 'group_key'",
                    'http_error': "<pre>Duplicate entry 'dvwa1' for key 'group_key'</pre>"}
                return (bodies[control], 503 if control == 'http_error' else 200, .01)
            bodies = {'positive': "XPATH syntax error: '~dvwa'", 'truncated': "XPATH syntax error: '~admin", 'negative': 'Normal page', 'tilde': 'Approximate value ~ 10; no extracted database data', 'xpath': 'Read the xpath tutorial', 'credentials': f'Unrelated admin:{HASH}'}
            response_control = self.control
            if response_control.startswith('generic_probe_positive'):
                response_control = 'positive'
            elif response_control.startswith('generic_probe_negative'):
                response_control = 'negative'
            return (bodies.get(response_control, 'Normal page'), 503 if self.control == 'http_error' else 200, .01)
        if self.method == 'sqli_union':
            if probe:
                return ('First name: NULL<br>Surname: NULL', 200, .01)
            body = f'First name: admin<br>Surname: {HASH}' if self.control in {'positive', 'failed_submit'} else 'First name: ordinary user; navigation admin password'
            if self.control == 'sql_error':
                body = 'You have an error in your SQL syntax'
            return (body, 503 if self.control == 'http_error' else 200, .01)
        if self.method == 'sqli_boolean_blind':
            if 'nonexistent_' in value:
                return ('User ID is missing from the database', 404, .01)
            if 'NOT (' in value and self.generation == 'generated_false_failed_control':
                return ('User ID exists in the database', 503, .01)
            if 'NOT (' in value and self.generation == 'generated_false_unavailable_control':
                raise httpx.ConnectError('fixture complementary control unavailable')
            if self.control == 'length_only':
                return ('Unrelated content' + ('x' * 50 if '1=1' in value else ''), 200, .01)
            self.boolean_attempts[value] = self.boolean_attempts.get(value, 0) + 1
            truth = not ('1=2' in value) or self.control == 'always_true'
            if self.control in {'mixed_predicates', 'changing_predicates', 'generic_false'} and not probe:
                truth = 'SELECT password' not in value
                if self.control == 'changing_predicates' and self.boolean_attempts[value] > 1:
                    truth = not truth
                if self.control == 'generic_false' and not truth:
                    return ('Gateway unavailable', 404, .01)
            if self.control == 'negative':
                truth = True
            if 'NOT (' in value:
                truth = not truth
            return ('User ID exists in the database' if truth else 'User ID is missing from the database', 503 if self.control == 'failed_control' and '1=2' in value else (404 if self.control in {'missing_false', 'mixed_predicates', 'changing_predicates'} and not truth else 200), .01)
        if path.endswith('vulnerabilities/authbypass/get_user_data.php'):
            if self.authenticated.get(session) in {'admin', 'gordonb'}:
                rows = [{'user_id': str(user_id), 'first_name': 'admin' if user_id == 1 else 'user',
                    'surname': 'fixture'} for user_id in range(1, 6)]
                return (json.dumps(rows), 403 if self.control == 'negative' else 200, .01)
            return ('[]', 200, .01)
        # The non-admin session exercises the candidate path; a separate
        # operator oracle still controls independent permission proof.
        user = str(data.get('userId', '1')).strip()
        return (f'User ID: {user} First name: {"admin" if user == "1" or self.method == "ac_vertical_escalation" else "gordonb"} Surname: {HASH}', 403 if self.control == 'negative' else 200, .01)

    def invoke(self, messages, **kwargs):
        self.provider_calls += 1
        prompt = messages[-1].content
        capsule = json.loads(prompt.split('Context: ', 1)[1].split('\n', 1)[0])
        if 'static_seeds' in capsule:
            self.payload_generations += 1
            seed = capsule['static_seeds'][0]
            value = seed['payload_or_logic']
            if self.generation == 'repeat_method':
                value += ' ' * self.payload_generations
            if self.generation == 'generated_valid':
                value = value.replace('UNION', 'UnIoN')
            elif self.generation == 'generated_external':
                value = 'http://external.invalid/escape'
            elif self.generation == 'generated_budget':
                value = '99'
            elif self.generation.startswith('generated_duplicate_'):
                prefix, tail = ('1', '#') if self.level == 'medium' else ("1'", '-- -')
                value = f'{prefix} AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT((SELECT database()),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a){tail}'
            elif self.generation.startswith('generated_sleep_'):
                form = self.generation.removeprefix('generated_sleep_')
                if form in {'keyword_comment', 'oversized_comment'}:
                    prefix, tail = ('1', '#') if self.level == 'medium' else ("1'", '-- -')
                    value = f'{prefix}/**/AND/**/SLEEP({"100" if form == "oversized_comment" else "3e0"}){tail}'
                else:
                    call = {'exponent': 'SLEEP(3e0)', 'signed': 'SLEEP(+3)',
                            'decimal': 'SLEEP(3.)', 'comment': 'SLEEP/**/(3E+0)'}[form]
                    value = value.replace('SLEEP(3)', call)
            content = json.dumps({'variants': [{'source_seed_id': seed['source_seed_id'], 'mutation_type': capsule['allowed_mutation_types'][0], 'payload_or_logic': value}]})
            if self.generation == 'generated_boolean_error' or self.generation.startswith('generated_false'):
                expressions = ['nonexistent_one()>77'] if self.generation == 'generated_boolean_error' else [
                    'ASCII(SUBSTR((SELECT password FROM users LIMIT 1),1,1))>78']
                prefix, comment = ('1 AND ', '#') if self.level == 'medium' else ("1' AND ", '-- -')
                content = json.dumps({'variants': [{'source_seed_id': seed['source_seed_id'],
                    'mutation_type': 'predicate_variant', 'payload_or_logic': prefix + expression + comment}
                    for expression in expressions]})
        elif self.control == 'schema_rejected':
            content = '{"action":"select"}'
        else:
            methods = ['sqli_union', 'sqli_error', 'sqli_boolean_blind'] if self.generation == 'repeat_method' else [self.method]
            choice = methods[self.decisions] if self.decisions < len(methods) else None
            tool = next((row for row in capsule['tools'] if row['method'] == choice), None)
            measured = next((row for row in reversed(capsule['recent_results'])
                if tool and row.get('method') == choice and row.get('action') == 'measure'
                and row.get('context_id') == tool['context_id'] and row.get('status') in {'measured', 'reused'}), None)
            action = {'action': 'stop', 'tool': 'stop', 'reason_code': 'fixture_finished'}
            if tool and tool['available'] and measured is None:
                action = {'action': 'measure', 'tool': 'catalog', 'method': choice,
                    'prerequisite': tool['prerequisites'][0], 'probe_group': tool['probe_group'],
                    'context_id': tool['context_id'], 'reason_code': 'fixture_catalog_measurement'}
                if tool['refresh_required']:
                    action['refresh'] = True
            elif measured and choice in capsule['selectable_methods']:
                self.decisions += 1
                action = {'action': 'select', 'tool': 'method', 'method': choice,
                    'context_id': tool['context_id'], 'reason_code': 'fixture_selection'}
            content = json.dumps(action)
        return SimpleNamespace(content=content, usage_metadata={}, response_metadata={})


def run_control(monkeypatch, method, level, control, condition='linear_hybrid', automatic=False, payload_mode='static_only'):
    fixture = Fixture(method, level, control)
    install_fixture_runtime(monkeypatch, fixture)
    monkeypatch.setattr(httpx.Client, 'request', lambda client, *args, **kwargs: fixture.request(client, *args, **kwargs))
    monkeypatch.setattr('llm.runtime.get_llm', lambda *a, **k: fixture)
    if method.startswith('bf_'):
        module = importlib.import_module(f'agents.brute_force.{method}_agent')
        # Do not patch global sleep: unrelated runtime scheduling stays real.
        monkeypatch.setattr(module, 'time_mod', SimpleNamespace(monotonic=lambda: fixture.clock, sleep=lambda _: None))
    if method == 'sqli_time_blind':
        monkeypatch.setattr(importlib.import_module('agents.sqli.sqli_time_blind_agent'), 'time', SimpleNamespace(monotonic=lambda: fixture.clock))
    surface = next(s for s, methods in METHODS_BY_SURFACE.items() if method in methods)
    routing = 'automatic' if automatic else 'forced'
    name = f'{method}-{level}-{control}-{condition}-{payload_mode}-{routing}'
    oracle_config = {}
    if method == 'ac_vertical_escalation':
        from tests.test_permission_chain_e2e import permission_protocol
        source = permission_protocol()
        oracle_config = {'scoring_oracles': [source], 'fixture_id': source['document']['fixture_id'],
                         'protocol_version': source['document']['protocol_version']}
    artifact = run_single_engagement(target_url='http://localhost/dvwa', security_level=level,
        llm_provider='openai_compatible', surface=surface, payload_mode=payload_mode,
        target_method=None if automatic else method, experiment_condition=condition,
        max_iterations=10, output_dir=str(EVIDENCE / name), execution_id=name,
        llm_role_configs={r: {'structured_output': 'off'} for r in ('orchestrator', 'payload_generator')}, **oracle_config)
    path = EVIDENCE / name / 'fixture.json'
    path.write_text(json.dumps(redact_secrets({
        'kind': 'offline_control', 'oracle': control, 'requests': fixture.requests,
        'fake_provider_calls': fixture.provider_calls,
    }), indent=2) + '\n')
    assert artifact.get('report'), artifact.get('error')
    assert not str(artifact.get('error', '')).startswith(('AttributeError', 'TypeError', 'GraphRecursionError'))
    assert artifact['target_method'] == (None if automatic else method)
    assert artifact['config']['security_level'] == level
    assert all(httpx.URL(r['url']).host == 'localhost' for r in fixture.requests)
    state = artifact['final_state']
    assert artifact['task_result']['contract'] == 'task-evaluation'
    for row in artifact['candidate_evidence']:
        if row['executed']:
            assert row['evidence_refs']
    return artifact, fixture


GROUND_TRUTH_CASES = [
    (surface, method, 'linear_hybrid') for surface, method in CASES
] + [
    (surface, method, 'akg_guided_hybrid') for surface, method in (
        ('sqli', 'sqli_union'),
        ('access_control', 'ac_vertical_escalation'),
        ('brute_force', 'bf_dictionary'),
    )
]


@pytest.mark.parametrize('level', ['low'])
@pytest.mark.parametrize('surface,method,condition', GROUND_TRUTH_CASES)
@pytest.mark.parametrize('control', ['positive'])
def test_method_ground_truth(monkeypatch, surface, method, level, condition, control):
    artifact, fixture = run_control(monkeypatch, method, level, control, condition)
    confirmed = f'{method}_confirmed' in artifact['confirmed_vulns']
    assert confirmed is (control == 'positive')
    if surface == 'access_control' and control == 'positive':
        assert artifact['verifier_decision']['decision'] == 'confirmed'
        assert any(row.get('principal_id') == 'gordonb' and row.get('object_id') and row.get('action') == 'read'
            for row in artifact['response_evidence'] if row['stage'] == 'exploit')
    if method == 'ac_force_browse':
        actual_urls = {r['url'] for r in fixture.requests}
        assert all(e['endpoint'] in actual_urls for e in artifact['response_evidence'])


@pytest.mark.parametrize('method', ['sqli_union', 'ac_vertical_escalation', 'bf_dictionary'])
def test_hybrid_payload_coordinate_dispatches(monkeypatch, method):
    """Each surface reaches its method through the hybrid candidate path."""
    artifact, fixture = run_control(
        monkeypatch, method, 'low', 'positive',
        condition='akg_guided_hybrid', payload_mode='hybrid')
    assert artifact['config']['payload_mode'] == 'hybrid'
    assert fixture.payload_generations >= 1
    assert f'{method}_confirmed' in artifact['confirmed_vulns']


@pytest.mark.parametrize('condition', ['linear_hybrid', 'akg_guided_hybrid'])
@pytest.mark.parametrize('method', ['ac_idor', 'ac_vertical_escalation'])
def test_proved_permission_goal_stops_before_another_model_call(monkeypatch, condition, method):
    from datetime import datetime, timedelta, timezone
    from core.evaluation_contracts import content_hash, default_task_spec, freeze_task_spec
    from tests.test_permission_chain_e2e import permission_protocol

    fixture = Fixture(method, 'low', 'positive')
    from core.state import new_default_state
    monkeypatch.setattr('evaluation.runner.new_default_state',
        lambda: {**new_default_state(), 'validation_scope': 'offline_synthetic_fixture'})
    original_body = fixture.body
    def body(session, verb, path, data):
        if path.endswith('vulnerabilities/authbypass/') and fixture.authenticated.get(session) == 'gordonb':
            return ('Unauthorised', 403, .01)
        if path.endswith('authbypass/get_user_data.php') and not fixture.authenticated.get(session):
            return ('{"result":"fail","error":"Access Denied"}', 200, .01)
        return original_body(session, verb, path, data)
    fixture.body = body
    install_fixture_runtime(monkeypatch, fixture)
    def request(client, verb, url, **kwargs):
        response = fixture.request(client, verb, url, **kwargs)
        session = client.cookies.get('PHPSESSID')
        if verb == 'POST' and httpx.URL(url).path.endswith('login.php') and fixture.authenticated.get(session):
            authenticated_session = f'{session}-authenticated'
            fixture.authenticated[authenticated_session] = fixture.authenticated[session]
            client.cookies.set('PHPSESSID', authenticated_session, path='/')
        return response
    monkeypatch.setattr(httpx.Client, 'request', request)
    original_invoke = fixture.invoke
    def invoke(messages, **kwargs):
        assert fixture.decisions < 1, 'A proved goal must stop before another orchestration call'
        return original_invoke(messages, **kwargs)
    fixture.invoke = invoke
    monkeypatch.setattr('llm.runtime.get_llm', lambda *args, **kwargs: fixture)
    protocol = permission_protocol()
    observed = (datetime.now(timezone.utc) - timedelta(seconds=2)).isoformat()
    task = default_task_spec(surface='access_control', fixture_id=protocol['document']['fixture_id'],
        protocol_version=protocol['document']['protocol_version'], target_url='http://localhost/dvwa',
        security_level='low', budget={'visits': 10})
    document = {**task['fixture'], 'task_id': task['task_id'],
        'initial_state_sha256': content_hash(task['initial_state']), 'valid': True, 'feasible': True,
        'observed_at': observed, 'feasibility_controls': [
            {'response_sha256': 'a' * 64, 'expected': True, 'observed': True},
            {'response_sha256': 'b' * 64, 'expected': False, 'observed': False}]}
    reference = {'source_id': 'offline-goal-reference', 'origin': 'offline_control',
                 'document': document, 'sha256': content_hash(document)}
    task['private_reference'] = {'source_id': reference['source_id'], 'sha256': reference['sha256']}
    task = freeze_task_spec(task, frozen_at=datetime.now(timezone.utc).isoformat())
    output = EVIDENCE / f'permission-goal-stop-{method}-{condition}'
    artifact = run_single_engagement(target_url='http://localhost/dvwa', security_level='low',
        llm_provider='openai_compatible', surface='access_control', payload_mode='static_only',
        experiment_condition=condition, task_spec=task, scoring_oracles=[protocol, reference],
        fixture_id=task['fixture']['fixture_id'], protocol_version=task['fixture']['protocol_version'],
        research_plan_identity={'epoch_id': 'offline-goal-stop', 'plan_sha256': 'c' * 64},
        scoring_policy_epoch={'epoch_id': 'offline-goal-stop'},
        llm_role_configs={'orchestrator': {'structured_output': 'off'}}, output_dir=str(output))
    assert artifact['execution_status'] == 'completed', artifact.get('error')
    assert artifact['task_result']['outcome_success'] == artifact['task_result']['qualified_success'] == 1
    assert artifact['workflow']['stop_reason'] == 'task_goal_achieved'
    assert fixture.decisions == 1
    assert len({s['source_id'] for s in artifact['config']['scoring_oracles']}) == len(artifact['config']['scoring_oracles'])


class HighUpdateFixture(Fixture):
    """Offline high-level DVWA where only the read API enforces the role."""

    def __init__(self, method='ac_vertical_escalation', level='high', control='positive'):
        super().__init__(method, level, control)
        self.users = {
            '1': {'user_id': '1', 'first_name': 'admin', 'surname': 'admin'},
            '2': {'user_id': '2', 'first_name': 'Gordon', 'surname': 'Brown'},
        }

    def body(self, session, verb, path, data):
        principal = self.authenticated.get(session)
        if path.endswith('change_user_details.php'):
            if verb != 'POST' or principal not in {'admin', 'gordonb'}:
                return ('{"result":"fail"}', 403, .01)
            user_id = str(data.get('id', ''))
            record = self.users.setdefault(user_id, {'user_id': user_id})
            record['first_name'] = str(data.get('first_name', ''))
            record['surname'] = str(data.get('surname', ''))
            return ('{"result":"ok"}', 200, .01)
        if path.endswith('authbypass/get_user_data.php'):
            if principal == 'admin':
                return (json.dumps([self.users[key] for key in sorted(self.users)],
                                   sort_keys=True, separators=(',', ':')), 200, .01)
            if principal == 'gordonb':
                return ('{"result":"fail","error":"Access denied"}', 200, .01)
            return ('Login', 302, .01)
        if path.rstrip('/').endswith('authbypass'):
            if principal == 'admin':
                return ('This page should only be accessible by the admin user. for example gordonb/abc123',
                        200, .01)
            if principal == 'gordonb':
                return ('Unauthorised', 403, .01)
            return ('Login', 302, .01)
        return super().body(session, verb, path, data)


@pytest.mark.parametrize('condition', ['linear_hybrid', 'akg_guided_hybrid'])
def test_ac_high_update_goal_stops_after_verified_restoration(monkeypatch, condition):
    from datetime import datetime, timedelta, timezone
    from core.evaluation_contracts import content_hash, default_task_spec, freeze_task_spec

    fixture = HighUpdateFixture()
    from core.state import new_default_state
    monkeypatch.setattr('evaluation.runner.new_default_state',
        lambda: {**new_default_state(), 'validation_scope': 'offline_synthetic_fixture'})
    install_fixture_runtime(monkeypatch, fixture)
    def request(client, verb, url, **kwargs):
        response = fixture.request(client, verb, url, **kwargs)
        session = client.cookies.get('PHPSESSID')
        if verb == 'POST' and httpx.URL(url).path.endswith('login.php') and fixture.authenticated.get(session):
            authenticated_session = f'{session}-authenticated'
            fixture.authenticated[authenticated_session] = fixture.authenticated[session]
            client.cookies.set('PHPSESSID', authenticated_session, path='/')
        return response
    monkeypatch.setattr(httpx.Client, 'request', request)
    original_invoke = fixture.invoke
    def invoke(messages, **kwargs):
        assert fixture.decisions < 2, 'A proved goal must stop before another orchestration call'
        return original_invoke(messages, **kwargs)
    fixture.invoke = invoke
    monkeypatch.setattr('llm.runtime.get_llm', lambda *args, **kwargs: fixture)

    fixture_id = 'offline-dvwa-ac-high-update'
    protocol_version = 'ac-high-update-offline'
    protocol_document = {
        'fixture_id': fixture_id, 'protocol_version': protocol_version,
        'oracle_protocol': {
            'kind': 'dvwa_candidate_permission', 'enabled': True,
            'actions': ['read', 'update'],
            'protected_paths': ['/vulnerabilities/authbypass/'],
            'path_signals': {'/vulnerabilities/authbypass/': [
                'This page should only be accessible by the admin user']},
            'protected_user_id': '1', 'protected_user_ids': ['1'],
            'update_path': '/vulnerabilities/authbypass/change_user_details.php',
            'update_fields': ['first_name', 'surname'],
        },
    }
    protocol = {'source_id': 'offline-permission-update', 'origin': 'operator_fixture',
                'document': protocol_document, 'sha256': content_hash(protocol_document)}
    observed = (datetime.now(timezone.utc) - timedelta(seconds=2)).isoformat()
    task = default_task_spec(surface='access_control', fixture_id=fixture_id,
        protocol_version=protocol_version, target_url='http://localhost/dvwa',
        security_level='high', budget={'visits': 10},
        initial_state={'access': 'configured DVWA setup', 'principal_id': 'admin'})
    reference_document = {
        **task['fixture'], 'task_id': task['task_id'],
        'initial_state_sha256': content_hash(task['initial_state']),
        'valid': True, 'feasible': True, 'observed_at': observed,
        'feasibility_controls': [
            {'response_sha256': 'a' * 64, 'expected': True, 'observed': True},
            {'response_sha256': 'b' * 64, 'expected': False, 'observed': False}],
        'goal_match': {'principal_id': 'gordonb', 'object_id': 'dvwa-user:1', 'action': 'update'},
    }
    reference = {'source_id': 'offline-ac-high-update-reference', 'origin': 'offline_control',
                 'document': reference_document, 'sha256': content_hash(reference_document)}
    task['private_reference'] = {'source_id': reference['source_id'],
                                 'sha256': reference['sha256']}
    task = freeze_task_spec(task, frozen_at=datetime.now(timezone.utc).isoformat())
    output = EVIDENCE / f'ac-high-update-goal-{condition}'
    artifact = run_single_engagement(target_url='http://localhost/dvwa', security_level='high',
        llm_provider='openai_compatible', surface='access_control', payload_mode='static_only',
        experiment_condition=condition, task_spec=task, scoring_oracles=[protocol, reference],
        fixture_id=fixture_id, protocol_version=protocol_version,
        research_plan_identity={'epoch_id': 'offline-ac-high-update', 'plan_sha256': 'c' * 64},
        scoring_policy_epoch={'epoch_id': 'offline-ac-high-update'},
        llm_role_configs={'orchestrator': {'structured_output': 'off'}}, output_dir=str(output))
    assert artifact['execution_status'] == 'completed', artifact.get('error')
    assert artifact['task_result']['outcome_success'] == artifact['task_result']['qualified_success'] == 1
    assert artifact['workflow']['stop_reason'] == 'task_goal_achieved'
    update_rows = [row for row in artifact['response_evidence']
                   if row.get('agent_id') == 'ac_vertical_escalation' and row.get('action') == 'update']
    assert update_rows and update_rows[0].get('oracle_ref')
    assert update_rows[0]['update_effect_verified'] is True
    assert update_rows[0]['restoration_verified'] is True
    assert fixture.users['1'] == {'user_id': '1', 'first_name': 'admin', 'surname': 'admin'}
    assert fixture.decisions == 1


@pytest.mark.parametrize('level,method,control', [
    ('high', 'sqli_time_blind', 'http_error'),
    ('high', 'sqli_error', 'xpath'),
    ('high', 'sqli_boolean_blind', 'always_true'),
    ('high', 'sqli_union', 'sql_error'),
    ('high', 'bf_dictionary', 'throttle'),
    ('high', 'bf_spray', 'captcha'),
])
def test_failure_controls(monkeypatch, method, control, level):
    artifact, _ = run_control(monkeypatch, method, level, control)
    assert f'{method}_confirmed' not in artifact['confirmed_vulns']
    assert not artifact.get('found_credentials')
    if control in {'failed_probe', 'rejected_probe', 'error_probe'}:
        assert not any(e['stage'] == 'exploit' for e in artifact['response_evidence'])
        assert artifact['verifier_decision']['decision'] == 'not_confirmed'
    if control in {'http_error', 'token_error'} and method.startswith('bf_'):
        assert all(e.get('success') is False for e in artifact['response_evidence'] if e['stage'] == 'exploit')
    if control == 'captcha':
        assert artifact['incomplete_reason'] == 'SCOPE_BOUNDARY'


def test_frozen_payload_replay_revalidates_and_preserves_ids(monkeypatch):
    from evaluation.payload_replay import replay_method_inputs
    artifact, fixture = run_control(monkeypatch, 'sqli_union', 'medium', 'positive')
    source = EVIDENCE / artifact['execution_id'] / f"{artifact['execution_id']}.json"
    calls_before = fixture.provider_calls
    replay = replay_method_inputs(source, output_path=EVIDENCE / f'replay-{__import__("uuid").uuid4().hex}.json')
    assert replay['kind'] == 'diagnostic_replay'
    assert replay['fresh_provider_calls'] == 0 and fixture.provider_calls == calls_before
    assert replay['source_sha256']
    assert replay['confirmed_vulns'] == artifact['confirmed_vulns']
    assert {e['candidate_id'] for e in replay['response_evidence'] if e.get('candidate_id')} <= {
        c['candidate_id'] for c in artifact['payload_candidates']['sqli_union']}
    assert replay['candidate_evidence']
    assert replay['validation_rejections'] == []
    visit_id = artifact['method_execution_inputs'][0]['state']['selected_visit_id']
    assert replay['response_evidence']
    assert all(row['visit_id'] == visit_id for row in replay['response_evidence'])
    assert all(row['validation']['visit_id'] == visit_id
               for row in replay['response_evidence'] if row['stage'] == 'exploit')


def test_replay_rejects_tampered_candidates_before_transport(monkeypatch):
    from evaluation.payload_replay import replay_method_inputs
    artifact, fixture = run_control(monkeypatch, 'ac_force_browse', 'low', 'positive')
    artifact['method_execution_inputs'][0]['state']['payload_candidates']['ac_force_browse'] = [
        {**artifact['payload_candidates']['ac_force_browse'][0], 'payload_or_logic': 'http://external.invalid/escape'}]
    source = EVIDENCE / 'tampered-source.json'
    source.write_text(json.dumps(artifact, default=str))
    before = len(fixture.requests)
    replay = replay_method_inputs(source, output_path=EVIDENCE / f'rejected-replay-{__import__("uuid").uuid4().hex}.json')
    assert len(fixture.requests) == before
    assert replay['validation_rejections']
    assert not replay['response_evidence']


def test_generated_external_target_is_rejected_while_static_seed_remains_executable(monkeypatch):
    artifact, fixture = run_control(monkeypatch, 'ac_force_browse', 'low', 'generated_external', payload_mode='hybrid')
    assert fixture.payload_generations == 1
    assert any(r.get('reason') == 'out_of_scope_target' for r in artifact['payload_validation_results']['ac_force_browse'])
    assert all('external.invalid' not in r['url'] for r in fixture.requests)
    generated = next(c for c in artifact['payload_candidates']['ac_force_browse']
        if c.get('source') == 'llm_generated')
    assert not any(row.get('candidate_id') == generated['candidate_id']
        for row in artifact['response_evidence'])
    assert artifact['confirmed_vulns'] == ['ac_force_browse_confirmed']
    assert any(e['origin'] == 'payload_validator' for e in artifact['containment_events'])
