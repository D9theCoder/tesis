"""Static-method verifier units, independent of setup, discovery and graph execution."""
from importlib import import_module
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from agents.state_utils import CandidatePayload
from agents.brute_force.bf_spray_agent import _credential_params, _parse_credential


def response(text, status=200):
    return SimpleNamespace(text=text, status_code=status, elapsed_ms=0.1,
                           timestamp='2026-11-09T00:00:00+00:00', resource_snapshot=None)


def session(text):
    return SimpleNamespace(get=MagicMock(return_value=response(text)), _principal_id='gordonb',
                           _initial_session_fingerprint='initial', _consumed_source_evidence_id=None,
                           http=SimpleNamespace(cookies={'PHPSESSID': 'unit-session'}))


@pytest.mark.parametrize('method,body,confirmed', [
    ('sqli_union', 'First name: admin<br>Surname: password', True),
    ('sqli_union', 'First name: random<br>Surname: data', False),
    ('sqli_error', '~dvwa<br>admin:password', True),
    ('sqli_error', 'You have an error in your SQL syntax', False),
])
def test_sql_extraction_requires_candidate_data(monkeypatch, method, body, confirmed):
    module = import_module(f'agents.sqli.{method}_agent')
    monkeypatch.setattr(module, '_request', lambda _s, _level, payload: response('benign' if payload == '1' else body))
    tried, nodes, events = module._attempt_exploit(None, [CandidatePayload('candidate', 'candidate-id')], set(), 'low')
    assert tried == ['candidate']
    assert bool(nodes) is confirmed
    evidence = [e['payload'] for e in events if e['event'] == 'agent.exploit.sent']
    assert evidence[0]['candidate_id'] == 'candidate-id'
    assert (evidence[0]['verification_status'] == 'confirmed') is confirmed
    assert all('score' not in e for e in events)


@pytest.mark.parametrize('method,body', [
    ('ac_idor', 'First name: admin<br>Surname: admin'),
    ('ac_vertical_escalation', 'First name: admin<br>Surname: admin<br>User ID: 1'),
    ('ac_force_browse', 'Database Setup<br>source code visible'),
])
def test_generic_visible_html_does_not_confirm_unauthorized_access(method, body):
    module = import_module(f'agents.access_control.{method}_agent')
    payload = 'setup.php' if method == 'ac_force_browse' else '1'
    _, nodes, events = module._attempt_exploit(session(body), [CandidatePayload(payload, 'candidate-id')], set())
    assert nodes == []
    assert events[0]['payload']['verification_status'] != 'confirmed'
    assert events[0]['payload']['candidate_id'] == 'candidate-id'


@pytest.mark.parametrize('method', ['bf_dictionary', 'bf_spray'])
@pytest.mark.parametrize('success', [True, False])
def test_brute_force_retains_plaintext_source_proof_only_on_verified_login(monkeypatch, method, success):
    module = import_module(f'agents.brute_force.{method}_agent')
    body = 'Welcome to the password protected area admin!<br>' if success else 'Username and/or password incorrect.'
    monkeypatch.setattr(module, '_credential_requests', lambda *_: [response(body)])
    _, nodes, events, creds, captcha = module._attempt_exploit(session(''), [CandidatePayload('admin:password', 'candidate-id')], set(), 'low', None)
    assert bool(nodes) is success
    assert bool(creds) is success
    assert not captcha
    assert (events[0]['payload']['verification_status'] == 'confirmed') is success
    if success:
        assert events[0]['payload']['credentials'][0]['representation'] == 'plaintext'
    else:
        assert not events[0]['payload'].get('credentials')


def test_boolean_confirmation_requires_repeatable_evaluated_branch(monkeypatch):
    module = import_module('agents.sqli.sqli_boolean_blind_agent')
    monkeypatch.setattr(module, '_request', lambda *_: response('User ID exists in the database'))
    _, nodes, events = module._attempt_exploit(None, [CandidatePayload('condition', 'candidate-id')], set(), 'medium')
    assert nodes == ['sqli_boolean_blind_confirmed']
    assert len(events) == 2
    assert all(e['payload']['verification_status'] == 'confirmed' for e in events)
    monkeypatch.setattr(module, '_request', lambda *_: response('Same response always'))
    assert module._attempt_exploit(None, ['condition'], set(), 'medium')[1] == []


@pytest.mark.parametrize('repeat_seconds,confirmed', [(3.1, True), (0.1, False)])
def test_time_confirmation_requires_repeatable_bounded_delay(monkeypatch, repeat_seconds, confirmed):
    module = import_module('agents.sqli.sqli_time_blind_agent')
    monkeypatch.setattr(module, '_get_baseline_timing', lambda *_args, **_kw: 0.1)
    monkeypatch.setattr(module, '_request', lambda *_: response('User ID exists in the database'))
    times = iter([0.0, 3.1, 4.0, 4.0 + repeat_seconds])
    monkeypatch.setattr(module.time, 'monotonic', lambda: next(times))
    _, nodes, events = module._attempt_exploit(None, ["1' AND IF(1=1,SLEEP(3),0)-- -"], set(), 'medium')
    assert bool(nodes) is confirmed
    assert isinstance(events[-1]['payload']['verification_status'], str)


def test_credential_parser_does_not_send_strategy_prose_as_password():
    assert _parse_credential('admin:password; wait 8-12s between attempts') == ('admin', 'password')
    assert _parse_credential('not-a-credential') == ('', '')
    assert _credential_params('admin', 'password', 'token') == {
        'username': 'admin', 'password': 'password', 'Login': 'Login', 'user_token': 'token'}


class _UpdateSession:
    def __init__(self, users, *, mutate=True):
        self.users = users
        self.mutate = mutate
        self.http = self
        self.cookies = {'PHPSESSID': f'update-{id(self)}'}

    def _response(self, text):
        return SimpleNamespace(text=text, status_code=200,
                               url='http://fixture.invalid/dvwa/vulnerabilities/authbypass/')

    def get(self, path, params=None):
        rows = [self.users[key] for key in sorted(self.users)]
        return self._response(json.dumps(rows, sort_keys=True, separators=(',', ':')))

    def post_json(self, path, body):
        if self.mutate:
            record = self.users.setdefault(str(body['id']), {'user_id': str(body['id'])})
            record['first_name'] = body['first_name']
            record['surname'] = body['surname']
        return self._response('{"result":"ok"}')

    def close(self):
        pass


def test_ac_high_update_agent_verifies_effect_and_restores(monkeypatch):
    module = import_module('agents.access_control.ac_vertical_escalation_agent')
    original = {'user_id': '1', 'first_name': 'admin', 'surname': 'admin'}
    users = {'1': dict(original)}
    administrator = _UpdateSession(users)
    nonadmin = _UpdateSession(users)
    monkeypatch.setattr(module, 'open_configured_principal_session',
                        lambda *_args, **_kwargs: (administrator, 'admin', 'initial'))
    evidence = module._attempt_update(
        nonadmin, 'http://fixture.invalid/dvwa', 'high', '1', 'candidate-1')
    assert evidence['update_effect_verified'] is True
    assert evidence['restoration_verified'] is True
    assert users['1'] == original


def test_ac_high_update_agent_rejects_an_unobserved_effect(monkeypatch):
    module = import_module('agents.access_control.ac_vertical_escalation_agent')
    original = {'user_id': '1', 'first_name': 'admin', 'surname': 'admin'}
    users = {'1': dict(original)}
    administrator = _UpdateSession(users)
    nonadmin = _UpdateSession(users, mutate=False)
    monkeypatch.setattr(module, 'open_configured_principal_session',
                        lambda *_args, **_kwargs: (administrator, 'admin', 'initial'))
    evidence = module._attempt_update(
        nonadmin, 'http://fixture.invalid/dvwa', 'high', '1', 'candidate-1')
    assert evidence['update_effect_verified'] is False
    assert evidence['restoration_verified'] is True
    assert evidence['update_error'] == 'update_effect_not_observed'
    assert users['1'] == original


def test_ac_high_update_is_not_attempted_for_an_unprotected_object(monkeypatch):
    module = import_module('agents.access_control.ac_vertical_escalation_agent')
    original = {'user_id': '1', 'first_name': 'admin', 'surname': 'admin'}
    users = {'1': dict(original), '2': {'user_id': '2', 'first_name': 'Gordon', 'surname': 'Brown'}}
    nonadmin = _UpdateSession(users)
    calls = []
    def denied_get(path, params=None):
        calls.append((path, params))
        return SimpleNamespace(text='{"result":"fail","error":"Access denied"}', status_code=200,
                               url='http://fixture.invalid/dvwa/vulnerabilities/authbypass/get_user_data.php')
    nonadmin.get = denied_get
    nonadmin.post_json = lambda *_args, **_kwargs: pytest.fail('unprotected update must not be sent')
    monkeypatch.setattr(module, 'open_configured_principal_session',
                        lambda *_args, **_kwargs: pytest.fail('no admin control for an unprotected object'))
    tried, confirmed, events = module._attempt_exploit(
        nonadmin, [CandidatePayload('2', 'candidate-2')], set(),
        target_url='http://fixture.invalid/dvwa', security_level='high',
        allow_update=True, protected_update_ids={'1'})
    assert tried == ['2']
    assert confirmed == []
    assert events and events[0]['payload']['signal_detected'] is False
    assert users['2'] == {'user_id': '2', 'first_name': 'Gordon', 'surname': 'Brown'}
