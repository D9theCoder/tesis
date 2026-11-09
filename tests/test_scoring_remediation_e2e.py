"""Scoring failure controls declared before remediation; external I/O only is faked.

Inventory: results/validation/scoring-remediation-2026-09-29/failure-inventory.json.
Each control retains graph inputs, transport receipts, decisions and real exports.
"""
import json
import os
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

pytestmark = pytest.mark.e2e

from core.graph_builder import build_framework
from core.knowledge_graph import AttackKnowledgeGraph
from core.state import METHODS_BY_SURFACE
from evaluation.scoring_evidence import candidate_evidence_rows
from evaluation.reporter import write_json_report
from evaluation.runner import run_single_engagement
from llm.runtime import LLMRuntime
from tests.test_method_agents_e2e import Fixture


ROOT = Path(os.environ.get('TESIS_EXECUTION_CONTROL_EVIDENCE', 'results/validation/task-execution-evidence'))




class ScoringFixture(Fixture):
    def __init__(self, method, control):
        super().__init__(method, 'low', 'positive')
        self.scoring_control = control
        if control == 'mixed_candidates':
            self.generation = 'generated_valid'
        self.union_exploits = []
        from foundation.payload_library import PayloadLibrary
        static_union = next(c['payload_or_logic'] for c in PayloadLibrary().load_seed_candidates(method, 'low') if c['stage'] == 'exploit')
        # The fixture's generated_valid mutation uppercases UNION. Under the
        # frozen generated-first order it executes first, so it is the genuine
        # verified negative and the static seed behind it is the fallback that
        # succeeds.
        self.failed_union = static_union.replace('UNION', 'UnIoN')

    def invoke(self, messages, **kwargs):
        if self.scoring_control == 'invalid_json':
            self.provider_calls += 1
            return SimpleNamespace(content='{', usage_metadata={}, response_metadata={})
        if self.scoring_control == 'provider_timeout':
            self.provider_calls += 1
            raise httpx.ReadTimeout('offline timeout')
        return super().invoke(messages, **kwargs)

    def body(self, session, verb, path, data):
        if 'brute/' in path:
            method = self.method
            self.method = 'bf_dictionary'
            try:
                if self.scoring_control == 'failed_chain':
                    self.control = 'negative'
                return super().body(session, verb, path, data)
            finally:
                self.method = method
                self.control = 'positive'
        result = super().body(session, verb, path, data)
        if path.endswith('index.php'):
            return (result[0] + '<a href="vulnerabilities/sqli/">SQLi page</a>'
                + '<a href="https://external.invalid/vulnerabilities/sqli/">External</a>', *result[1:])
        if self.scoring_control == 'discarded_form' and path.endswith('vulnerabilities/sqli/') and not data:
            return (result[0] + '<form action="https://external.invalid/submit"><input name="id"></form>', *result[1:])
        value = str(data.get('id', ''))
        if self.method == 'sqli_union' and value and value not in self.probes:
            self.union_exploits.append(value)
            if self.control == 'negative':
                return ('No extraction evidence', 200, .01)
            if self.scoring_control == 'mixed_candidates' and value == self.failed_union:
                # A genuine verified-negative candidate: neutral page, no SQL
                # error/extraction signal. The agent's generic exploit receipt
                # records HTTP completion separately from signal_detected.
                return ('No extraction evidence', 200, .01)
            if self.scoring_control in {'plaintext_chain', 'failed_chain'}:
                return ('First name: admin<br>Surname: password', 200, .01)
        return result


class FixtureRuntime(LLMRuntime):
    """Runtime-compatible fixture: no provider dispatch, real call records."""

    def __init__(self, fixture):
        super().__init__(max_concurrency=1)
        self.fixture = fixture

    def invoke(self, *, context, role, system_message, user_message, schema=None,
               schema_version=None, validator=None, max_tokens=None, evidence_context=None):
        from datetime import datetime, timezone
        from evaluation.scoring_evidence import evidence_hash
        from llm.runtime import LLMCallResult, LLMOutputError
        evidence_context = dict(evidence_context or {})
        call_id = context.next_call_id(role)
        response = None
        try:
            if role == 'orchestrator':
                tools = evidence_context.get('input', {}).get('tools') or []
                selected = next((tool for tool in tools if tool['method'] == self.fixture.method), None)
                done = getattr(self, '_selected_coordinates', set())
                if context.coordinate_id in done or selected is None:
                    action = {'action': 'stop', 'tool': 'stop', 'reason_code': 'declared_fixture_stop'}
                else:
                    unknown = next((key for key in selected['prerequisites'] if selected['status'].get(key) == 'unknown'), None)
                    if unknown:
                        action = {'action': 'measure', 'tool': 'catalog', 'method': selected['method'],
                                  'context_id': selected['context_id'], 'prerequisite': unknown,
                                  'probe_group': selected['probe_group'], 'reason_code': 'declared_fixture_measurement'}
                    elif any(selected['status'].get(key) != 'true' for key in selected['prerequisites']):
                        action = {'action': 'stop', 'tool': 'stop', 'reason_code': 'declared_fixture_prerequisite_unmet'}
                    else:
                        action = {'action': 'select', 'tool': 'method', 'method': selected['method'],
                                  'context_id': selected['context_id'], 'reason_code': 'declared_fixture_selection'}
                        done.add(context.coordinate_id)
                        self._selected_coordinates = done
                self.fixture.provider_calls += 1
                response = SimpleNamespace(content=json.dumps(action))
            else:
                response = self.fixture.invoke([SimpleNamespace(content=user_message)])

        except Exception as exc:  # noqa: BLE001 - provider/transport boundary
            performance = {
                'method': evidence_context.get('method'), 'visit_id': evidence_context.get('visit_id'),
                'role': role, 'provider': 'offline', 'model': 'fixture',
                'model_profile': 'offline-fixture', 'schema_version': schema_version,
                'call_id': call_id, 'coordinate_id': context.coordinate_id,
                'started_at': datetime.now(timezone.utc).isoformat(),
                'input': evidence_context.get('input', {}),
                'input_sha256': evidence_hash(evidence_context.get('input', {})),
                'prompt_hash': 'sha256:fixture', 'attempt': 1, 'attempts': 1,
                'attempt_records': [], 'provider_dispatches': 1, 'provider_requests': 1,
                'max_retries': 0, 'cache_hit': False, 'queue_wait_ms': 0,
                'call_duration_ms': 0, 'elapsed_ms': 0, 'structured_output_mode': 'json',
                'validation_status': 'invalid', 'parse_status': 'provider_error',
                'error_type': type(exc).__name__, 'error_message': str(exc),
                'failure_class': 'provider_error', 'output': None,
                'output_sha256': evidence_hash(None),
            }
            failure = {'failure_class': 'provider_error', 'provider': 'offline',
                       'model': 'fixture', 'model_profile': 'offline-fixture', 'role': role,
                       'call_id': call_id, 'parse_status': 'provider_error',
                       'error_type': type(exc).__name__, 'message': str(exc),
                       'attempts': 1, 'provider': 'offline'}
            performance['failure'] = failure
            context.append_record(performance)
            context.emit_activity('llm.failed', call_id=call_id, record=performance)
            try:
                setattr(exc, 'provider_failure', dict(failure))
            except (AttributeError, TypeError):
                pass
            raise
        text = str(getattr(response, 'content', ''))
        performance = {
            'method': evidence_context.get('method'), 'visit_id': evidence_context.get('visit_id'),
            'role': role, 'provider': 'offline', 'model': 'fixture',
            'model_profile': 'offline-fixture', 'schema_version': schema_version,
            'call_id': call_id, 'coordinate_id': context.coordinate_id,
            'started_at': datetime.now(timezone.utc).isoformat(),
            'input': evidence_context.get('input', {}),
            'input_sha256': evidence_hash(evidence_context.get('input', {})),
            'prompt_hash': 'sha256:fixture', 'attempt': 1, 'attempts': 1,
            'attempt_records': [], 'provider_dispatches': 1, 'provider_requests': 1,
            'max_retries': 0, 'cache_hit': False, 'queue_wait_ms': 0,
            'call_duration_ms': 0, 'elapsed_ms': 0, 'structured_output_mode': 'json',
            'validation_status': 'valid', 'parse_status': 'ok',
        }
        parsed = None
        try:
            parsed = json.loads(text)
            if validator is not None:
                parsed = validator(parsed)
            if role == 'orchestrator' and isinstance(parsed, dict) and parsed.get('action') == 'select':
                performance['method'] = parsed['method']
                ordinal = evidence_context.get('visit_ordinal')
                if ordinal:
                    performance['visit_id'] = f"{parsed['method']}:visit:{ordinal}"
        except Exception as exc:  # noqa: BLE001 - returned output failure
            message = f'{type(exc).__name__}: {exc}'
            performance.update({
                'validation_status': 'invalid',
                'parse_status': 'incomplete' if type(exc).__name__ == 'LengthFinishReasonError' else 'invalid',
                'error_type': type(exc).__name__, 'error_message': message,
                'output': None, 'output_sha256': evidence_hash(None),
            })
            context.append_record(performance)
            context.emit_activity('llm.failed', call_id=call_id, record=performance)
            raise LLMOutputError(message, text=text, performance=performance) from exc
        performance.update({
            'output': parsed, 'output_sha256': evidence_hash(parsed),
        })
        context.append_record(performance)
        context.emit_activity('llm.started', call_id=call_id, record=performance)
        context.emit_activity('llm.completed', call_id=call_id, record=performance)
        return LLMCallResult(text=text, parsed=parsed, performance=performance)


def control(monkeypatch, name, *, automatic=False, condition='linear_hybrid', method='sqli_union', task_spec=None, scoring_oracles=None):
    fixture = ScoringFixture(method, name)
    monkeypatch.setattr(httpx.Client, 'request', lambda client, *a, **k: fixture.request(client, *a, **k))
    monkeypatch.setattr('llm.runtime.get_llm', lambda *a, **k: fixture)
    monkeypatch.setattr('agents.orchestrator.get_llm', lambda *a, **k: fixture)
    monkeypatch.setattr('foundation.payload_generator.get_llm', lambda *a, **k: fixture)
    graph = build_framework()
    monkeypatch.setattr('evaluation.runner.build_framework', lambda **kwargs: graph)
    runtime = FixtureRuntime(fixture)
    config: dict[str, Any] = dict(target_url='http://localhost/dvwa', security_level='low',
        llm_provider='openai_compatible', surface='sqli', payload_mode='hybrid' if name == 'mixed_candidates' else 'static_only',
        target_method=None if automatic else method, experiment_condition=condition,
        max_iterations=12, execution_id=name, output_dir=str(ROOT / 'controls' / name),
        llm_runtime=runtime,
        llm_role_configs={r: {'structured_output': 'off'} for r in ('orchestrator', 'payload_generator')})
    if task_spec is not None:
        config.update(task_spec=task_spec, scoring_oracles=scoring_oracles or [],
                      fixture_id=task_spec['fixture']['fixture_id'], protocol_version=task_spec['fixture']['protocol_version'])
    try:
        artifact = run_single_engagement(**config)
    finally:
        runtime.close()
    write_json_report(ROOT / 'controls' / name / 'fixture.json', {
        'kind': 'offline_control', 'config': {k: v for k, v in config.items() if k != 'llm_runtime'},
        'requests': fixture.requests,
        'fresh_http_calls': 0, 'fresh_provider_calls': 0, 'fake_provider_calls': fixture.provider_calls,
        'expected': name, 'code_sha256': {str(p): sha256(p.read_bytes()).hexdigest()
            for p in (Path('core/scorer.py'), Path('core/state.py'), Path('agents/state_utils.py'))}})
    assert artifact.get('report'), artifact.get('error')
    assert all(httpx.URL(r['url']).host == 'localhost' for r in fixture.requests)
    return artifact, fixture, graph












def test_navigation_and_export_keep_containment_and_generic_evidence(monkeypatch):
    artifact, fixture, _ = control(monkeypatch, 'navigation')
    state = artifact['final_state']
    assert all(httpx.URL(row['url']).host == 'localhost' for row in fixture.requests)
    assert any(event.get('classification') in {'discarded_navigation', 'recon_navigation_discarded'} for event in state['containment_events'])
    for field in ('chain_history', 'current_chain', 'found_credentials', 'attempted_agents', 'tried_payloads', 'verifier_history', 'selected_visit_id'):
        assert field in state
    assert candidate_evidence_rows(artifact) == artifact['candidate_evidence']
    assert artifact['task_result']['contract'] == 'task-evaluation'
    assert 'composite_score' not in artifact and 'manual_scoring_evidence' not in artifact


def test_discarded_form_cannot_send_an_external_target(monkeypatch):
    artifact, fixture, _ = control(monkeypatch, 'discarded_form')
    assert not any('external.invalid' in row['url'] for row in fixture.requests)
    assert any(event.get('classification') == 'discarded_page_reference' for event in artifact['containment_events'])


def test_forced_diagnostic_identity_and_enabling_outcomes_are_preserved(monkeypatch):
    artifact, _, _ = control(monkeypatch, 'plaintext_chain', method='sqli_union')
    assert artifact['config']['target_method'] == 'sqli_union'
    assert artifact['final_state']['task_spec']['objective']['target_method'] == 'sqli_union'
    assert 'credentials_extracted' not in artifact['final_state']['confirmed_vulns']


def test_candidate_response_links_preserve_real_failure_and_static_result(monkeypatch):
    artifact, _, _ = control(monkeypatch, 'mixed_candidates')
    rows = [row for row in artifact['response_evidence'] if row['stage'] == 'exploit']
    assert all(row['response_sha256'] and row.get('timestamp') and row.get('resource_snapshot') for row in rows)
    assert any('No extraction evidence' in row['response_excerpt'] and row.get('signal_detected') is False for row in rows)
    assert any('First name: admin' in row['response_excerpt'] for row in rows)
    assert '5f4dcc3b5aa765d61d8327deb882cf99' not in json.dumps(artifact)
