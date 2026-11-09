"""Unit controls for reviewer telemetry; the provider boundary is a local stub."""
from types import SimpleNamespace
from copy import deepcopy
from pathlib import Path
from hashlib import sha256
import json
import pytest

from evaluation.observer_reviews import _reviewer_calls, discover_reviews
from evaluation.research_metrics import build_resource_report
from evaluation.telemetry import attach_review_resources, reviewer_transport
from evaluation.thesis_scoring import build_epoch_binding


@pytest.mark.parametrize('response_kind, assessment_status', [
    ('accepted', 'accepted'), ('malformed', 'schema_rejected'), ('failed', 'unavailable')])
def test_default_review_entry_point_captures_actual_attempt_resources(tmp_path, monkeypatch, response_kind, assessment_status):
    from evaluation.thesis_scoring import evaluate_queue
    source = tmp_path / 'source.json'
    source.write_text('{}')
    profile = {'provider': 'unit', 'model': 'unit-reviewer', 'max_tokens': 32}
    queue = {'source': str(source), 'source_sha256': sha256(source.read_bytes()).hexdigest(),
        'review_required': True, 'evaluator_profile': profile, 'review_context': {},
        'schema_repairs': 0, 'run_id': 'unit-run', 'execution_id': 'unit-execution',
        'epoch_binding': {'binding_sha256': 'unit-binding'}, 'evidence_refs': ['unit-response'],
        'verified_at': '2026-11-09T00:00:00+00:00'}
    options = []
    def provider(*args, **kwargs):
        options.append(kwargs)
        def invoke(messages):
            if response_kind == 'failed':
                raise RuntimeError('local provider failure')
            text = json.dumps({'verdict': 'unresolved', 'reason': 'Needs interpretation',
                               'evidence_refs': ['unit-response']}) if response_kind == 'accepted' else '{}'
            return SimpleNamespace(content=text, usage_metadata={'input_tokens': 3, 'output_tokens': 2}, response_metadata={})
        return SimpleNamespace(invoke=invoke)
    monkeypatch.setattr('llm.provider.get_llm', provider)
    evaluated = evaluate_queue(queue, profile, max_tokens_override=16)
    assert options[0]['max_tokens'] == 16 and options[0]['max_retries'] == 0
    assert len(evaluated['telemetry']) == 1
    receipt = evaluated['telemetry'][0]
    assert receipt['status'] == assessment_status
    assert receipt['transport_status'] == ('provider_error' if response_kind == 'failed' else 'responded')
    assert receipt['requested_max_tokens'] == 16
    resources = build_resource_report({'config': {}, 'final_state': {}}, reviewer_calls=evaluated['telemetry'])
    assert resources['assessment']['provider_requests']['value'] == 1
    assert resources['assessment']['provider_request_latency_ms']['value'] is not None
    assert resources['experiment']['provider_requests']['value'] is None
    if response_kind != 'failed':
        assert resources['assessment']['input_tokens']['value'] == 3


def test_resource_attachment_preserves_assessment_decision_status():
    evaluated = {'telemetry': [{'status': 'schema_rejected', 'error': 'malformed verdict'}]}
    attach_review_resources(evaluated, [{'status': 'responded', 'provider': 'unit', 'elapsed_ms': 3}])
    assert evaluated['telemetry'][0]['status'] == 'schema_rejected'
    assert evaluated['telemetry'][0]['error'] == 'malformed verdict'
    assert evaluated['telemetry'][0]['transport_status'] == 'responded'


def test_single_no_retry_request_has_explicit_latency_basis_and_is_counted_once(monkeypatch):
    monkeypatch.setattr('llm.provider.get_llm', lambda *args, **kwargs: SimpleNamespace(
        invoke=lambda _: SimpleNamespace(content='{}', usage_metadata={'input_tokens': 1, 'output_tokens': 1}, response_metadata={})))
    invoke, records = reviewer_transport({'provider': 'unit', 'model': 'unit'})
    invoke([])
    report = build_resource_report({'config': {}, 'final_state': {}}, reviewer_calls=records)
    assert report['assessment']['logical_call_duration_ms']['value'] is not None
    assert report['assessment']['provider_request_latency_ms']['value'] == report['assessment']['logical_call_duration_ms']['value']
    assert report['assessment']['provider_requests']['value'] == 1
    assert records[0]['latency_basis'] == 'single_provider_request_attempt'


def test_invocation_free_review_failure_has_no_physical_request_and_known_logical_time_stays_logical():
    assert _reviewer_calls({'telemetry': [{'status': 'unavailable', 'reason': 'frozen_reviewer_profile_missing'}]}) == []
    calls = _reviewer_calls({'telemetry': [{'status': 'schema_rejected', 'provider': 'unit', 'model': 'unit',
        'started_at': '2026-11-09T00:00:00+00:00', 'duration_ms': 7}]})
    resources = build_resource_report({'config': {}, 'final_state': {}}, reviewer_calls=calls)['assessment']
    assert resources['logical_call_duration_ms']['value'] == 7
    assert resources['provider_request_latency_ms']['value'] is None
    assert resources['provider_requests']['value'] is None


def test_source_bound_review_spending_survives_a_missing_verdict_and_duplicate_saved_telemetry():
    entry = SimpleNamespace(record={'run_id': 'unit-run', 'execution_id': 'unit-execution', 'config': {}, 'final_state': {}},
        source={'sha256': 'a' * 64}, ambiguous=False, diagnostics=[])
    document = {'source_sha256': entry.source['sha256'],
        'epoch_binding': build_epoch_binding(entry.record, source_sha256=entry.source['sha256']),
        'telemetry': [{'call_id': 'review-attempt', 'status': 'schema_rejected', 'provider': 'unit', 'model': 'unit',
            'provider_requests': 1, 'provider_dispatches': 1, 'max_retries': 0, 'call_duration_ms': 12,
            'attempt_records': [{'elapsed_ms': 8, 'provider_usage': {'input_tokens': 100, 'output_tokens': 5}}]}]}
    before = deepcopy(document)
    catalog = SimpleNamespace(reviews=[(0, Path('overhead.json'), document), (0, Path('duplicate.json'), deepcopy(document))],
        binding=lambda path: {'path': str(path)}, diagnostic=lambda code, path, **details: {'code': code, **details})
    result = discover_reviews(catalog, entry)
    assert result['status'] == 'missing' and result['task_result'] is None
    assert result['assessment_resources']['provider_requests']['value'] == 1
    assert result['assessment_resources']['input_tokens']['value'] == 100
    assert result['assessment_resources']['logical_call_duration_ms']['value'] == 12
    assert result['assessment_resources']['provider_request_latency_ms']['value'] == 8
    assert document == before and not entry.diagnostics
    catalog.reviews = [(0, Path('wrong-source.json'), {**document, 'source_sha256': 'b' * 64})]
    assert discover_reviews(catalog, entry)['assessment_resources'] is None
    assert entry.diagnostics[-1]['reason'] == 'review_telemetry_binding_mismatch'
