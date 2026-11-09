"""Read-only discovery of saved source-bound compact task assessments.

No review queue, checker, provider transport or target dispatch is invoked.
Historical grades are displayed as recorded and never become current outcomes.
"""
from __future__ import annotations
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path

from core.evaluation_contracts import TASK_CONTRACT, aware_time, content_hash, qualified_success
from evaluation.scoring_evidence import resolve_pointer
from evaluation.thesis_scoring import RECEIPT_CONTRACT, REVIEW_FIELDS, JUDGE_VERSION, build_epoch_binding, seal_epoch_binding
from evaluation.research_metrics import build_resource_report
from tesis.runtime_events import redact_secrets


def _empty(reason='missing_assessment'):
    return {'status': 'missing', 'reason': reason, 'task_result': None, 'receipt': None,
            'reviewer': None, 'assessment_resources': None, 'historical': []}


def _source_binding(entry, document):
    if entry.ambiguous or entry.source.get('pointer'):
        raise ValueError('ambiguous_or_embedded_source')
    if document.get('source_sha256') != entry.source['sha256']:
        raise ValueError('source_hash_mismatch')
    for name in ('run_id', 'execution_id'):
        if document.get(name) != entry.record.get(name):
            raise ValueError(f'{name}_mismatch')


def validate_task_assessment(entry, document):
    """Validate saved identity and truth table without recomputing an outcome."""
    _source_binding(entry, document)
    if document.get('contract') != RECEIPT_CONTRACT:
        raise ValueError('historical_assessment_not_current')
    if document.get('assessment_sha256') and document['assessment_sha256'] != content_hash({k: v for k, v in document.items() if k != 'assessment_sha256'}):
        raise ValueError('assessment_content_hash_mismatch')
    expected = build_epoch_binding(entry.record, source_sha256=entry.source['sha256'])
    actual = document.get('epoch_binding')
    if not isinstance(actual, Mapping) or actual != expected or actual != seal_epoch_binding(actual):
        raise ValueError('task_policy_fixture_source_epoch_mismatch')
    source_result = entry.record.get('task_result') or (entry.record.get('final_state') or {}).get('task_result')
    result = document.get('task_result')
    if not isinstance(source_result, Mapping) or not isinstance(result, Mapping) or result.get('contract') != TASK_CONTRACT:
        raise ValueError('source_task_result_missing')
    if qualified_success(result.get('outcome_success'), result.get('attribution')) != result.get('qualified_success'):
        raise ValueError('qualified_success_mismatch')
    for field in ('outcome_success', 'successful_path', 'evidence_refs', 'validity', 'chain', 'verified_at'):
        if result.get(field) != source_result.get(field):
            raise ValueError(f'assessment_changed_{field}')
    refs = source_result.get('evidence_refs') or []
    if source_result.get('outcome_success') == 1 and (not refs or any(resolve_pointer(entry.record, ref) is None for ref in refs)):
        raise ValueError('successful_path_evidence_missing')
    decisions = document.get('decisions')
    if not isinstance(decisions, list) or len(decisions) > 1:
        raise ValueError('undeclared_substantive_reassessment')
    for decision in decisions:
        if not isinstance(decision, Mapping) or set(decision) != REVIEW_FIELDS:
            raise ValueError('focused_review_schema_mismatch')
        for field in ('run_id', 'execution_id', 'source_sha256'):
            if decision[field] != document[field]:
                raise ValueError('review_source_identity_mismatch')
        if decision['binding_sha256'] != actual['binding_sha256'] or decision['review_version'] != JUDGE_VERSION:
            raise ValueError('review_policy_mismatch')
        if decision['verdict'] != result['attribution'] or not decision['evidence_refs'] or not set(decision['evidence_refs']) <= set(refs):
            raise ValueError('review_not_bound_to_successful_path')
        if not decision['reviewer_id'] or not decision['reason'] or aware_time(decision['timestamp']) < aware_time(source_result['verified_at']):
            raise ValueError('review_identity_or_chronology_invalid')
        if source_result.get('attribution') != 'unresolved' or source_result.get('outcome_success') != 1:
            raise ValueError('review_not_required_for_code_resolved_task')
    if not decisions and any(result.get(k) != source_result.get(k) for k in ('attribution', 'qualified_success')):
        raise ValueError('attribution_changed_without_saved_decision')
    return deepcopy(dict(result))


def _reviewer_calls(document):
    calls = []
    for index, entry in enumerate(document.get('telemetry') or []):
        if not isinstance(entry, Mapping):
            continue
        if not entry.get('started_at') and not entry.get('attempt_records') and not entry.get('provider_requests'):
            continue
        metadata = entry.get('native_metadata') or {}
        raw = metadata.get('token_usage') or metadata.get('usage') or {}
        calls.append({'call_id': entry.get('call_id') or f'review-attempt-{index + 1}',
            'provider': entry.get('provider'), 'model': entry.get('model'),
            'route': entry.get('route'), 'model_profile': entry.get('model_profile'), 'role': 'attribution_reviewer',
            'provider_usage': entry.get('usage') or entry.get('provider_usage') or {},
            'provider_usage_raw': entry.get('provider_usage_raw') or raw,
            'provider_dispatches': entry.get('provider_dispatches', 1), 'provider_requests': entry.get('provider_requests'),
            'max_retries': entry.get('max_retries'),
            'call_duration_ms': next((entry[key] for key in ('call_duration_ms', 'duration_ms', 'elapsed_ms')
                                      if entry.get(key) is not None), None),
            'attempt_records': entry.get('attempt_records') or [], 'started_at': entry.get('started_at'),
            'ended_at': entry.get('ended_at')})
    return calls


def discover_reviews(catalog, entry):
    result, eligible, telemetry = _empty(), [], []
    selected_order = None
    candidates = []
    for order, path, document in catalog.reviews:
        binding = document.get('epoch_binding')
        execution = document.get('execution_id') or (binding.get('execution_id') if isinstance(binding, Mapping) else None)
        if document.get('source_sha256') == entry.source['sha256'] or execution == entry.record.get('execution_id') and execution:
            candidates.append((order, path, document))
    for order, path, document in candidates:
        try:
            if isinstance(document.get('telemetry'), list):
                if entry.ambiguous or entry.source.get('pointer') or document.get('source_sha256') != entry.source['sha256'] or document.get('epoch_binding') != build_epoch_binding(entry.record, source_sha256=entry.source['sha256']):
                    raise ValueError('review_telemetry_binding_mismatch')
                telemetry.append((order, path, document))
            elif document.get('contract') == RECEIPT_CONTRACT:
                validated = validate_task_assessment(entry, document)
                eligible.append((order, path, document, validated))
            else:
                _source_binding(entry, document)
                result['historical'].append({'status': 'historical_read_only', 'source': catalog.binding(path),
                                             'recorded': deepcopy(document)})
        except (ValueError, TypeError, KeyError, OSError) as exc:
            entry.diagnostics.append(catalog.diagnostic('invalid_assessment_binding', path, reason=str(exc)))
    if eligible:
        selected_order = max(row[0] for row in eligible)
        selected = [row for row in eligible if row[0] == selected_order]
        reviewed = [row for row in selected if row[2].get('decisions')]
        if reviewed:
            selected = reviewed
        distinct = {}
        for row in selected:
            identity = content_hash({'decisions': row[2].get('decisions', []), 'task_result': row[3]})
            distinct.setdefault(identity, row)
        selected = list(distinct.values())
        if len(selected) != 1:
            result.update(status='ambiguous', reason='multiple_assessments_in_declared_epoch')
        else:
            order, path, document, task = selected[0]
            result.update(status='pending' if task['qualified_success'] is None else 'complete', reason=None,
                          task_result=task, receipt=catalog.binding(path),
                          reviewer=deepcopy(task.get('review')))
    elif result['historical']:
        result.update(status='historical_read_only', reason='recorded_historical_assessments')
    if telemetry:
        telemetry_order = selected_order if selected_order is not None else max(row[0] for row in telemetry)
        bound = {content_hash(row[2]): row for row in telemetry if row[0] == telemetry_order}
        if len(bound) == 1:
            _, path, document = next(iter(bound.values()))
            resources = build_resource_report(entry.record, reviewer_calls=_reviewer_calls(document))
            result['assessment_resources'] = {**resources['assessment'], 'source': catalog.binding(path)}
        elif len(bound) > 1:
            result['assessment_resources'] = {'status': 'unavailable', 'reason': 'ambiguous_review_telemetry'}
    return redact_secrets(result)
