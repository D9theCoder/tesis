"""Pure checkpoint prefix restoration/snapshot/identity units; no dispatch."""
from copy import deepcopy
import pytest

from core.evaluation_contracts import default_task_spec, freeze_task_spec
from core.checkpoint_store import coordinate_fingerprint
from evaluation.research_metrics import build_resource_report, _milestone
from evaluation.telemetry import (resource_accounting, snapshot_resources,
    prepare_checkpoint_resources, apply_checkpoint_resources, elapsed_milliseconds)
from foundation.discovery import discovery_settings
from foundation.http_client import http_request_accounting, snapshot_http_request_counters
from llm.runtime import LLMRuntime


def saved_state(budget=None):
    task = freeze_task_spec(default_task_spec(surface='sqli', fixture_id='unit-fixture', protocol_version='unit-controls',
        target_url='http://localhost/dvwa', budget=budget or {'elapsed_seconds': 120, 'target_requests': 20,
            'provider_requests': 5, 'tokens': 1000, 'visits': 3}), frozen_at='2026-11-08T00:00:00+00:00')
    with http_request_accounting() as counter:
        counter.update(total_requests=7, retries=1)
        counter['by_phase']['method'] = 7
        counter['by_role']['candidate'] = 7
        captured = snapshot_http_request_counters(counter)
    state = {'run_id': 'unit-run', 'execution_id': 'unit-execution', 'task_spec': task,
        'started_at': '2026-11-09T00:00:00+00:00', 'source_hashes_sha256': 'a' * 64,
        'policy_epoch': {'epoch_id': 'unit-epoch'}, 'discovery_settings': {'max_requests': 8},
        'method_visits': [{'visit_id': 'earlier'}], 'payload_provenance': {'earlier': {}},
        'http_request_counters': captured,
        'llm_call_receipts': [{'call_id': 'unit-execution:orchestrator:1', 'coordinate_id': 'unit-execution',
            'role': 'orchestrator', 'provider': 'unit', 'model': 'unit-model', 'provider_requests': 1,
            'provider_dispatches': 1, 'max_retries': 0, 'call_duration_ms': 30,
            'attempt_records': [{'elapsed_ms': 11, 'provider_usage': {'input_tokens': 100, 'output_tokens': 5,
                                  'input_token_details': {'cache_read': 20, 'cache_write': 10}}}]}]}
    coordinate = {'task_spec': deepcopy(task), 'source_hashes_sha256': 'a' * 64,
        'policy_epoch': {'epoch_id': 'unit-epoch'}, 'discovery_settings': discovery_settings({'discovery_settings': state['discovery_settings']})}
    return state, coordinate


def prepare(state, coordinate):
    return prepare_checkpoint_resources(state, coordinate=coordinate, run_id='unit-run', execution_id='unit-execution',
                                        resumed_at='2026-11-09T00:01:00+00:00')


def test_restore_prefix_once_and_keep_task_clock_requests_tokens_and_provider_sequence_cumulative():
    state, coordinate = saved_state()
    before = deepcopy(state)
    prepared = prepare(state, coordinate)
    runtime = LLMRuntime(max_concurrency=1)
    try:
        with runtime.coordinate(coordinate_id='unit-execution', default_provider='unit') as context, http_request_accounting() as counter:
            with resource_accounting(started_at='2026-11-09T00:01:00+00:00', http_counter=counter, call_context=context) as capture:
                apply_checkpoint_resources(prepared, http_counter=counter, call_context=context, resource_capture=capture)
                snapshot = snapshot_resources(state, timestamp='2026-11-09T00:01:01+00:00')
                assert snapshot['elapsed_seconds'] == 61
                assert snapshot['target_requests'] == 7
                assert snapshot['provider_requests'] == 1 and snapshot['tokens'] == 105
                assert context.next_call_id('orchestrator') == 'unit-execution:orchestrator:2'
                counter['total_requests'] += 1
                counter['by_phase']['method'] += 1
                counter['by_role']['candidate'] += 1
                next_receipt = deepcopy(context.records[0])
                next_receipt['call_id'] = 'unit-execution:orchestrator:2'
                context.append_record(next_receipt)
                later = snapshot_resources(state, timestamp='2026-11-09T00:01:02+00:00')
                assert later['target_requests'] == 8 and later['provider_requests'] == 2 and later['tokens'] == 210
                with pytest.raises(ValueError, match='before new provider work'):
                    apply_checkpoint_resources(prepared, http_counter=counter, call_context=context, resource_capture=capture)
                assert counter['total_requests'] == 8 and len(context.records) == 2
    finally:
        runtime.close()
    assert state == before
    assert elapsed_milliseconds(prepared['started_at'], '2026-11-09T00:01:02+00:00') == 62000


def test_partial_attribution_is_not_upgraded_and_conserved_target_total_remains_available():
    state, coordinate = saved_state()
    state['http_request_counters'].update(complete=False, capture_status='partial')
    prepared = prepare(state, coordinate)
    assert prepared['history']['restored']['target_requests'] == 7
    assert prepared['http_counter']['complete'] is False
    assert not prepared['unavailable_budget_fields']


def test_missing_history_does_not_become_zero_or_new_task_time_and_blocks_required_budget_dispatch():
    state, coordinate = saved_state()
    state.pop('started_at')
    state.pop('llm_call_receipts')
    state.pop('http_request_counters')
    prepared = prepare(state, coordinate)
    assert prepared['started_at'] is None
    assert set(prepared['unavailable_budget_fields']) == {'elapsed_seconds', 'target_requests', 'provider_requests', 'tokens'}
    assert prepared['history']['restored']['target_requests'] is None
    runtime = LLMRuntime(max_concurrency=1)
    try:
        with runtime.coordinate(coordinate_id='unit-execution', default_provider='unit') as context, http_request_accounting() as counter:
            with resource_accounting(started_at='2026-11-09T00:01:00+00:00', http_counter=counter, call_context=context) as capture:
                apply_checkpoint_resources(prepared, http_counter=counter, call_context=context, resource_capture=capture)
                reading = snapshot_resources(state, timestamp='2026-11-09T00:01:01+00:00')
                assert all(reading[key] is None for key in ('elapsed_seconds', 'target_requests', 'provider_requests', 'tokens'))
                report = build_resource_report({'config': {}, 'final_state': {}, 'llm_performance': [],
                    'http_request_counters': snapshot_http_request_counters(counter), 'resource_history': prepared['history'],
                    'timing': {'started_at': prepared['started_at'], 'ended_at': '2026-11-09T00:01:01+00:00'}})
                assert report['experiment']['provider_requests']['value'] is None
                assert report['experiment']['target_requests']['value'] is None
                assert report['experiment']['elapsed_seconds']['value'] is None
    finally:
        runtime.close()


def test_missing_retry_accounting_remains_unavailable_after_cumulative_counter_restore():
    state, coordinate = saved_state()
    state['http_request_counters']['retries'] = None
    prepared = prepare(state, coordinate)
    report = build_resource_report({'config': {}, 'final_state': {}, 'llm_performance': [],
                                    'http_request_counters': prepared['http_counter']})
    assert report['experiment']['target_requests']['value'] == 7
    assert report['experiment']['target_retries']['value'] is None


def test_missing_role_history_keeps_conserved_target_budget_and_snapshot_without_upgrading_attribution():
    state, coordinate = saved_state()
    state['http_request_counters'].pop('by_role')
    prepared = prepare(state, coordinate)
    assert prepared['history']['restored']['target_requests'] == 7
    assert not prepared['unavailable_budget_fields']
    runtime = LLMRuntime(max_concurrency=1)
    try:
        with runtime.coordinate(coordinate_id='unit-execution', default_provider='unit') as context, http_request_accounting() as counter:
            with resource_accounting(started_at=None, http_counter=counter, call_context=context) as capture:
                apply_checkpoint_resources(prepared, http_counter=counter, call_context=context, resource_capture=capture)
                counter['total_requests'] += 1
                counter['by_phase']['method'] += 1
                counter['by_role']['candidate'] += 1
                assert snapshot_resources(state, timestamp='2026-11-09T00:01:01+00:00')['target_requests'] == 8
                assert snapshot_http_request_counters(counter)['capture_status'] == 'partial'
                report = build_resource_report({'config': {}, 'final_state': {}, 'llm_performance': [],
                    'http_request_counters': snapshot_http_request_counters(counter)})
                assert report['experiment']['target_requests']['value'] == 8
                assert report['experiment']['target_requests']['attribution_complete'] is False
    finally:
        runtime.close()


def test_restoration_cannot_erase_target_work_already_performed_by_the_live_collector():
    state, coordinate = saved_state()
    prepared = prepare(state, coordinate)
    runtime = LLMRuntime(max_concurrency=1)
    try:
        with runtime.coordinate(coordinate_id='unit-execution', default_provider='unit') as context, http_request_accounting() as counter:
            counter['total_requests'] = 1
            before = deepcopy(counter)
            with resource_accounting(started_at=None, http_counter=counter, call_context=context) as capture:
                with pytest.raises(ValueError, match='before new target work'):
                    apply_checkpoint_resources(prepared, http_counter=counter, call_context=context, resource_capture=capture)
                assert counter == before
                assert context.records == []
                assert not capture.get('checkpoint_restored')
    finally:
        runtime.close()


@pytest.mark.parametrize('change', ['run_id', 'execution_id', 'source_hashes_sha256', 'policy_epoch', 'discovery_settings', 'task_spec'])
def test_wrong_checkpoint_identity_is_refused_without_modifying_saved_source(change):
    state, coordinate = saved_state()
    if change == 'task_spec':
        changed = deepcopy(state['task_spec'])
        changed['budget']['visits'] = 9
        state[change] = freeze_task_spec(changed, frozen_at=changed['frozen_at'])
    else:
        state[change] = {'epoch_id': 'different'} if change == 'policy_epoch' else {'max_requests': 9} if change == 'discovery_settings' else 'different'
    before = deepcopy(state)
    with pytest.raises(ValueError):
        prepare(state, coordinate)
    assert state == before


def test_counter_nonconservation_and_duplicate_receipts_refuse_restore_before_state_mutation():
    state, coordinate = saved_state()
    state['http_request_counters']['total_requests'] = 8
    with pytest.raises(ValueError, match='integrity'):
        prepare(state, coordinate)
    state, coordinate = saved_state()
    state['llm_call_receipts'].append(deepcopy(state['llm_call_receipts'][0]))
    with pytest.raises(ValueError, match='receipt identity'):
        prepare(state, coordinate)


def test_no_call_prefix_still_cannot_reset_counters_through_second_restore():
    state, coordinate = saved_state()
    state['llm_call_receipts'] = []
    prepared = prepare(state, coordinate)
    runtime = LLMRuntime(max_concurrency=1)
    try:
        with runtime.coordinate(coordinate_id='unit-execution', default_provider='unit') as context, http_request_accounting() as counter:
            with resource_accounting(started_at='2026-11-09T00:01:00+00:00', http_counter=counter, call_context=context) as capture:
                apply_checkpoint_resources(prepared, http_counter=counter, call_context=context, resource_capture=capture)
                with pytest.raises(ValueError):
                    apply_checkpoint_resources(prepared, http_counter=counter, call_context=context, resource_capture=capture)
    finally:
        runtime.close()


def test_checkpoint_binding_changes_with_discovery_source_policy_or_task_budget_and_never_modifies_old_binding():
    state, coordinate = saved_state()
    original = coordinate_fingerprint(coordinate)
    before = deepcopy(coordinate)
    for key, value in [('discovery_settings', {'max_requests': 9}), ('source_hashes_sha256', 'b' * 64), ('policy_epoch', {'epoch_id': 'other'})]:
        assert coordinate_fingerprint({**coordinate, key: value}) != original
    changed = deepcopy(coordinate)
    changed['task_spec']['budget']['visits'] = 9
    assert coordinate_fingerprint(changed) != original
    assert coordinate == before


def test_first_success_retains_pre_resume_event_time_and_original_resource_snapshot():
    state, coordinate = saved_state()
    prepared = prepare(state, coordinate)
    row = {'timestamp': '2026-11-09T00:00:11+00:00', 'evidence_id': 'earlier-response',
           'resource_snapshot': {'target_requests': 4, 'provider_requests': 1, 'tokens': 105}}
    reading = _milestone({'timing': {'started_at': prepared['started_at']}}, row, reached=True, reason=None)
    assert reading['elapsed_seconds'] == 11
    assert reading['resource_snapshot'] == row['resource_snapshot']
    assert elapsed_milliseconds(None, '2026-11-09T00:01:02+00:00') is None
