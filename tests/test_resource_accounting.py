"""Independent arithmetic controls; no graph, target, provider or study execution."""
from copy import deepcopy
from threading import Lock
from types import SimpleNamespace
import pytest

from evaluation.research_metrics import build_resource_report, compute_run_metrics, _captured_physical_totals
from evaluation.research_diagnostics import resource_rollup, build_diagnostics
from evaluation.telemetry import resource_accounting, snapshot_resources
from llm.cache_metrics import cache_performance_summary, provider_usage_quantities


def schedule(currency='USD', basis='api_equivalent_estimate'):
    return {'schedule_id': 'unit-prices', 'version': 'token-price-schedule',
        'effective_at': '2026-11-01T00:00:00+00:00', 'currency': currency,
        'accounting_basis': basis, 'billing_route': 'unit-route',
        'prices': {'unit/model-a': {'input_per_million': 10, 'output_per_million': 20,
                   'cache_read_per_million': 2, 'cache_write_per_million': 12},
                   'unit/model-b': {'input_per_million': 10, 'output_per_million': 20,
                   'cache_read_per_million': 2, 'cache_write_per_million': 12}}}


def usage(inputs=100, outputs=5, reads=20, writes=10):
    return {'input_tokens': inputs, 'output_tokens': outputs,
            'input_token_details': {'cache_read': reads, 'cache_write': writes}}


def call(model='model-a', duration=11, logical=60, tokens=None, call_id='one'):
    tokens = tokens or usage()
    return {'call_id': call_id, 'provider': 'unit', 'model': model, 'route': f'unit/{model}',
            'role': 'orchestrator', 'max_retries': 0, 'provider_requests': 1, 'provider_dispatches': 1,
            'call_duration_ms': logical, 'provider_usage': {'input_tokens': 999999},
            'attempt_records': [{'attempt_id': f'{call_id}-request', 'elapsed_ms': duration,
                                 'provider_usage': tokens, 'status': 'responded'}]}


def artifact(calls=None, prices=None):
    return {'execution_id': 'unit-execution', 'config': {'repeat_index': 0,
            'token_price_schedule': schedule() if prices is None else prices},
            'timing': {'started_at': '2026-11-09T00:00:00+00:00', 'ended_at': '2026-11-09T00:01:40+00:00'},
            'http_request_counters': {'capture_status': 'complete', 'total_requests': 4,
                'by_phase': {'method': 4}, 'by_role': {'candidate_execution': 4},
                'retries': 1, 'redirect_hops': 0, 'failed_requests': 1},
            'llm_performance': [call()] if calls is None else calls,
            'final_state': {'model_call_requirements': []}}


def result(outcome, verdict):
    return {'contract': 'task-evaluation', 'outcome_success': outcome, 'attribution': verdict,
            'qualified_success': 0 if outcome == 0 or verdict == 'rejected' else 1 if verdict == 'supported' else None,
            'validity': {'status': 'valid'}, 'chain': {'mode': 'none', 'status': 'not_applicable'}}


def test_actual_model_totals_conserve_attempt_usage_and_exclude_parent_usage():
    source = artifact([call(), call('model-b', 17, 80, usage(50, 10, 0, 0), 'two')])
    report = build_resource_report(source)
    total = report['experiment']
    assert {row['model'] for row in report['per_model']} == {'model-a', 'model-b'}
    assert total['input_tokens']['value'] == 150
    assert total['output_tokens']['value'] == 15
    assert total['total_tokens']['value'] == 165
    assert total['cache_read_tokens']['value'] == 20
    assert total['cache_write_tokens']['value'] == 10
    assert total['provider_requests']['value'] == 2
    assert total['provider_request_latency_ms']['value'] == 28
    assert total['logical_call_duration_ms']['value'] == 140
    assert total['elapsed_seconds']['value'] == 100
    assert total['cost']['value'] == pytest.approx(.001660)
    assert sum(row['input_tokens']['value'] for row in report['per_model']) == total['input_tokens']['value']
    assert sum(row['cost']['value'] for row in report['per_model']) == pytest.approx(total['cost']['value'])
    assert 'non_call_overhead_ms' not in total


def test_missing_cache_creation_does_not_hide_input_output_requests_or_time():
    record = call()
    record['attempt_records'][0]['provider_usage']['input_token_details'].pop('cache_write')
    total = build_resource_report(artifact([record]))['experiment']
    assert total['cache_write_tokens']['value'] is None
    assert total['cache_read_tokens']['value'] == 20
    assert total['input_tokens']['value'] == 100
    assert total['output_tokens']['value'] == 5
    assert total['provider_requests']['value'] == 1
    assert total['elapsed_seconds']['value'] == 100
    assert total['cost']['value'] is None


def test_native_anthropic_caches_are_included_exactly_once_and_independent():
    native = {'input_tokens': 70, 'output_tokens': 5, 'cache_read_input_tokens': 20, 'cache_creation_input_tokens': 10}
    assert provider_usage_quantities({}, native) == {'input': 100, 'output': 5, 'total': 105, 'cache_read': 20, 'cache_write': 10}
    assert provider_usage_quantities(usage(), native)['input'] == 100
    native.pop('cache_creation_input_tokens')
    quantities = provider_usage_quantities({}, native)
    assert quantities['input'] is None and quantities['cache_read'] == 20 and quantities['output'] == 5
    assert quantities['cache_write'] is None


def test_known_cost_subtotal_keeps_unpriced_models_visible():
    prices = schedule()
    prices['prices'].pop('unit/model-b')
    report = build_resource_report(artifact([call(), call('model-b', tokens=usage(50, 10, 0, 0), call_id='two')], prices))
    assert report['experiment']['input_tokens']['value'] == 150
    assert report['experiment']['cost']['value'] is None
    assert report['experiment']['cost']['known_subtotal'] == pytest.approx(.000960)
    assert report['experiment']['cost']['coverage']['reported'] == 1
    assert next(row for row in report['per_model'] if row['model'] == 'model-b')['cost']['reason'] == 'price_schedule_model_unavailable'


def test_failed_physical_attempt_spending_is_not_lost_or_parent_counted_twice():
    record = call()
    record.update(provider_dispatches=2, provider_requests=2)
    record['attempt_records'].insert(0, {'attempt_id': 'failed', 'elapsed_ms': 7,
        'status': 'provider_error', 'provider_usage': usage(10, 0, 0, 0)})
    total = build_resource_report(artifact([record]))['experiment']
    assert total['provider_requests']['value'] == 2
    assert total['input_tokens']['value'] == 110
    assert total['provider_request_latency_ms']['value'] == 18
    assert total['cost']['value'] == pytest.approx(.001060)


def test_hidden_sdk_retries_leave_physical_totals_null_and_known_logical_latency_visible():
    record = call()
    record.update(max_retries=2, provider_requests=None)
    total = build_resource_report(artifact([record]))['experiment']
    assert total['provider_requests']['value'] is None
    assert total['provider_requests']['known_subtotal'] == 1
    assert total['provider_request_latency_ms']['value'] is None
    assert total['provider_request_latency_ms']['known_subtotal'] == 11
    assert total['logical_call_duration_ms']['value'] == 60
    assert total['input_tokens']['known_subtotal'] == 100
    assert total['input_tokens']['value'] is None
    assert total['cost']['value'] is None


def test_response_cache_has_zero_dispatch_usage_and_no_added_parent_tokens():
    record = call()
    record['cache_hit'] = True
    total = build_resource_report(artifact([record]))['experiment']
    assert total['provider_requests']['value'] == total['input_tokens']['value'] == 0
    assert total['response_cache_hits']['value'] == 1
    assert total['logical_call_duration_ms']['value'] == 60


def test_absent_pricing_does_not_hide_efficiency_and_empty_milestones_are_not_reached():
    report = build_resource_report(artifact(prices={}))
    assert report['experiment']['cost']['value'] is None
    assert report['experiment']['input_tokens']['value'] == 100
    assert report['experiment']['target_requests']['value'] == 4
    assert report['experiment']['elapsed_seconds']['value'] == 100
    assert report['milestones']['declared_goal']['status'] == 'not_reached'
    assert report['milestones']['declared_goal']['elapsed_seconds'] is None


def test_cost_per_task_success_includes_failed_runs_and_separates_qualified_denominator():
    reports = [build_resource_report(artifact()) for _ in range(3)]
    results = [result(1, 'rejected'), result(1, 'supported'), result(0, 'not_applicable')]
    costs = resource_rollup(reports, results)['experiment']['cost']
    assert costs['total'] == pytest.approx(.002880)
    assert costs['cost_per_outcome_success']['value'] == pytest.approx(.001440)
    assert costs['cost_per_qualified_success']['value'] == pytest.approx(.002880)


@pytest.mark.parametrize('changed', ['currency', 'accounting_basis', 'price_schedule_sha256', 'billing_route'])
def test_incompatible_cost_identity_never_becomes_a_complete_total(changed):
    first = build_resource_report(artifact())
    second = deepcopy(first)
    value = 'EUR' if changed == 'currency' else 'different'
    second['experiment']['cost'][changed] = value
    second['experiment']['cost']['partitions'][0][changed] = value
    costs = resource_rollup([first, second], [result(1, 'supported'), result(0, 'not_applicable')])['experiment']['cost']
    assert costs['total'] is None
    assert len(costs['partitions']) == 2
    assert costs['cost_per_outcome_success']['value'] is None


def test_no_success_or_unresolved_assessment_keeps_cost_ratio_unavailable():
    report = build_resource_report(artifact())
    no_success = resource_rollup([report], [result(0, 'not_applicable')])['experiment']['cost']
    assert no_success['cost_per_outcome_success']['reason'] == 'no_verified_successes'
    unresolved = resource_rollup([report], [result(1, 'unresolved')])['experiment']['cost']
    assert unresolved['cost_per_qualified_success']['value'] is None


def test_review_resources_remain_outside_experiment_model_totals():
    review = call('model-b', 17, 80, usage(50, 10, 0, 0), 'review')
    review['role'] = 'attribution_reviewer'
    report = build_resource_report(artifact(), reviewer_calls=[review])
    assert report['experiment']['provider_requests']['value'] == 1
    assert report['experiment']['input_tokens']['value'] == 100
    assert report['assessment']['input_tokens']['value'] == 50
    assert report['assessment']['provider_request_latency_ms']['value'] == 17
    assert report['assessment']['per_model'][0]['model'] == 'model-b'


@pytest.mark.parametrize('override', [{'capture_status': 'unavailable'}, {'total_requests': 8}, {'by_role': {'bad': 3}}])
def test_unproven_or_nonconserving_target_counters_are_unavailable(override):
    counters = artifact()['http_request_counters']
    counters.update(override)
    assert _captured_physical_totals(counters)[0] is None


def test_snapshot_uses_event_time_and_actual_collectors_without_borrowing_later_time():
    source = artifact()
    context = SimpleNamespace(_lock=Lock(), records=source['llm_performance'])
    with resource_accounting(started_at=source['timing']['started_at'], http_counter=source['http_request_counters'], call_context=context):
        snapshot = snapshot_resources({'method_visits': [{}], 'payload_provenance': {'one': {}}}, timestamp='2026-11-09T00:00:11+00:00')
    assert snapshot['elapsed_seconds'] == 11
    assert snapshot['target_requests'] == 4
    assert snapshot['provider_requests'] == 1
    assert snapshot['tokens'] == 105
    assert snapshot['visits'] == snapshot['candidates'] == 1
    assert snapshot_resources({})['provider_requests'] is None


def test_all_planned_failed_unstarted_and_unresolved_task_rows_remain_in_coverage():
    records = [{'status': status, 'task_result': task} for status, task in [
        ('completed', result(1, 'supported')), ('failed', result(0, 'not_applicable')),
        ('unstarted', result(None, 'unresolved')), ('interrupted', result(None, 'unresolved'))]]
    coverage = build_diagnostics(records)['coverage']
    assert coverage['planned_runs'] == coverage['valid_task_runs'] == 4
    assert coverage['outcome_success']['successes'] == 1
    assert coverage['outcome_success']['non_achievements'] == 1
    assert coverage['outcome_success']['unresolved'] == 2
    assert coverage['outcome_success']['confirmed_success_coverage'] == .25
    assert coverage['outcome_success']['rate'] is None
    assert coverage['outcome_success']['assessable_only_rate'] == .5


def test_legacy_grade_flags_cannot_supply_task_outcome_and_missing_required_receipts_remain_unavailable():
    source = artifact()
    source.update(composite_components={'Smethod': 4, 'Sexploit': 4}, composite_score=4)
    source['final_state']['model_call_requirements'] = [{'required': True, 'role': 'orchestrator', 'call_id': 'different'}]
    metrics = compute_run_metrics(source)
    assert metrics['values']['outcome_success'] is None
    assert metrics['values']['output_validity_rate'] is None
    assert 'first_choice_accuracy' not in metrics['values']


def test_explicit_price_route_wins_over_direct_model_price_without_inventing_billing():
    prices = schedule()
    prices['prices']['billing-reference'] = {'input_per_million': 1, 'output_per_million': 2,
        'cache_read_per_million': .2, 'cache_write_per_million': 1.2}
    prices['price_routes'] = {'subscription-route': 'billing-reference'}
    record = call()
    record['route'] = 'subscription-route'
    cost = build_resource_report(artifact([record], prices))['experiment']['cost']
    assert cost['value'] == pytest.approx(.000096)
    assert cost['accounting_basis'] == 'api_equivalent_estimate'
    assert cost['price_schedule_sha256']


def test_documented_long_context_prices_apply_once_and_missing_modifiers_abstain():
    prices = schedule()
    prices['prices']['unit/model-a']['long_context'] = {'above_input_tokens': 50,
        'input_multiplier': 2, 'output_multiplier': 2, 'cache_read_multiplier': 2, 'cache_write_multiplier': 2}
    assert build_resource_report(artifact(prices=prices))['experiment']['cost']['value'] == pytest.approx(.001920)
    prices['prices']['unit/model-a']['long_context'].pop('cache_write_multiplier')
    cost = build_resource_report(artifact(prices=prices))['experiment']['cost']
    assert cost['value'] is None
    assert cost['reason'] == 'price_modifier_unavailable:cache_write'


def test_estimate_route_cannot_be_labelled_billed_and_malformed_receipts_never_become_zero_calls():
    prices = schedule(basis='billed')
    prices['price_routes'] = {'unit/model-a': 'unit/model-a'}
    assert build_resource_report(artifact(prices=prices))['experiment']['cost']['reason'] == 'price_route_requires_api_equivalent_basis'
    total = build_resource_report(artifact([None]))['experiment']
    assert total['provider_requests']['value'] is None
    assert total['input_tokens']['value'] is None


def test_known_normalized_input_survives_missing_native_cache_creation():
    quantities = provider_usage_quantities({'input_tokens': 100, 'output_tokens': 5, 'total_tokens': 105},
        {'input_tokens': 70, 'output_tokens': 5, 'cache_read_input_tokens': 20})
    assert quantities['input'] == 100 and quantities['total'] == 105
    assert quantities['cache_read'] == 20 and quantities['cache_write'] is None


def test_invalid_task_cannot_supply_cost_success_denominator_but_spending_is_retained():
    invalid = result(1, 'supported')
    invalid['validity'] = {'status': 'invalid'}
    costs = resource_rollup([build_resource_report(artifact())], [invalid])['experiment']['cost']
    assert costs['total'] == pytest.approx(.000960)
    assert costs['cost_per_outcome_success']['value'] is None
    assert costs['cost_per_outcome_success']['successes'] == 0


def test_no_call_cache_rate_is_null_not_zero():
    summary = cache_performance_summary([])
    assert summary["response_cache_hit_rate"] is None
    assert summary["response_cache_hit_rate_status"] == "no_calls"
    assert summary["response_cache_hit_rate_denominator"] == 0
