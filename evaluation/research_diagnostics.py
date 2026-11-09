"""Binary task coverage and independently available process/resource summaries.

Every planned repeat remains visible. Costs conserve run spending, preserve
accounting identity and include failures; review overhead stays separate.
"""
from __future__ import annotations
from collections import Counter, defaultdict
from collections.abc import Mapping
from core.evaluation_contracts import TASK_CONTRACT, content_hash, qualified_success
from evaluation.research_metrics import build_resource_report


def task_result(artifact):
    state = artifact.get('final_state') or {}
    result = artifact.get('task_result') or state.get('task_result')
    if not isinstance(result, Mapping) or result.get('contract') != TASK_CONTRACT:
        return {'contract': TASK_CONTRACT, 'outcome_success': None, 'qualified_success': None,
                'attribution': 'unresolved', 'validity': {'status': 'unavailable', 'reason': 'task_result_missing'},
                'chain': {'status': 'unavailable', 'completed': None}}
    try:
        expected = qualified_success(result.get('outcome_success'), result.get('attribution'))
        if expected != result.get('qualified_success'):
            raise ValueError('qualified result contradicts attribution')
    except ValueError as exc:
        return {'contract': TASK_CONTRACT, 'outcome_success': None, 'qualified_success': None,
                'attribution': 'unresolved', 'validity': {'status': 'invalid', 'reason': str(exc)},
                'chain': {'status': 'unavailable', 'completed': None}}
    return dict(result)


def population_identity(artifact):
    state, config = artifact.get('final_state') or {}, artifact.get('config') or {}
    task = state.get('task_spec') or config.get('task_spec') or artifact.get('task_spec') or {}
    epoch = config.get('scoring_policy_epoch') or state.get('scoring_policy_epoch') or {}
    plan = artifact.get('research_plan_identity') or config.get('research_plan_identity') or {}
    identity = {'task_sha256': task.get('task_sha256'), 'policy_sha256': task.get('policy_sha256'),
                'fixture': task.get('fixture'), 'budget': task.get('budget'),
                'source_sha256': epoch.get('source_hashes_sha256') or (content_hash(epoch['source_hashes']) if epoch.get('source_hashes') else None),
                'epoch_id': epoch.get('epoch_id'), 'plan': plan,
                'attribution_policy': task.get('attribution_policy'), 'comparison': task.get('comparison')}
    missing = [key for key in ('task_sha256', 'policy_sha256', 'fixture', 'source_sha256', 'epoch_id') if not identity.get(key)]
    return identity, missing


def _reading_rollup(readings, *, population):
    available = [r for r in readings if isinstance(r, Mapping) and r.get('value') is not None]
    known = [r['known_subtotal'] for r in readings if isinstance(r, Mapping) and r.get('known_subtotal') is not None]
    reasons = Counter((r.get('reason') if isinstance(r, Mapping) else None) or 'measurement_missing' for r in readings if not isinstance(r, Mapping) or r.get('value') is None)
    reasons['measurement_missing'] += population - len(readings)
    reasons += Counter()
    units = {r.get('unit') for r in readings if isinstance(r, Mapping) and r.get('known_subtotal') is not None}
    compatible = len(units) <= 1
    return {'total': sum(r['value'] for r in available) if len(available) == population and compatible else None,
            'known_subtotal': sum(known) if known and compatible else None,
            'unit': next(iter(units), None) if compatible else None,
            'coverage': {'available_runs': len(available), 'planned_runs': population,
                         'unavailable_runs': population - len(available)}, 'unavailable_reasons': dict(reasons),
            'reason': 'incompatible_units' if not compatible else None if len(available) == population else 'incomplete_coverage'}


def _cost_rollup(resources, results, *, population):
    partitions = {}
    for index, resource in enumerate(resources):
        reading = resource.get('cost') if isinstance(resource, Mapping) else None
        if not isinstance(reading, Mapping):
            continue
        for source in reading.get('partitions', []):
            identity = {key: source.get(key) for key in ('currency', 'accounting_basis', 'billing_route', 'price_schedule_sha256')}
            target = partitions.setdefault(content_hash(identity), {**identity, 'known_subtotal': 0.0,
                    'priced_attempts': 0, 'runs': set()})
            target['known_subtotal'] += source['known_subtotal']
            target['priced_attempts'] += source.get('priced_attempts', 0)
            target['runs'].add(index)
    rows = []
    for partition in partitions.values():
        rows.append({**partition, 'known_subtotal': round(partition['known_subtotal'], 8),
                     'runs': len(partition['runs'])})
    complete = len(resources) == population and all(isinstance(r.get('cost'), Mapping) and r['cost'].get('value') is not None for r in resources)
    identities = {(r['cost'].get('currency'), r['cost'].get('accounting_basis'), r['cost'].get('billing_route'),
                   r['cost'].get('price_schedule_sha256')) for r in resources if isinstance(r.get('cost'), Mapping) and r['cost'].get('value') is not None}
    compatible = len(identities) == 1
    total = round(sum(r['cost']['value'] for r in resources), 8) if complete and compatible else None
    ratio = {}
    for name in ('outcome_success', 'qualified_success'):
        successes = sum(result.get(name) == 1 and (result.get('validity') or {}).get('status') == 'valid' for result in results)
        unresolved = sum(result.get(name) is None or (result.get('validity') or {}).get('status') != 'valid' for result in results)
        ratio[name] = {'value': total / successes if total is not None and successes and not unresolved else None,
            'successes': successes, 'unresolved_assessments': unresolved, 'planned_runs': population,
            'reason': 'no_verified_successes' if not successes else 'assessment_coverage_incomplete' if unresolved else
                      'cost_coverage_incomplete' if not complete else 'incompatible_accounting_identity' if not compatible else None}
    return {'total': total, 'partitions': rows,
            'complete_cost_runs': sum(isinstance(r.get('cost'), Mapping) and r['cost'].get('value') is not None for r in resources),
            'planned_runs': population, 'cost_per_outcome_success': ratio['outcome_success'],
            'cost_per_qualified_success': ratio['qualified_success'],
            'reason': None if total is not None else 'incompatible_accounting_identity' if complete and not compatible else 'cost_coverage_incomplete'}


def resource_rollup(reports, results):
    experiment = [report.get('experiment') or {} for report in reports]
    population = len(reports)
    names = sorted({key for resource in experiment for key, reading in resource.items()
                    if key != 'cost' and isinstance(reading, Mapping) and 'coverage' in reading})
    metrics = {name: _reading_rollup([r[name] for r in experiment if name in r], population=population) for name in names}
    metrics['cost'] = _cost_rollup(experiment, results, population=population)
    assessment = [r.get('assessment') or {} for r in reports]
    review_names = sorted({key for r in assessment for key, value in r.items()
                          if key != 'cost' and isinstance(value, Mapping) and 'coverage' in value})
    reviews = {name: _reading_rollup([r[name] for r in assessment if name in r], population=population) for name in review_names}
    requested = [r for r in assessment if 'cost' in r]
    reviews['cost'] = _cost_rollup(requested, [], population=len(requested))
    reviews['recorded_review_runs'] = len(requested)
    return {'experiment': metrics, 'assessment': reviews}


def _coverage(records):
    results = [task_result(row) for row in records]
    statuses = Counter(row.get('execution_status') or ('unstarted' if row.get('status') in {'planned', 'unstarted', 'skipped'} else
                       {'success': 'completed', 'error': 'failed', 'cancelled': 'interrupted'}.get(row.get('status'), 'unknown')) for row in records)
    valid = [r for r in results if (r.get('validity') or {}).get('status') == 'valid']
    report = {'planned_runs': len(records), 'started_runs': sum(v for k, v in statuses.items() if k not in {'unstarted', 'unknown'}),
              'execution_status_counts': dict(statuses),
              'task_validity_counts': dict(Counter((r.get('validity') or {}).get('status', 'unavailable') for r in results)),
              'valid_task_runs': len(valid), 'attribution_counts': dict(Counter(r['attribution'] for r in results))}
    for name in ('outcome_success', 'qualified_success'):
        successes = sum(r.get(name) == 1 for r in valid)
        failures = sum(r.get(name) == 0 for r in valid)
        unresolved = len(valid) - successes - failures
        report[name] = {'successes': successes, 'non_achievements': failures, 'unresolved': unresolved,
            'valid_runs': len(valid), 'assessable_runs': successes + failures,
            'confirmed_success_coverage': successes / len(valid) if valid else None,
            'rate': successes / len(valid) if valid and not unresolved else None,
            'assessable_only_rate': successes / (successes + failures) if successes + failures else None,
            'reason': 'no_valid_tasks' if not valid else 'assessment_incomplete_lower_bound' if unresolved else None}
    chain_groups = {}
    for mode in ('none', 'optional', 'required'):
        rows = [r.get('chain') or {} for r in valid if (r.get('chain') or {}).get('mode') == mode]
        applicable = mode != 'none'
        completed = sum(r.get('completed') is True for r in rows)
        unresolved = sum(r.get('completed') is None for r in rows) if applicable else 0
        chain_groups[mode] = {'declared_runs': len(rows), 'completed': completed, 'unresolved': unresolved,
            'completion_rate': completed / len(rows) if applicable and rows and not unresolved else None,
            'verified_transitions': sum(r.get('verified_transition_count') or 0 for r in rows),
            'reason': 'not_applicable' if not applicable else 'no_applicable_tasks' if not rows else 'assessment_incomplete' if unresolved else None}
    report['chain'] = chain_groups
    return report, results


def diagnostic_record(artifact, *, assessment=None):
    result = assessment.get('task_result') if isinstance(assessment, Mapping) else task_result(artifact)
    resources = artifact.get('resources') or build_resource_report(artifact)
    config = artifact.get('config') or {}
    return {'execution_id': artifact.get('execution_id'), 'run_id': artifact.get('run_id'),
            'repeat_index': config.get('repeat_index', artifact.get('repeat_index')), 'execution_status': artifact.get('execution_status'),
            'task_result': result, 'resources': resources, 'source_sha256': artifact.get('source_sha256')}


def build_diagnostics(records):
    records = list(records)
    groups, unbound = defaultdict(list), []
    for row in records:
        identity, missing = population_identity(row)
        if missing:
            unbound.append({'execution_id': row.get('execution_id'), 'missing': missing})
        else:
            config = row.get('config') or {}
            key = content_hash({'epoch': identity, 'provider': config.get('provider') or row.get('llm_provider'),
                'model': config.get('model') or row.get('model'), 'condition': config.get('experiment_condition'),
                'surface': config.get('surface'), 'level': config.get('security_level') or config.get('level'),
                'target_method': config.get('target_method')})
            groups[key].append(row)
    populations = []
    for identity, rows in groups.items():
        coverage, results = _coverage(rows)
        reports = [row.get('resources') or build_resource_report(row) for row in rows]
        populations.append({'population_sha256': identity, 'identity': population_identity(rows[0])[0],
                            **coverage, 'resources': resource_rollup(reports, results)})
    coverage, _ = _coverage(records)
    return {'contract': 'task-diagnostics', 'coverage': coverage, 'populations': populations,
            'unbound_runs': unbound, 'unbound_count': len(unbound),
            'pooling_policy': 'separate_task_policy_fixture_budget_source_epochs',
            'repeat_policy': 'retain_every_planned_repeat'}
