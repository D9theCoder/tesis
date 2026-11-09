"""Declared binary task analysis with complete repeat and assessment coverage.

Read saved artifacts only. No study, reviewer or target is executed. Historical
ordinal analyses stay immutable and cannot enter prospective binary populations.
"""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
import json
import math

from core.evaluation_contracts import TASK_CONTRACT, aware_time, content_hash
from evaluation.observer_reviews import discover_reviews
from evaluation.research_diagnostics import build_diagnostics, population_identity, task_result
from evaluation.research_plan import planned_coordinates, validate_condition_contrast_declaration, multiplicity_method
from evaluation.reporter import write_json_report
from tesis.artifact_catalog import ArtifactCatalog

ANALYSIS_SCHEMA_VERSION = 'study-analysis'
PRIMARY_CONDITIONS = ('linear_hybrid', 'akg_guided_hybrid')
BINARY_ENDPOINTS = ('outcome_success', 'qualified_success')
COORDINATE_AXES = ('provider', 'surface', 'security_level', 'payload_mode', 'experiment_condition', 'target_method', 'repeat_index')


def refuse_epoch_pooling(documents):
    identities = []
    for document in documents:
        if document.get('contract') == 'task-assessment-receipt':
            binding = document.get('epoch_binding') or {}
            identity = {k: binding.get(k) for k in ('task_sha256', 'policy_sha256', 'fixture', 'oracle_sha256',
                'plan', 'experiment_epoch_id', 'scoring_epoch_id', 'review_policy_sha256', 'source_hashes_sha256')}
            if not all(identity.get(k) for k in ('task_sha256', 'policy_sha256', 'fixture', 'scoring_epoch_id', 'source_hashes_sha256')):
                raise ValueError('unavailable_receipt_epoch')
        else:
            identity, missing = population_identity(document)
            if missing:
                raise ValueError('unavailable_task_epoch:' + ','.join(missing))
        identities.append(content_hash(identity))
    if len(set(identities)) > 1:
        raise ValueError('incompatible_task_policy_fixture_budget_source_epochs')
    return identities[0] if identities else 'empty_population'


def _holm(p_values, *, family_size):
    if family_size < len(p_values):
        raise ValueError('declared comparison family cannot shrink')
    adjusted, running = [None] * len(p_values), 0.0
    for position, (value, index) in enumerate(sorted((p, i) for i, p in enumerate(p_values) if p is not None)):
        running = max(running, min(1.0, value * (family_size - position)))
        adjusted[index] = running
    return adjusted


def adjust_binary_family(p_values, *, declaration, family_size):
    if family_size < len(p_values):
        raise ValueError('declared comparison family cannot shrink')
    if multiplicity_method(declaration) == 'holm':
        return _holm(p_values, family_size=family_size)
    return [min(1.0, value * family_size) if value is not None else None for value in p_values]


def paired_exact_binary(pairs):
    """Two-sided exact McNemar comparison of declared independent matched pairs."""
    if any(type(left) is not int or type(right) is not int or left not in (0, 1) or right not in (0, 1) for left, right in pairs):
        raise ValueError('paired binary analysis requires assessed 0/1 pairs')
    left_only = sum(left == 1 and right == 0 for left, right in pairs)
    right_only = sum(left == 0 and right == 1 for left, right in pairs)
    discordant = left_only + right_only
    p = min(1.0, 2 * sum(math.comb(discordant, k) / 2 ** discordant
            for k in range(min(left_only, right_only) + 1))) if discordant else 1.0
    return {'test': 'exact_mcnemar', 'pairs': len(pairs), 'discordant_pairs': discordant,
            'linear_only': left_only, 'akg_only': right_only,
            'risk_difference': sum(left - right for left, right in pairs) / len(pairs) if pairs else None,
            'p_value': p if pairs else None, 'reason': None if pairs else 'no_assessable_matched_pairs',
            'direction': 'linear_hybrid_minus_akg_guided_hybrid'}


def _axes(document):
    state, config = document.get('final_state') or {}, document.get('config') or {}
    result = {}
    for key in COORDINATE_AXES:
        result[key] = next((owner[key] for owner in (document, config, state) if key in owner), None)
    result['provider'] = result['provider'] or document.get('llm_provider') or config.get('llm_provider')
    result['security_level'] = result['security_level'] or config.get('level') or state.get('security_level')
    result['surface'] = result['surface'] or state.get('current_surface')
    result['block'] = document.get('experiment_block') or config.get('experiment_block') or state.get('experiment_block') or document.get('block')
    return result


def _declaration(plan):
    if plan.get('evaluation_contract') != TASK_CONTRACT:
        raise ValueError('historical_plan_is_read_only')
    if plan.get('plan_sha256') != content_hash({k: v for k, v in plan.items() if k != 'plan_sha256'}):
        raise ValueError('plan_content_hash_mismatch')
    if not plan.get('source_hashes_sha256') or not plan.get('epoch_id'):
        raise ValueError('plan_source_or_epoch_binding_missing')
    research = plan.get('research_config') or {}
    if not isinstance(research, Mapping):
        raise ValueError('research_config_must_be_a_mapping')
    designs = []
    for declared in (research.get('declaration'), plan.get('research_design')):
        if declared is None:
            continue
        if not isinstance(declared, Mapping):
            raise ValueError('research_declaration_must_be_a_mapping')
        nested = [declared[key] for key in ('design', 'research_design') if key in declared]
        for design in nested or [declared]:
            if not isinstance(design, Mapping):
                raise ValueError('research_design_must_be_a_mapping')
            designs.append(dict(design))
    if not designs:
        raise ValueError('research_design_missing')
    if any(design != designs[0] for design in designs[1:]):
        raise ValueError('conflicting_frozen_research_designs')
    design = designs[0]
    family = validate_condition_contrast_declaration(design)
    if not design.get('repeat_handling'):
        raise ValueError('declare_repeat_handling_before_analysis')
    if family['analysis_method'] != 'paired_exact_binary':
        raise ValueError('declared_binary_model_requires_its_own_frozen_model_specification')
    if not design.get('independent_matched_pairs'):
        raise ValueError('exact_paired_analysis_requires_declared_pair_independence')
    frozen = design.get('frozen_at') or plan.get('generated_at')
    aware_time(frozen)
    return {'family': family, 'design': design, 'frozen_at': frozen,
            'repeat_policy': design['repeat_handling'], 'endpoints': list(BINARY_ENDPOINTS)}


def _bound_to_plan(entry, plan, coordinate):
    record, state, config = entry.record, entry.record.get('final_state') or {}, entry.record.get('config') or {}
    if entry.ambiguous:
        return 'ambiguous_execution_identity'
    identity = record.get('research_plan_identity') or config.get('research_plan_identity') or state.get('research_plan_identity') or {}
    if identity.get('plan_sha256') != plan['plan_sha256'] or identity.get('epoch_id') != plan['epoch_id']:
        return 'plan_binding_mismatch'
    task = state.get('task_spec') or config.get('task_spec') or {}
    expected = (plan.get('task_catalog') or {}).get(f"{coordinate['surface']}:{coordinate['security_level']}")
    if not expected or task != expected:
        return 'frozen_task_binding_mismatch'
    epoch = config.get('scoring_policy_epoch') or state.get('scoring_policy_epoch') or {}
    recorded_source = record.get('source_hashes_sha256') or state.get('source_hashes_sha256') or epoch.get('source_hashes_sha256')
    if not recorded_source and epoch.get('source_hashes'):
        recorded_source = content_hash(epoch['source_hashes'])
    if recorded_source != plan['source_hashes_sha256'] or epoch.get('epoch_id') != plan['epoch_id']:
        return 'source_policy_epoch_mismatch'
    started = (record.get('timing') or {}).get('started_at') or record.get('started_at') or record.get('start_time') or state.get('started_at')
    try:
        if aware_time(started) < aware_time(plan['generated_at']):
            return 'execution_precedes_plan_freeze'
    except (ValueError, TypeError):
        return 'execution_chronology_missing'
    constraints = plan.get('constraints') or {}
    for name in ('fixture_id', 'protocol_version', 'candidate_budget'):
        if constraints.get(name) is not None and config.get(name) != constraints[name]:
            return f'{name}_mismatch'
    if constraints.get('scoring_oracles_sha256'):
        from evaluation.scoring_evidence import oracle_protocol_sources
        try:
            sources = oracle_protocol_sources(record)
        except (ValueError, KeyError, TypeError):
            return 'scoring_oracles_binding_mismatch'
        if content_hash(sources) != constraints['scoring_oracles_sha256']:
            return 'scoring_oracles_binding_mismatch'
    if constraints.get('token_price_schedule_sha256') and content_hash(config.get('token_price_schedule') or {}) != constraints['token_price_schedule_sha256']:
        return 'token_price_schedule_binding_mismatch'
    return None


def analyze_plan(plan, *, source_roots, review_roots):
    declaration = _declaration(plan)
    catalog = ArtifactCatalog(source_roots, review_roots).scan()
    planned = planned_coordinates(plan)
    if not planned or len({row.get('coordinate_id') for row in planned}) != len(planned):
        raise ValueError('plan_requires_unique_declared_coordinates')
    by_axes = defaultdict(list)
    for entry in catalog.runs:
        axes = _axes(entry.record)
        by_axes[tuple(axes.get(k) for k in ('block', *COORDINATE_AXES))].append(entry)
    rows, records, used = [], [], set()
    for coordinate in planned:
        key = tuple(coordinate.get(k) for k in ('block', *COORDINATE_AXES))
        candidates = by_axes.get(key, [])
        report = {'coordinate': deepcopy(coordinate), 'coordinate_id': coordinate['coordinate_id'],
                  'execution_id': None, 'status': 'unstarted', 'assessment_status': 'unavailable',
                  'outcome_success': None, 'qualified_success': None, 'reason': 'planned_not_started', 'source': None}
        expected = (plan.get('task_catalog') or {}).get(f"{coordinate['surface']}:{coordinate['security_level']}")
        config = {**coordinate, 'task_spec': expected,
                  'scoring_policy_epoch': {'epoch_id': plan['epoch_id'], 'source_hashes_sha256': plan['source_hashes_sha256']},
                  'research_plan_identity': {'plan_sha256': plan['plan_sha256'], 'epoch_id': plan['epoch_id']}}
        record = {'status': 'unstarted', 'config': config, 'task_result': {'contract': TASK_CONTRACT,
                  'outcome_success': None, 'qualified_success': None, 'attribution': 'unresolved',
                  'validity': {'status': 'unavailable', 'reason': 'planned_not_started'},
                  'chain': {'mode': (expected or {}).get('chain', {}).get('mode'), 'completed': None}},
                  'resources': {'experiment': {}, 'assessment': {}}}
        if len(candidates) > 1:
            report.update(status='ambiguous', reason='multiple_runs_for_planned_repeat')
            used.update(id(entry) for entry in candidates)
        elif candidates:
            entry = candidates[0]
            used.add(id(entry))
            report.update(execution_id=entry.record.get('execution_id'), source=entry.source,
                          status=entry.record.get('execution_status') or entry.record.get('status', 'unknown'))
            problem = _bound_to_plan(entry, plan, coordinate)
            if problem:
                report.update(assessment_status='incompatible', reason=problem)
                record['status'] = report['status']
            else:
                assessment = discover_reviews(catalog, entry)
                result = assessment.get('task_result') or task_result(entry.record)
                record = {**entry.record, 'task_result': result}
                if record.get('resources') and assessment.get('assessment_resources'):
                    record['resources'] = {**record['resources'], 'assessment': assessment['assessment_resources']}
                report.update(outcome_success=result['outcome_success'], qualified_success=result['qualified_success'],
                              attribution=result['attribution'], validity=result.get('validity'), chain=result.get('chain'),
                              resources=record.get('resources'), assessment=assessment,
                              assessment_status='assessed' if result['outcome_success'] is not None else 'unresolved',
                              reason=result.get('outcome_reason') or (result.get('validity') or {}).get('reason'))
        rows.append(report)
        records.append(record)
    comparisons = defaultdict(dict)
    for row, record in zip(rows, records):
        coordinate = row['coordinate']
        condition = coordinate.get('experiment_condition')
        if condition not in PRIMARY_CONDITIONS:
            continue
        base = {key: value for key, value in coordinate.items() if key not in {'experiment_condition', 'coordinate_id', 'coordinate_index', 'status'}}
        epoch, missing = population_identity(record)
        key = content_hash({'coordinate': base, 'epoch': epoch})
        comparisons[key][condition] = (row, record)
    strata = defaultdict(list)
    exclusions = Counter()
    for pair in comparisons.values():
        if set(pair) != set(PRIMARY_CONDITIONS):
            exclusions['unmatched_condition'] += 1
            continue
        left, right = (pair[c] for c in PRIMARY_CONDITIONS)
        try:
            refuse_epoch_pooling([left[1], right[1]])
        except ValueError as exc:
            exclusions[str(exc)] += 1
            continue
        coordinate = {k: v for k, v in left[0]['coordinate'].items() if k not in {'experiment_condition', 'coordinate_id', 'coordinate_index', 'status', 'repeat_index'}}
        strata[content_hash(coordinate)].append((coordinate, left[0], right[0]))
    paired = []
    for stratum, observations in strata.items():
        tests = []
        for endpoint in BINARY_ENDPOINTS:
            assessed = [(left[endpoint], right[endpoint]) for _, left, right in observations
                        if left[endpoint] is not None and right[endpoint] is not None]
            test = paired_exact_binary(assessed)
            test.update(endpoint=endpoint, planned_pairs=len(observations), unresolved_pairs=len(observations) - len(assessed),
                        assessment_selection='assessable_pairs_only; complete_population_coverage_reported_separately')
            tests.append(test)
        p_values = [t['p_value'] for t in tests]
        family_size = declaration['family']['family_size']
        adjusted = adjust_binary_family(p_values, declaration=declaration['family']['multiplicity'], family_size=family_size)
        for test, value in zip(tests, adjusted):
            test['adjusted_p_value'] = value
        paired.append({'stratum_sha256': stratum, 'coordinate': observations[0][0], 'tests': tests,
                       'multiplicity': declaration['family']['multiplicity'], 'family_size': 2,
                       'interpretation': 'non_significance_does_not_establish_equality'})
    extras = [{'execution_id': entry.record.get('execution_id'), 'source': entry.source,
               'reason': 'not_a_unique_planned_coordinate'} for entry in catalog.runs if id(entry) not in used]
    catalog.verify_unchanged()
    return {'schema_version': ANALYSIS_SCHEMA_VERSION, 'evaluation_contract': TASK_CONTRACT,
            'plan_sha256': plan['plan_sha256'], 'epoch_id': plan['epoch_id'], 'declaration': declaration,
            'planned': len(planned), 'rows': rows, 'status_counts': dict(Counter(row['status'] for row in rows)),
            'coverage': build_diagnostics(records), 'paired': {'results': paired, 'exclusions': dict(exclusions)},
            'extra_runs': extras, 'inputs': [v[2] for v in catalog.inputs.values()], 'diagnostics': catalog.diagnostics}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Analyze frozen binary task endpoints without pooling epochs')
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--source-root', action='append', default=[])
    parser.add_argument('--review-root', action='append', default=[])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    def roots(values):
        result = {}
        for value in values:
            name, _, path = value.partition('=')
            if not name or not path or name in result:
                raise ValueError('roots require unique NAME=PATH entries')
            result[name] = path
        return result
    try:
        report = analyze_plan(json.loads(args.plan.read_bytes()), source_roots=roots(args.source_root), review_roots=roots(args.review_root))
        write_json_report(args.output, report)
        print(json.dumps({'status': 'analyzed', 'planned': report['planned'], 'status_counts': report['status_counts'],
                          'paired_comparisons': len(report['paired']['results']), 'output': str(args.output)}))
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.exit(1, f'Binary task analysis failed: {type(exc).__name__}: {exc}\n')


if __name__ == '__main__':
    raise SystemExit(main())
