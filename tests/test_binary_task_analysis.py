"""Pure binary declaration/statistic/identity checks, no study execution."""
from copy import deepcopy
import pytest
from core.evaluation_contracts import content_hash
from evaluation.research_analysis import paired_exact_binary, _holm, _declaration, refuse_epoch_pooling
from evaluation.research_diagnostics import population_identity


def binding_document(epoch='unit-epoch'):
    return {'config': {'task_spec': {'task_sha256': 'a' * 64, 'policy_sha256': 'b' * 64,
        'fixture': {'fixture_id': 'unit-fixture', 'protocol_version': 'unit-controls'},
        'budget': {'visits': 3}, 'attribution_policy': {'review': 'unit-rule'}, 'comparison': {'common': True}},
        'scoring_policy_epoch': {'epoch_id': epoch, 'source_hashes_sha256': 'c' * 64}}}


def plan_document():
    document = {'evaluation_contract': 'task-evaluation', 'source_hashes_sha256': 'c' * 64, 'epoch_id': 'unit-epoch',
        'generated_at': '2026-11-09T00:00:00+00:00', 'research_design': {
            'pairing': 'same task and repeat', 'repeat_handling': 'independent matched trials',
            'independent_matched_pairs': True, 'multiple_comparisons': 'Holm binary family',
            'condition_contrast_family': {'outcomes': ['outcome_success', 'qualified_success'], 'family_size': 2,
                'analysis_method': 'paired_exact_binary', 'missing_outcome_policy': 'Retain every coordinate and unresolved value; report confirmed success coverage over valid tasks and explicit assessable-only denominators', 'multiplicity': 'Holm binary family'}}}
    document['plan_sha256'] = content_hash(document)
    return document


def test_exact_binary_test_uses_discordant_pairs_without_ordinal_endpoints():
    result = paired_exact_binary([(1, 0)] * 4 + [(1, 1), (0, 0)])
    assert result['discordant_pairs'] == 4
    assert result['p_value'] == .125
    assert result['risk_difference'] == pytest.approx(4 / 6)
    assert result['pairs'] == 6
    assert paired_exact_binary([])['p_value'] is None


def test_binary_endpoint_rejects_unavailable_and_nonbinary_values():
    for values in [[(1, None)], [(4, 1)], [(True, 0)]]:
        with pytest.raises(ValueError):
            paired_exact_binary(values)


def test_missing_endpoint_does_not_shrink_holm_family():
    assert _holm([.04, None], family_size=2) == [.08, None]


def test_source_bound_binary_declaration_refuses_content_drift_and_missing_repeat_rules():
    plan = plan_document()
    assert _declaration(plan)['endpoints'] == ['outcome_success', 'qualified_success']
    plan['research_design']['condition_contrast_family']['family_size'] = 1
    with pytest.raises(ValueError, match='plan_content_hash_mismatch'):
        _declaration(plan)
    plan = plan_document()
    plan['research_design'].pop('repeat_handling')
    plan['plan_sha256'] = content_hash({k: v for k, v in plan.items() if k != 'plan_sha256'})
    with pytest.raises(ValueError, match='repeat_handling'):
        _declaration(plan)


def test_epochs_budgets_and_missing_identity_cannot_pool():
    first = binding_document()
    assert refuse_epoch_pooling([first, deepcopy(first)]) != 'empty_population'
    for changed in [binding_document('other-epoch'), {'config': {}}]:
        with pytest.raises(ValueError):
            refuse_epoch_pooling([first, changed])
    changed = deepcopy(first)
    changed['config']['task_spec']['budget']['visits'] = 9
    with pytest.raises(ValueError):
        refuse_epoch_pooling([first, changed])
    assert not population_identity(first)[1]


def test_nested_and_top_level_frozen_analysis_declarations_must_agree():
    plan = plan_document()
    plan['research_config'] = {'declaration': {'design': deepcopy(plan['research_design'])}}
    plan['plan_sha256'] = content_hash({k: v for k, v in plan.items() if k != 'plan_sha256'})
    assert _declaration(plan)['repeat_policy'] == 'independent matched trials'
    plan['research_config']['declaration']['design']['repeat_handling'] = 'best repeat only'
    plan['plan_sha256'] = content_hash({k: v for k, v in plan.items() if k != 'plan_sha256'})
    with pytest.raises(ValueError, match='conflicting_frozen_research_designs'):
        _declaration(plan)


def test_empty_nested_design_does_not_fall_back_to_another_declaration():
    plan = plan_document()
    plan['research_config'] = {'declaration': {'design': {}}}
    plan['plan_sha256'] = content_hash({k: v for k, v in plan.items() if k != 'plan_sha256'})
    with pytest.raises(ValueError, match='conflicting_frozen_research_designs'):
        _declaration(plan)


def test_supported_adjustment_matches_the_frozen_method_and_keeps_missing_values():
    from evaluation.research_analysis import adjust_binary_family
    from evaluation.research_plan import validate_condition_contrast_declaration
    plan = plan_document()
    design = plan['research_design']
    design['multiple_comparisons'] = design['condition_contrast_family']['multiplicity'] = 'Bonferroni binary family'
    assert validate_condition_contrast_declaration(design)['multiplicity'] == 'Bonferroni binary family'
    assert adjust_binary_family([.01, .02], declaration='Bonferroni binary family', family_size=2) == [.02, .04]
    assert adjust_binary_family([.01, .02], declaration='Holm binary family', family_size=2) == [.02, .02]
    assert adjust_binary_family([.04, None], declaration='Bonferroni', family_size=2) == [.08, None]
    design['multiple_comparisons'] = design['condition_contrast_family']['multiplicity'] = 'unsupported procedure'
    with pytest.raises(ValueError, match='supported multiplicity'):
        validate_condition_contrast_declaration(design)


def analysis_inputs():
    from evaluation.research_plan import _block_coordinate_rows
    from types import SimpleNamespace
    coordinates = _block_coordinate_rows('selection', profiles=[{'profile_id': 'unit', 'model_name': 'unit-model',
        'reasoning_effort': 'medium'}], surfaces=['sqli'], levels=['low'], conditions=['linear_hybrid', 'akg_guided_hybrid'],
        repeats=2, candidate_budget=3, fixture_id='unit-fixture', protocol_version='unit-controls',
        policy_epoch_id='unit-epoch', guardrail_retry_enabled=False, guardrail_handling='none')
    plan = plan_document()
    task = binding_document()['config']['task_spec']
    plan.update(blocks={'selection': coordinates}, task_catalog={'sqli:low': task})
    plan['plan_sha256'] = content_hash({k: v for k, v in plan.items() if k != 'plan_sha256'})
    entries = []
    for row in coordinates:
        record = binding_document()
        record['config'].update(row, task_spec=task, experiment_block='selection',
            research_plan_identity={'plan_sha256': plan['plan_sha256'], 'epoch_id': plan['epoch_id']})
        outcome = int(row['experiment_condition'] == 'akg_guided_hybrid')
        record.update(execution_id=row['coordinate_id'], execution_status='completed', started_at='2026-11-09T00:01:00+00:00',
            task_result={'contract': 'task-evaluation', 'outcome_success': outcome, 'qualified_success': outcome,
                         'attribution': 'supported' if outcome else 'not_applicable', 'validity': {'status': 'valid'},
                         'chain': {'mode': 'none', 'status': 'not_applicable'}})
        entries.append(SimpleNamespace(record=record, ambiguous=False, source={'path': row['coordinate_id']}))
    return plan, coordinates, entries


def test_actual_planned_condition_indices_pair_and_repeats_share_one_stratum(monkeypatch):
    from types import SimpleNamespace
    from evaluation import research_analysis
    plan, coordinates, entries = analysis_inputs()
    assert len({row['coordinate_index'] for row in coordinates}) == 4
    catalog = SimpleNamespace(runs=entries, inputs={}, diagnostics=[], verify_unchanged=lambda: None)
    catalog.scan = lambda: catalog
    monkeypatch.setattr(research_analysis, 'ArtifactCatalog', lambda *_args: catalog)
    monkeypatch.setattr(research_analysis, 'discover_reviews', lambda *_args: {})
    report = research_analysis.analyze_plan(plan, source_roots={}, review_roots={})
    assert report['paired']['exclusions'] == {}
    assert len(report['paired']['results']) == 1
    comparison = report['paired']['results'][0]
    assert all(test['pairs'] == 2 and test['risk_difference'] == -1 for test in comparison['tests'])


def test_collected_oracle_proof_keeps_original_inputs_bound_and_rejects_tampering():
    from evaluation.research_analysis import _bound_to_plan
    plan, coordinates, entries = analysis_inputs()
    entry = entries[0]
    document = {'fixture_id': 'unit-fixture', 'protocol_version': 'unit-controls',
                'oracle_protocol': {'kind': 'dvwa_candidate_session', 'enabled': True}}
    source = {'source_id': 'protocol', 'origin': 'operator_fixture', 'document': document, 'sha256': content_hash(document)}
    entry.record['config']['scoring_oracles'] = [source]
    plan['constraints'] = {'scoring_oracles_sha256': content_hash([source])}
    assert _bound_to_plan(entry, plan, coordinates[0]) is None
    proof = {**document, 'status': 'confirmed', 'protocol_source_sha256': source['sha256']}
    derived = {'source_id': 'collected', 'origin': 'operator_fixture', 'document': proof, 'sha256': content_hash(proof)}
    entry.record['config']['scoring_oracles'].append(derived)
    assert _bound_to_plan(entry, plan, coordinates[0]) is None
    proof['protocol_source_sha256'] = 'f' * 64
    derived['sha256'] = content_hash(proof)
    assert _bound_to_plan(entry, plan, coordinates[0]) == 'scoring_oracles_binding_mismatch'
