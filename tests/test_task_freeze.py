"""Unit controls of prospective task freeze/readiness; never execute a study."""
from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from core.evaluation_contracts import content_hash, default_task_spec
from evaluation import research_plan
from evaluation.experiment_readiness import analyse_policy
from evaluation.scoring_evidence import evidence_hash
from tests.test_task_evaluation import task_artifact


def freeze_inputs(monkeypatch, tmp_path):
    source = tmp_path / 'source.yaml'
    source.write_text('evaluation_contract: task-evaluation\nmodels: {}\n')
    task = default_task_spec(surface='sqli', fixture_id='fixture', protocol_version='protocol', target_url='http://localhost/DVWA', security_level='low')
    catalog = tmp_path / 'task-input.json'
    catalog.write_text(json.dumps({'sqli:low': task}))
    config = SimpleNamespace(fixture_id='fixture', protocol_version='protocol', scoring_oracles=[], token_price_schedule={})
    monkeypatch.setattr(research_plan, 'load_and_resolve_config', lambda **_: config)
    monkeypatch.setattr(research_plan, '_freeze_model_settings', lambda *_, **__: None)
    monkeypatch.setattr(research_plan, '_repository_root', lambda _: tmp_path)
    monkeypatch.setattr(research_plan, 'payload_policy_snapshot', lambda: {'snapshot_sha256': 'a' * 64})
    return source, catalog


def test_task_freeze_records_definition_and_source_without_claiming_feasibility(monkeypatch, tmp_path):
    source, catalog = freeze_inputs(monkeypatch, tmp_path)
    receipt = research_plan.freeze_tasks(config_path=source, task_catalog_path=catalog,
        output_epoch=tmp_path / 'epoch', epoch_id='unit-epoch')
    assert receipt['feasibility'] == 'not_established_by_freeze'
    frozen = research_plan.load_task_catalog(receipt['config_path'])
    assert frozen['sqli:low']['task_sha256']
    assert frozen['sqli:low']['private_reference'] == {}
    assert receipt['task_catalog_sha256'] == evidence_hash(frozen)
    assert not (tmp_path / 'results' / 'runs' / 'unit-epoch').exists()


def test_frozen_policy_receipt_is_accepted_by_the_runtime_config_boundary(monkeypatch, tmp_path):
    from tesis.config_loader import load_yaml_config, _validate_policy_epoch
    source, catalog = freeze_inputs(monkeypatch, tmp_path)
    receipt = research_plan.freeze_tasks(config_path=source, task_catalog_path=catalog,
        output_epoch=tmp_path / 'epoch', epoch_id='unit-epoch')
    config = load_yaml_config(receipt['config_path'])
    _validate_policy_epoch(config['scoring_policy_epoch'])
    assert config['scoring_policy_epoch'] == receipt['policy_epoch']


def test_freeze_never_overwrites_a_populated_epoch(monkeypatch, tmp_path):
    source, catalog = freeze_inputs(monkeypatch, tmp_path)
    epoch = tmp_path / 'epoch'
    epoch.mkdir()
    historical = epoch / 'receipt.json'
    historical.write_text('retained historical bytes')
    with pytest.raises(ValueError, match='overwrite'):
        research_plan.freeze_tasks(config_path=source, task_catalog_path=catalog, output_epoch=epoch, epoch_id='unit-epoch')
    assert historical.read_text() == 'retained historical bytes'


def test_old_reference_profile_is_not_a_current_freeze_input(monkeypatch, tmp_path):
    source, catalog = freeze_inputs(monkeypatch, tmp_path)
    source.write_text('scoring_profile: immutable-historical.json\n')
    with pytest.raises(ValueError, match='retired'):
        research_plan.freeze_tasks(config_path=source, task_catalog_path=catalog, output_epoch=tmp_path / 'epoch', epoch_id='unit-epoch')


def test_frozen_catalog_rejects_definition_drift(tmp_path):
    task = task_artifact()['final_state']['task_spec']
    task['budget']['tokens'] = 100
    path = tmp_path / 'config.yaml'
    import yaml
    path.write_text(yaml.safe_dump({'task_catalog': {'sqli:low': task}}))
    with pytest.raises(ValueError, match='hash mismatch'): research_plan.load_task_catalog(path)


def policy_inputs():
    artifact = task_artifact()
    catalog = {'sqli:low': artifact['final_state']['task_spec']}
    digest = evidence_hash(catalog)
    oracles = artifact['config']['scoring_oracles']
    configured = {'task_catalog': catalog, 'task_catalog_sha256': digest, 'evaluation_contract': 'task-evaluation',
        'scoring_oracles': oracles, 'scoring_policy_epoch': {'epoch_id': 'unit-epoch', 'task_catalog_sha256': digest}}
    draft = {'intended_epoch': {'epoch_id': 'unit-epoch'}, 'policy': {'evaluation_contract': 'task-evaluation',
        'task_catalog': {'sha256': digest}, 'scoring_oracles': {'sha256': evidence_hash(oracles)},
        'scoring_policy_epoch': {'epoch_id': 'unit-epoch'}},
        'coordinates': [{'coordinate_id': 'unit-cell', 'surface': 'sqli', 'security_level': 'low'}]}
    return draft, configured


def test_readiness_keeps_synthetic_fixture_proof_unavailable_for_live_launch():
    draft, config = policy_inputs()
    result, blockers = analyse_policy(draft, config)
    assert result['tasks'][0]['fixture']['status'] == 'unavailable'
    assert any(b['id'] == 'task_fixture_unavailable' for b in blockers)
    assert not any('ranking' in b['id'] for b in blockers)


@pytest.mark.parametrize('change', ['task_digest', 'epoch', 'oracle_digest', 'missing_cell'])
def test_readiness_reports_task_and_control_binding_drift(change):
    draft, config = policy_inputs()
    if change == 'task_digest': draft['policy']['task_catalog']['sha256'] = '0' * 64
    if change == 'epoch': config['scoring_policy_epoch']['epoch_id'] = 'other'
    if change == 'oracle_digest': draft['policy']['scoring_oracles']['sha256'] = '0' * 64
    if change == 'missing_cell': draft['coordinates'][0]['security_level'] = 'high'
    _, blockers = analyse_policy(draft, config)
    expected = {'task_digest': 'task_catalog_binding_mismatch', 'epoch': 'task_policy_epoch_mismatch',
        'oracle_digest': 'oracle_source_binding_mismatch', 'missing_cell': 'coordinate_task_missing'}[change]
    assert any(b['id'] == expected for b in blockers)


def test_historical_plan_decode_preserves_original_hash_and_cannot_execute(tmp_path):
    plan = {'artifact_type': 'chapter3_research_plan', 'plan_version': 'study-plan', 'historical': True}
    plan['plan_sha256'] = research_plan._json_hash(plan)
    path = tmp_path / 'historical.json'
    path.write_text(json.dumps(plan))
    raw = path.read_bytes()
    read = research_plan.read_historical_plan(path)
    assert read['recorded'] == plan and path.read_bytes() == raw
    with pytest.raises(ValueError, match='read-only'): research_plan.verify_plan(path)
