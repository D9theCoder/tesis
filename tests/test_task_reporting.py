"""Pure formatter and source-bound catalog/export unit checks."""
from hashlib import sha256
import json
from evaluation.observer_export import build_projection
from evaluation.reporter import write_json_report
from tesis.artifact_catalog import ArtifactCatalog
from tesis.artifact_repository import ArtifactRepository
from tesis.report_formatters import format_task_result_table, format_model_resources_table


def record(eid='unit-run'):
    return {'schema_version': 'execution', 'run_id': eid, 'execution_id': eid,
        'execution_status': 'completed', 'status': 'success', 'security_outcome': 'unconfirmed',
        'config': {'repeat_index': 0}, 'final_state': {},
        'task_result': {'contract': 'task-evaluation', 'outcome_success': 0, 'attribution': 'not_applicable',
            'qualified_success': 0, 'validity': {'status': 'valid'}, 'chain': {'mode': 'none', 'status': 'not_applicable'}},
        'resources': {'experiment': {'cost': {'value': None}, 'elapsed_seconds': {'value': 2},
            'total_tokens': {'value': 10}, 'target_requests': {'value': 3}, 'provider_requests': {'value': 1}},
            'per_model': [{'provider': 'unit', 'model': 'actual-model', 'route': 'actual-route', 'roles': ['orchestrator'],
                'cache_write_tokens': {'value': None}, 'input_tokens': {'value': 8}, 'output_tokens': {'value': 2}}]}}


def test_task_table_keeps_nonachievement_and_unavailable_cost_separate_from_lifecycle():
    source = record()
    rendered = format_task_result_table(source)
    assert 'completed' in rendered and 'not_applicable' in rendered
    assert 'N/A' in rendered and 'Outcome' in rendered and 'Qualified' in rendered
    assert 'Srun' not in rendered and 'Spayload' not in rendered
    model = format_model_resources_table(source)
    assert 'actual-model' in model and 'actual-route' in model and 'N/A' in model


def test_superseded_sources_stay_present_but_are_excluded_from_discovery(tmp_path):
    accepted = tmp_path / 'accepted.json'
    retired = tmp_path / '_superseded_matrix-2026-10-30' / 'run.json'
    write_json_report(accepted, record('accepted'))
    write_json_report(retired, record('superseded'))
    assert [row.record['execution_id'] for row in ArtifactCatalog({'source': tmp_path}, {}).scan().runs] == ['accepted']
    assert [row.execution_id for row in ArtifactRepository(tmp_path).scan()] == ['accepted']
    assert retired.exists()


def test_current_export_reads_stored_task_resources_and_preserves_source_bytes(tmp_path):
    source = record()
    path = tmp_path / 'run.json'
    write_json_report(path, source)
    raw = path.read_bytes()
    projection = build_projection(ArtifactCatalog({'source': tmp_path}, {}))
    run = projection['runs'][0]
    assert run['task_result']['outcome_success'] == 0
    assert run['resources']['experiment']['cost']['value'] is None
    assert run['source']['sha256'] == sha256(raw).hexdigest()
    assert 'graded_scores' not in run and 'runtime_scores' not in run
    assert path.read_bytes() == raw


def test_historical_export_does_not_reconstruct_current_results(tmp_path):
    source = record()
    source.pop('task_result')
    source.update(composite_score=3.25, composite_components={'Sexploit': 4})
    write_json_report(tmp_path / 'old.json', source)
    projection = build_projection(ArtifactCatalog({'source': tmp_path}, {}))
    run = projection['runs'][0]
    assert run['task_result'] is None
    assert run['historical']['status'] == 'historical_read_only'
    assert run['historical']['recorded_composite'] == 3.25
    assert run['historical']['recorded_components'] == {'Sexploit': 4}
