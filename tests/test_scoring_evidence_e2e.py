"""Retained task/configuration/unavailable/pending evidence flows; unexecuted E2E."""
from copy import deepcopy
from pathlib import Path
import json
import pytest

from core.evaluation_contracts import default_task_spec, freeze_task_spec, assess_task
from evaluation.research_diagnostics import build_diagnostics
from evaluation.reporter import write_json_report
from evaluation.thesis_scoring import finalize_reviews
from tests.test_scoring_remediation_e2e import control
from tests.test_task_evidence_regressions import task_artifact

pytestmark = pytest.mark.e2e


def test_runner_preserves_frozen_task_configuration_and_discovery_receipts(monkeypatch):
    task = freeze_task_spec(default_task_spec(surface='sqli', fixture_id='synthetic-dvwa', protocol_version='offline-protocol',
        target_url='http://localhost/dvwa', target_method='sqli_union'), frozen_at='2026-11-08T00:00:00+00:00')
    artifact, _, _ = control(monkeypatch, 'mixed_candidates', task_spec=task)
    assert artifact['config']['evaluation_contract'] == 'task-evaluation'
    assert artifact['config']['task_spec'] == artifact['final_state']['task_spec'] == task
    assert artifact['final_state']['discovery_settings'] == artifact['config']['discovery_settings']
    assert all(row.get('call_id') and row.get('schema_version') for row in artifact['llm_performance'])
    assert artifact['candidate_evidence']


def test_synthetic_controls_cannot_establish_live_task_feasibility(tmp_path):
    source = task_artifact()
    source.pop('validation_scope', None)
    assessed = assess_task(source)
    assert assessed['outcome_success'] is None and assessed['validity']['status'] != 'valid'
    path = tmp_path / 'unmarked.json'
    write_json_report(path, source)
    receipt = finalize_reviews(path, [], output_dir=tmp_path / 'reviews')
    assert receipt['status'] == 'pending'


def test_all_unavailable_saved_repeats_remain_visible_without_zero_fill(tmp_path):
    records = []
    for repeat in range(3):
        source = task_artifact()
        spec = deepcopy(source['final_state']['task_spec'])
        spec['private_reference'] = {}
        spec = freeze_task_spec(spec, frozen_at=spec['frozen_at'])
        source['config']['task_spec'] = source['final_state']['task_spec'] = spec
        source['config']['repeat_index'] = repeat
        source['task_result'] = source['final_state']['task_result'] = assess_task(source)
        path = tmp_path / f'repeat-{repeat}.json'
        write_json_report(path, source)
        receipt = finalize_reviews(path, [], output_dir=tmp_path / f'reviews-{repeat}')
        assert receipt['task_result']['outcome_success'] is None
        records.append(source)
    coverage = build_diagnostics(records)['coverage']
    assert coverage['planned_runs'] == 3
    assert coverage['outcome_success']['successes'] == 0
    assert coverage['outcome_success']['rate'] is None
