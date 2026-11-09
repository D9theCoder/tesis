"""Pure task epoch/causal evidence controls after full-vector review retirement."""
from copy import deepcopy
import json

import pytest

from core.evaluation_contracts import assess_task
from core.historical_contracts import HISTORICAL_LABELS
from evaluation.thesis_scoring import read_historical_assessment, recorded_epoch_binding
from tests.test_task_evaluation import task_artifact


def test_named_study_epoch_requires_frozen_plan_identity():
    artifact = task_artifact()
    artifact['research_plan_identity'] = {'epoch_id': 'epoch'}
    result = assess_task(artifact)
    assert result['validity']['status'] == 'invalid'
    assert result['qualified_success'] is None


def test_matching_prospective_plan_identity_preserves_supported_outcome():
    artifact = task_artifact()
    artifact['research_plan_identity'] = {'epoch_id': 'epoch', 'plan_sha256': 'a' * 64}
    artifact['config']['scoring_policy_epoch'] = {'epoch_id': 'epoch'}
    assert assess_task(artifact)['qualified_success'] == 1
    artifact['config']['scoring_policy_epoch']['epoch_id'] = 'other'
    assert assess_task(artifact)['outcome_success'] is None


def test_historical_assessment_is_byte_preserving_read_only(tmp_path):
    historical = {'rubric_version': sorted(HISTORICAL_LABELS['thesis_rubric'])[0], 'Srun_final': 2.3, 'pending': True}
    path = tmp_path / 'historical.json'
    path.write_text(json.dumps(historical))
    raw = path.read_bytes()
    result = read_historical_assessment(path)
    assert result['recorded'] == historical
    assert result['status'] == 'historical_read_only'
    assert path.read_bytes() == raw
    assert recorded_epoch_binding(historical)['status'] == 'historical_unbound'
