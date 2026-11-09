"""Source/policy/chronology integrity retained from the ordinal scorer campaign.

Numeric floors, vectors, weighted arithmetic and TUI grade controls were retired.
The corresponding live source binding, NULL and first-path controls remain in
this suite and the task/evidence unit suites. No historical run is rescored.
"""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import pytest
from core.historical_contracts import HISTORICAL_LABELS

from evaluation.thesis_scoring import (build_epoch_binding, seal_epoch_binding,
    receipt_compatibility_key, finalize_reviews, review_queue, validate_epoch_binding)
from tests.test_task_evaluation import task_artifact, source_file, decision


def test_distinct_source_executions_share_only_the_compatible_population(tmp_path):
    artifact = task_artifact()
    left = build_epoch_binding(artifact, source_sha256='a' * 64)
    changed = deepcopy(artifact)
    changed['run_id'], changed['execution_id'] = 'other-run', 'other-execution'
    right = build_epoch_binding(changed, source_sha256='b' * 64)
    left_receipt = {'contract': 'task-assessment-receipt', 'epoch_binding': left}
    right_receipt = {'contract': 'task-assessment-receipt', 'epoch_binding': right}
    assert left != right
    assert receipt_compatibility_key(left_receipt) == receipt_compatibility_key(right_receipt)
    with pytest.raises(ValueError): validate_epoch_binding(left_receipt, {'epoch_binding': right})


@pytest.mark.parametrize('field', ['task_sha256', 'policy_sha256', 'fixture', 'plan', 'scoring_epoch_id', 'review_policy_sha256'])
def test_distinct_task_rules_and_epochs_cannot_be_pooled(field):
    binding = build_epoch_binding(task_artifact(), source_sha256='a' * 64)
    left = {'contract': 'task-assessment-receipt', 'epoch_binding': binding}
    changed = deepcopy(binding)
    changed[field] = {'foreign': True} if field in {'fixture', 'plan'} else 'b' * 64
    right = {'contract': 'task-assessment-receipt', 'epoch_binding': seal_epoch_binding(changed)}
    assert receipt_compatibility_key(left) != receipt_compatibility_key(right)


def test_old_receipt_cannot_enter_a_current_population():
    with pytest.raises(ValueError): receipt_compatibility_key({'rubric_version': sorted(HISTORICAL_LABELS['thesis_rubric'])[0]})


def test_saved_review_cannot_be_overwritten_under_the_same_source(tmp_path):
    source = source_file(tmp_path, task_artifact(interpretation=True))
    queue = review_queue(source)
    d = decision(queue, 'rejected')
    first = finalize_reviews(source, [d], output_dir=tmp_path / 'review')
    raw = Path(first['receipt_path']).read_bytes()
    changed = dict(d, verdict='supported')
    with pytest.raises(ValueError): finalize_reviews(source, [changed], output_dir=tmp_path / 'review')
    assert Path(first['receipt_path']).read_bytes() == raw


def test_binding_checks_remain_active_under_optimized_python():
    script = 'from evaluation.thesis_scoring import validate_epoch_binding\ntry:\n validate_epoch_binding({}, {})\nexcept ValueError:\n print("rejected")\nelse:\n raise SystemExit("guard disappeared")\n'
    result = subprocess.run([sys.executable, '-O', '-c', script], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and result.stdout.strip() == 'rejected'
