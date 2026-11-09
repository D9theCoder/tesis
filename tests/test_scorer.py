"""Pure terminal report publication, without running a workflow graph."""
from copy import deepcopy

from core.scorer import scorer, build_score_report
from tests.test_task_evaluation import task_artifact


def test_terminal_node_publishes_one_compact_result_and_preserves_input():
    artifact = task_artifact()
    state = {**artifact['final_state'], 'config': artifact['config'], 'run_id': artifact['run_id'],
             'execution_id': artifact['execution_id'], 'started_at': artifact['started_at'],
             'validation_scope': artifact['validation_scope']}
    before = deepcopy(state)
    update = scorer(state)
    assert update['task_result']['outcome_success'] == update['task_result']['qualified_success'] == 1
    assert update['score_report']['task_result'] == update['task_result']
    assert state == before
    assert 'Srun' not in update and 'composite_scores' not in update


def test_no_task_spec_keeps_terminal_assessment_unavailable():
    result = build_score_report({})['task_result']
    assert result['outcome_success'] is None and result['qualified_success'] is None
    assert result['validity']['reason'] == 'task_spec_missing'
