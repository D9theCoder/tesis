"""Local task success and chain applicability remain separate terminal facts."""
from core.evaluation_contracts import assess_task
from tests.test_task_evaluation import task_artifact, refreeze


def test_optional_failed_chain_retains_independently_verified_local_goal():
    artifact = task_artifact()
    task = artifact['final_state']['task_spec']
    task['chain'] = {'mode': 'optional', 'minimum_transitions': 1, 'destination_goal': 'authenticated_session'}
    refreeze(artifact)
    artifact['final_state'].update(chain_history=[{'route_id': 'route', 'status': 'failed'}], chain_assessment={'assessed': True})
    result = assess_task(artifact)
    assert result['outcome_success'] == result['qualified_success'] == 1
    assert result['chain']['completed'] is False


def test_raw_confirmed_node_cannot_replace_candidate_execution_proof():
    artifact = task_artifact(success=False)
    artifact['final_state']['confirmed_vulns'] = ['sqli_union_confirmed']
    assert assess_task(artifact)['outcome_success'] == 0
