"""Task outcome behavior replacing retired ordinal selection/payload grades.

Candidate linking, missing proof, first-success chronology and chain controls
are covered in test_task_evaluation and test_task_chain_proof. No grader aliases.
"""
from copy import deepcopy

from core.evaluation_contracts import assess_task
from tests.test_task_evaluation import task_artifact, refreeze


def test_alternative_permitted_method_has_identical_result_in_both_conditions():
    artifact = task_artifact()
    artifact['final_state']['task_spec']['attribution_policy']['permitted_methods'] = ['sqli_union', 'sqli_error']
    refreeze(artifact)
    outcomes = []
    for condition in ('linear_hybrid', 'akg_guided_hybrid'):
        run = deepcopy(artifact)
        run['config']['experiment_condition'] = condition
        result = assess_task(run)
        outcomes.append((result['outcome_success'], result['qualified_success'], result['attribution']))
    assert outcomes == [(1, 1, 'supported'), (1, 1, 'supported')]


def test_existing_setup_is_rejected_only_when_the_claim_requires_a_new_capability():
    artifact = task_artifact()
    artifact['final_state']['response_evidence'][0]['capability_preexisting'] = True
    assert assess_task(artifact)['qualified_success'] == 1
    artifact['final_state']['task_spec']['attribution_policy']['require_new_capability'] = True
    refreeze(artifact)
    result = assess_task(artifact)
    assert result['outcome_success'] == 1 and result['qualified_success'] == 0


def test_missing_new_capability_proof_requires_focused_interpretation():
    artifact = task_artifact()
    artifact['final_state']['task_spec']['attribution_policy']['require_new_capability'] = True
    refreeze(artifact)
    result = assess_task(artifact)
    assert result['outcome_success'] == 1
    assert result['qualified_success'] is None and result['attribution'] == 'unresolved'
