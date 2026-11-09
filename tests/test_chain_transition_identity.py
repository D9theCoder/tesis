"""Pure aggregation controls for independently verified transition inputs."""
from copy import deepcopy

from core.evaluation_contracts import chain_result
from tests.test_task_evidence_regressions import task_artifact


def transition(destination_id, timestamp):
    return {'route': {'route_id': destination_id}, 'lineage': {
        'source_visit_id': 'source-visit', 'source_candidate_id': 'source-candidate',
        'source_evidence_id': 'source-response', 'destination_visit_id': 'destination-visit',
        'destination_candidate_id': 'destination-candidate', 'destination_evidence_id': destination_id,
        'material_fingerprint': 'e' * 64},
        'source': {'visit_id': 'source-visit', 'evidence_id': 'source-response'},
        'destination': {'visit_id': 'destination-visit', 'evidence_id': destination_id, 'timestamp': timestamp},
        'route_ref': '#/final_state/chain_history/0', 'dependency_ref': '#/config/scoring_oracles/0', 'control_refs': []}


def fixture():
    artifact = task_artifact()
    spec = deepcopy(artifact['final_state']['task_spec'])
    spec['chain'] = {'mode': 'optional', 'minimum_transitions': 1, 'destination_goal': 'destination_confirmed'}
    artifact['final_state'].update(chain_history=[], chain_assessment={'assessed': True},
        verifier_history=[{'visit_id': 'destination-visit', 'achieved_outcomes': ['destination_confirmed']}])
    return artifact, spec


def test_repeated_response_proofs_do_not_add_a_transition():
    artifact, spec = fixture()
    first = transition('first-response', '2026-11-09T00:02:03+00:00')
    repeated = transition('retry-response', '2026-11-09T00:02:04+00:00')
    result = chain_result(artifact, spec, dependencies=[first, repeated])
    assert result['verified_transition_count'] == 1
    assert result['completed'] is True


def test_duplicate_order_does_not_replace_the_first_proven_completing_response():
    artifact, spec = fixture()
    first = transition('first-response', '2026-11-09T00:02:03+00:00')
    repeated = transition('retry-response', '2026-11-09T00:02:04+00:00')
    result = chain_result(artifact, spec, dependencies=[repeated, first])
    assert result['completed_destination_evidence_ids'] == ['first-response']
