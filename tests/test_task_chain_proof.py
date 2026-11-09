"""Pure unit controls of independent dependency proof; no collector is executed."""
from copy import deepcopy
from datetime import datetime, timezone

import pytest

from core.evaluation_contracts import assess_task, chain_result
from evaluation.scoring_evidence import evidence_hash, verified_dependencies
from tests.test_task_evaluation import task_artifact, refreeze


def dependency_artifact():
    artifact = task_artifact()
    state = artifact['final_state']
    task = state['task_spec']
    task['scope']['surfaces'].append('brute_force')
    task['scope']['methods'].append('bf_dictionary')
    task['attribution_policy']['permitted_methods'].append('bf_dictionary')
    task['chain'] = {'mode': 'required', 'minimum_transitions': 1, 'destination_goal': 'bf_dictionary_confirmed'}
    refreeze(artifact)
    source = state['response_evidence'][0]
    state['verifier_history'][0]['achieved_outcomes'] = ['credentials_extracted']
    dest = {'agent_id': 'bf_dictionary', 'candidate_id': 'destination', 'visit_id': 'destination-visit',
        'evidence_id': 'destination-response', 'response_sha256': 'd' * 64, 'stage': 'exploit',
        'status_code': 200, 'signal_detected': True, 'principal_id': 'test-user',
        'initial_session_fingerprint': 'e' * 64, 'session_fingerprint': 'f' * 64,
        'timestamp': datetime.now(timezone.utc).isoformat(), 'consumed_source_evidence_id': source['evidence_id']}
    state['response_evidence'].append(dest)
    state['payload_candidates']['bf_dictionary'] = [{'candidate_id': 'destination', 'stage': 'exploit'}]
    state['payload_provenance']['destination'] = {'method': 'bf_dictionary', 'source': 'chain_derived', 'visit_id': dest['visit_id']}
    state['payload_validation_results']['bf_dictionary'] = [{'candidate_id': 'destination', 'valid': True, 'visit_id': dest['visit_id']}]
    state['verifier_history'].append({'agent_id': 'bf_dictionary', 'visit_id': dest['visit_id'],
        'verifier_id': 'destination-verifier', 'decision': 'confirmed', 'source': 'method_agent_evidence',
        'confirmed_vulns': ['bf_dictionary_confirmed'], 'evidence_refs': ['#/final_state/response_evidence/1']})
    identity = {'fixture_id': 'fixture', 'protocol_version': 'protocol'}
    att = {**identity, 'run_id': artifact['run_id'], 'execution_id': artifact['execution_id'],
        'method': 'bf_dictionary', 'candidate_id': 'destination', 'visit_id': dest['visit_id'],
        'evidence_id': dest['evidence_id'], 'response_sha256': dest['response_sha256'], 'kind': 'session',
        'principal_id': dest['principal_id'], 'expected_principal_id': dest['principal_id'],
        'initial_session_fingerprint': dest['initial_session_fingerprint'], 'session_fingerprint': dest['session_fingerprint'],
        'timestamp': dest['timestamp'], 'credentials_valid': True, 'new_session': True, 'initial_authenticated': False}
    session_doc = {**identity, 'oracle_protocol': {'kind': 'dvwa_candidate_session', 'enabled': True},
        'candidate_replay': deepcopy(att), 'attestations': [att], 'controls': [
            {**identity, **att, 'expected_confirmed': True},
            {**identity, 'principal_id': 'wrong-user', 'expected_principal_id': 'test-user',
             'initial_session_fingerprint': 'a' * 64, 'session_fingerprint': 'a' * 64,
             'credentials_valid': False, 'new_session': False, 'expected_confirmed': False}]}
    session = {'source_id': 'independent-unit-session', 'origin': 'offline_control', 'document': session_doc,
               'sha256': evidence_hash(session_doc)}
    artifact['config']['scoring_oracles'].append(session)
    dest['oracle_ref'] = '#/config/scoring_oracles/1/document/attestations/0'
    dependency = {**identity, 'run_id': artifact['run_id'], 'execution_id': artifact['execution_id'],
        'route_id': 'route', 'source_candidate_id': source['candidate_id'], 'source_visit_id': source['visit_id'],
        'candidate_id': dest['candidate_id'], 'visit_id': dest['visit_id'],
        'source_evidence_id': source['evidence_id'], 'destination_evidence_id': dest['evidence_id'],
        'source_response_sha256': source['response_sha256'], 'destination_response_sha256': dest['response_sha256'],
        'material_fingerprint': '1' * 64, 'depends_on_source': True,
        'source_at': source['timestamp'], 'consumed_at': dest['timestamp'], 'verified_at': dest['timestamp']}
    controls = []
    for name, truth, digest in [('positive-source', True, '2'), ('negative-source', False, '3')]:
        controls.append({'control': name, 'source_available': truth, 'expected_source_available': truth,
            'destination_confirmed': truth, 'expected_destination_confirmed': truth,
            'response_sha256': digest * 64, 'status_code': 200,
            'session_fingerprint': digest * 64, 'initial_session_fingerprint': digest * 64})
    dependency['controls'] = [{k: c[k] for k in ('control', 'source_available', 'destination_confirmed', 'response_sha256', 'status_code')} for c in controls]
    doc = {**identity, 'dependencies': [dependency], 'dependency_controls': controls}
    artifact['config']['scoring_oracles'].append({'source_id': 'independent-unit-dependency', 'origin': 'offline_control', 'document': doc, 'sha256': evidence_hash(doc)})
    route = {'route_id': 'route', 'source': 'credentials_extracted', 'target': 'bf_dictionary',
        'target_agent': 'bf_dictionary', 'target_visit_id': dest['visit_id'], 'status': 'executed',
        'preconditions': ['credentials_extracted'], 'prerequisite_evidence_refs': {'credentials_extracted': ['#/final_state/verifier_history/0']},
        'source_evidence_refs': ['#/final_state/response_evidence/0'], 'destination_evidence_refs': ['#/final_state/response_evidence/1'],
        'destination_verifier_id': 'destination-verifier', 'consumption': [{
            'route_id': 'route', 'source_candidate_id': source['candidate_id'], 'source_visit_id': source['visit_id'],
            'candidate_id': dest['candidate_id'], 'visit_id': dest['visit_id'], 'source_evidence_id': source['evidence_id'],
            'destination_evidence_id': dest['evidence_id'], 'dependency_ref': '#/config/scoring_oracles/2/document/dependencies/0'}]}
    state.update(chain_history=[route], chain_assessment={'assessed': True})
    return artifact


def test_independent_source_consumption_completes_declared_destination_goal():
    artifact = dependency_artifact()
    assert len(verified_dependencies(artifact)) == 1
    result = assess_task(artifact)
    assert result['chain']['completed'] is True and result['chain']['verified_transition_count'] == 1
    assert result['successful_path']['candidate_id'] == 'destination'
    assert result['verified_at'] == artifact['final_state']['response_evidence'][1]['timestamp']


def test_duplicate_receipts_and_retry_labels_do_not_add_verified_transitions():
    artifact = dependency_artifact()
    artifact['final_state']['chain_history'] *= 3
    result = chain_result(artifact, artifact['final_state']['task_spec'])
    assert result['verified_transition_count'] == 1


@pytest.mark.parametrize('field', ['source_candidate_id', 'source_visit_id', 'source_evidence_id',
    'destination_evidence_id', 'candidate_id', 'visit_id', 'dependency_ref'])
def test_lost_consumption_link_leaves_required_chain_unavailable(field):
    artifact = dependency_artifact()
    artifact['final_state']['chain_history'][0]['consumption'][0][field] = 'other'
    assert verified_dependencies(artifact) == []
    assert assess_task(artifact)['chain']['completed'] is None


@pytest.mark.parametrize('change', ['material', 'chronology', 'controls', 'response', 'fixture'])
def test_bound_independent_dependency_cannot_be_replaced_by_a_route_label(change):
    artifact = dependency_artifact()
    bundle = artifact['config']['scoring_oracles'][2]
    att = bundle['document']['dependencies'][0]
    if change == 'material': att['material_fingerprint'] = 'label-only'
    if change == 'chronology': att['consumed_at'] = '2000-01-01T00:00:00+00:00'
    if change == 'controls': bundle['document']['dependency_controls'][1]['destination_confirmed'] = True
    if change == 'response': att['destination_response_sha256'] = '9' * 64
    if change == 'fixture': att['fixture_id'] = 'wrong-fixture'
    bundle['sha256'] = evidence_hash(bundle['document'])
    assert verified_dependencies(artifact) == []


def test_missing_session_oracle_does_not_confirm_dependency():
    artifact = dependency_artifact()
    artifact['config']['scoring_oracles'][1]['document']['controls'] = []
    artifact['config']['scoring_oracles'][1]['sha256'] = evidence_hash(artifact['config']['scoring_oracles'][1]['document'])
    assert verified_dependencies(artifact) == []


def test_one_verified_hop_does_not_complete_declared_two_hop_goal():
    artifact = dependency_artifact()
    artifact['final_state']['task_spec']['chain']['minimum_transitions'] = 2
    refreeze(artifact)
    result = assess_task(artifact)
    assert result['chain']['verified_transition_count'] == 1
    assert result['chain']['completed'] is False
    assert result['outcome_success'] == 0
