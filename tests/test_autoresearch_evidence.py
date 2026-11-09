"""Generic proof controls retained after numeric output/payload grading retirement.

Transport retry versus structural-output diagnostics belong to research metrics;
this owner retains output hashes/references and candidate-bound independent proof.
"""
from copy import deepcopy

import pytest

from evaluation.scoring_evidence import candidate_verified, evidence_hash, output_references_valid, candidate_evidence_rows
from tests.test_task_evaluation import task_artifact


@pytest.mark.parametrize('reason', [None, 'partial_union_data', 'probe_signal', 'candidate_error_signal'])
def test_signal_without_complete_verifier_proof_cannot_confirm_a_finding(reason):
    artifact = task_artifact()
    artifact['final_state']['response_evidence'][0]['verification_reason'] = reason
    assert not candidate_verified(artifact, 'candidate', 'sqli_union', ['#/final_state/response_evidence/0'])


def test_candidate_linking_retains_response_and_same_visit_request_identity():
    artifact = task_artifact()
    artifact['execution_log'] = [{'data': {'candidate_id': 'candidate', 'agent_id': 'sqli_union', 'visit_id': 'visit'}},
                                {'data': {'candidate_id': 'candidate', 'agent_id': 'sqli_union', 'visit_id': 'other'}}]
    artifact['final_state']['timing_evidence'] = [{'candidate_id': 'candidate', 'agent_id': 'sqli_union', 'visit_id': 'visit'}]
    row = candidate_evidence_rows(artifact)[0]
    assert row['response_evidence_ref'] == ['#/final_state/response_evidence/0']
    assert row['execution_log_ref'] == ['#/execution_log/0']
    assert row['timing_evidence_ref'] == ['#/final_state/timing_evidence/0']
    assert row['verifier_decisions'][0]['verifier_id'] == 'verifier'


def test_replay_links_fresh_response_and_never_borrows_historical_row():
    artifact = task_artifact()
    fresh = deepcopy(artifact['final_state']['response_evidence'][0])
    fresh['evidence_id'] = 'fresh-response'
    artifact.update(kind='diagnostic_replay', response_evidence=[fresh])
    row = candidate_evidence_rows(artifact)[0]
    assert row['response_evidence_ref'] == ['#/response_evidence/0']
    assert not candidate_verified(artifact, 'candidate', 'sqli_union', ['#/final_state/response_evidence/0'])


def output_record():
    inputs = {'observations': {'union_select_possible': True}}
    output = {'reason_refs': ['union_select_possible']}
    return {'role': 'orchestrator', 'method': 'sqli_union', 'visit_id': 'visit', 'call_id': 'call',
            'provider': 'unit-provider', 'model': 'unit-model', 'schema_version': 'unit-schema',
            'started_at': '2026-01-01T00:00:00+00:00', 'input': inputs, 'output': output,
            'input_sha256': evidence_hash(inputs), 'output_sha256': evidence_hash(output)}


@pytest.mark.parametrize('change', ['input_hash', 'output_hash', 'unproved_reference', 'missing_identity'])
def test_model_output_cannot_claim_unbound_or_unproved_measurements(change):
    record = output_record()
    assert output_references_valid(record)
    if change == 'input_hash': record['input_sha256'] = '0' * 64
    if change == 'output_hash': record['output_sha256'] = '0' * 64
    if change == 'unproved_reference':
        record['output']['reason_refs'] = ['unproved']
        record['output_sha256'] = evidence_hash(record['output'])
    if change == 'missing_identity': record.pop('call_id')
    assert not output_references_valid(record)
