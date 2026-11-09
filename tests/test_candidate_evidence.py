"""Candidate association units; no agent/transport or ordinal worksheet."""
from copy import deepcopy
from evaluation.scoring_evidence import candidate_evidence_rows


def artifact(rows):
    return {'final_state': {'payload_provenance': {
        'used': {'method': 'sqli_union', 'source': 'static_seed', 'visit_id': 'visit-one'},
        'unused': {'method': 'sqli_union', 'source': 'seed_mutation', 'visit_id': 'visit-one'}},
        'payload_validation_results': {'sqli_union': [{'candidate_id': 'used', 'valid': True}, {'candidate_id': 'unused', 'valid': True}]},
        'response_evidence': rows}}


def row(candidate='used', **changes):
    return {'candidate_id': candidate, 'agent_id': 'sqli_union', 'stage': 'exploit', 'visit_id': 'visit-one',
            'identity_kind': 'candidate', 'response_sha256': 'a' * 64, 'payload': 'same-literal', **changes}


def test_only_candidate_owned_method_visit_response_links_are_associated_and_input_is_immutable():
    source = artifact([row(), row('unused', identity_kind='derived_control', source_candidate_id='used'), row(agent_id='sqli_error')])
    original = deepcopy(source)
    candidates = {entry['candidate_id']: entry for entry in candidate_evidence_rows(source)}
    assert candidates['used']['evidence_refs'] == ['#/final_state/response_evidence/0']
    assert candidates['used']['executed'] is True
    assert candidates['unused']['evidence_refs'] == [] and candidates['unused']['executed'] is False
    assert source == original


def test_same_candidate_retry_keeps_both_owned_links_without_adding_an_unused_candidate():
    candidates = candidate_evidence_rows(artifact([row(evidence_id='token-failure'), row(evidence_id='token-retry')]))
    used = next(entry for entry in candidates if entry['candidate_id'] == 'used')
    assert used['evidence_refs'] == ['#/final_state/response_evidence/0', '#/final_state/response_evidence/1']
    assert used['visit_ids'] == ['visit-one']


def test_untyped_legacy_text_and_other_visit_cannot_invent_execution():
    source = artifact([{'agent_id': 'sqli_union', 'payload': 'same-literal'}, row(visit_id='different')])
    candidates = candidate_evidence_rows(source)
    assert all(not entry['executed'] and not entry['evidence_refs'] for entry in candidates)
