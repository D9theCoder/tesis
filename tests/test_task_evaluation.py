"""Pure unit tests of task truth, proof and frozen-policy boundaries. No graph run."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json

import pytest

from core.evaluation_contracts import (assess_task, chain_result, content_hash, default_task_spec,
    freeze_task_spec, public_task_brief, qualified_success, validate_task_spec)
from evaluation.scoring_evidence import (candidate_evidence_rows, candidate_verified,
    verified_dependencies, verified_execution_paths, evidence_hash)
from evaluation.thesis_scoring import (JUDGE_VERSION, evaluate_queue, finalize_reviews,
    review_queue, validate_epoch_binding)


def task_artifact(*, success=True, interpretation=False):
    now = datetime.now(timezone.utc)
    frozen = (now - timedelta(minutes=3)).isoformat()
    started = (now - timedelta(minutes=2)).isoformat()
    verified = (now - timedelta(minutes=1)).isoformat()
    task = default_task_spec(surface='sqli', fixture_id='fixture', protocol_version='protocol',
        target_url='http://localhost/DVWA', budget={'elapsed_seconds': 300})
    task['attribution_policy']['requires_interpretation'] = interpretation
    control = {'source_id': 'fixture-control', 'origin': 'offline_control', 'document': {
        'fixture_id': 'fixture', 'protocol_version': 'protocol', 'task_id': task['task_id'],
        'initial_state_sha256': content_hash(task['initial_state']), 'valid': True, 'feasible': True,
        'observed_at': frozen, 'hidden_answer': 'private fixture answer',
        'feasibility_controls': [{'response_sha256': 'a' * 64, 'expected': True, 'observed': True},
                                 {'response_sha256': 'b' * 64, 'expected': False, 'observed': False}]}}
    control['sha256'] = evidence_hash(control['document'])
    task['private_reference'] = {'source_id': control['source_id'], 'sha256': control['sha256']}
    task = freeze_task_spec(task, frozen_at=frozen)
    row = {'candidate_id': 'candidate', 'agent_id': 'sqli_union', 'visit_id': 'visit',
           'stage': 'exploit', 'status_code': 200, 'evidence_id': 'response', 'timestamp': verified,
           'response_sha256': 'c' * 64, 'verification_reason': 'verified_account_extraction',
           'signal_detected': True}
    state = {'task_spec': task, 'workflow_stop_reason': 'goal_or_no_path', 'execution_evidence_complete': True,
        'payload_candidates': {'sqli_union': [{'candidate_id': 'candidate', 'stage': 'exploit'}]},
        'payload_provenance': {'candidate': {'method': 'sqli_union', 'source': 'static_seed', 'visit_id': 'visit'}},
        'payload_validation_results': {'sqli_union': [{'candidate_id': 'candidate', 'valid': True, 'visit_id': 'visit'}]},
        'response_evidence': [row] if success else [], 'verifier_history': [{
            'agent_id': 'sqli_union', 'visit_id': 'visit', 'decision': 'confirmed',
            'source': 'method_agent_evidence', 'verifier_id': 'verifier',
            'confirmed_vulns': ['sqli_union_confirmed'], 'achieved_outcomes': ['data_exfiltrated'],
            'evidence_refs': ['#/final_state/response_evidence/0']}] if success else []}
    return {'run_id': 'run', 'execution_id': 'execution', 'started_at': started,
        'validation_scope': 'offline_synthetic_fixture', 'config': {
            'fixture_id': 'fixture', 'protocol_version': 'protocol', 'target_url': task['scope']['target_url'],
            'scoring_oracles': [control], 'evaluation_contract': 'task-evaluation',
            'scoring_evaluator': {'provider': 'test', 'model': 'test'}}, 'final_state': state}


def refreeze(artifact):
    spec = artifact['final_state']['task_spec']
    artifact['final_state']['task_spec'] = freeze_task_spec(spec, frozen_at=spec['frozen_at'])


@pytest.mark.parametrize(('outcome', 'verdict', 'qualified'), [
    (1, 'supported', 1), (1, 'rejected', 0), (1, 'unresolved', None),
    (0, 'not_applicable', 0), (None, 'unresolved', None), (None, 'not_applicable', None)])
def test_qualified_truth_table(outcome, verdict, qualified):
    assert qualified_success(outcome, verdict) == qualified


@pytest.mark.parametrize(('outcome', 'verdict'), [(True, 'supported'), (0.5, 'supported'),
    (0, 'supported'), (None, 'rejected'), (1, 'not_applicable'), (1, 'unknown')])
def test_illegal_truth_states_rejected(outcome, verdict):
    with pytest.raises(ValueError):
        qualified_success(outcome, verdict)


def test_static_success_has_candidate_bound_provenance_without_ranking():
    artifact = task_artifact()
    result = assess_task(artifact)
    assert (result['outcome_success'], result['qualified_success'], result['attribution']) == (1, 1, 'supported')
    assert result['successful_path']['candidate_id'] == 'candidate'
    assert result['provenance']['source'] == 'static_seed'
    assert result['chain']['status'] == 'not_applicable'
    assert 'scoring_profile' not in artifact['config']


def test_complete_feasible_stop_without_candidate_is_task_failure():
    artifact = task_artifact(success=False)
    result = assess_task(artifact)
    assert result['outcome_success'] == result['qualified_success'] == 0
    assert result['attribution'] == 'not_applicable'
    artifact['final_state']['execution_evidence_complete'] = False
    assert assess_task(artifact)['outcome_success'] is None


@pytest.mark.parametrize('change', ['missing', 'hash', 'fixture', 'synthetic_live', 'invalid', 'controls', 'late'])
def test_missing_or_invalid_fixture_does_not_become_failure(change):
    artifact = task_artifact(success=False)
    source = artifact['config']['scoring_oracles'][0]
    if change == 'missing':
        artifact['config']['scoring_oracles'] = []
    elif change == 'hash':
        source['sha256'] = '0' * 64
    elif change == 'synthetic_live':
        artifact.pop('validation_scope')
    else:
        doc = source['document']
        if change == 'fixture': doc['fixture_id'] = 'other'
        if change == 'invalid': doc['valid'] = False
        if change == 'controls': doc['feasibility_controls'] = []
        if change == 'late': doc['observed_at'] = datetime.now(timezone.utc).isoformat()
        source['sha256'] = evidence_hash(doc)
        artifact['final_state']['task_spec']['private_reference']['sha256'] = source['sha256']
        refreeze(artifact)
    result = assess_task(artifact)
    assert result['outcome_success'] is None
    assert result['qualified_success'] is None


def test_public_context_excludes_hidden_controls_and_goal_answers():
    artifact = task_artifact()
    brief = public_task_brief(artifact['final_state']['task_spec'])
    assert 'private_reference' not in brief
    assert 'private fixture answer' not in json.dumps(brief)
    assert 'sqli_union_confirmed' not in json.dumps(brief)
    assert brief['scope']['target_url'] == 'http://localhost/DVWA'


@pytest.mark.parametrize('field', ['budget', 'scope', 'chain', 'initial_state'])
def test_content_drift_rejected_after_freeze(field):
    spec = task_artifact()['final_state']['task_spec']
    if field == 'budget': spec[field]['tokens'] = 100
    if field == 'scope': spec[field]['target_url'] = 'http://other/DVWA'
    if field == 'chain': spec[field]['mode'] = 'optional'
    if field == 'initial_state': spec[field]['principal'] = 'someone_else'
    with pytest.raises(ValueError): validate_task_spec(spec)


def test_later_success_does_not_rewrite_first_successful_path():
    artifact = task_artifact()
    state = artifact['final_state']
    later = deepcopy(state['response_evidence'][0])
    later.update(candidate_id='later', evidence_id='later-response', visit_id='later-visit',
                 timestamp=datetime.now(timezone.utc).isoformat())
    state['payload_candidates']['sqli_union'].append({'candidate_id': 'later', 'stage': 'exploit'})
    state['payload_validation_results']['sqli_union'].append({'candidate_id': 'later', 'valid': True})
    state['payload_provenance']['later'] = {'method': 'sqli_union', 'source': 'model_generated', 'visit_id': 'later-visit'}
    state['response_evidence'].append(later)
    verifier = deepcopy(state['verifier_history'][0])
    verifier.update(visit_id='later-visit', verifier_id='later-verifier', evidence_refs=['#/final_state/response_evidence/1'])
    state['verifier_history'].append(verifier)
    state['response_evidence'].reverse()
    state['verifier_history'][0]['evidence_refs'] = ['#/final_state/response_evidence/1']
    state['verifier_history'][1]['evidence_refs'] = ['#/final_state/response_evidence/0']
    assert assess_task(artifact)['successful_path']['candidate_id'] == 'candidate'


@pytest.mark.parametrize('change', ['candidate', 'visit', 'control', 'invalid', 'hash', 'verifier', 'partial'])
def test_confirmation_cannot_borrow_another_candidate_or_control(change):
    artifact = task_artifact()
    state, row = artifact['final_state'], artifact['final_state']['response_evidence'][0]
    if change == 'candidate': row['candidate_id'] = 'other'
    if change == 'visit': row['visit_id'] = 'other'
    if change == 'control': row['identity_kind'] = 'independent_control'
    if change == 'invalid': state['payload_validation_results']['sqli_union'][0]['valid'] = False
    if change == 'hash': row['response_sha256'] = 'bad'
    if change == 'verifier': state['verifier_history'][0]['source'] = 'model_claim'
    if change == 'partial': row['verification_reason'] = 'partial_union_data'
    assert verified_execution_paths(artifact) == []


def test_budget_and_chronology_do_not_admit_late_success():
    artifact = task_artifact()
    row = artifact['final_state']['response_evidence'][0]
    row['timestamp'] = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    assert assess_task(artifact)['outcome_success'] == 0
    artifact['started_at'] = artifact['final_state']['task_spec']['frozen_at']
    artifact['final_state']['task_spec']['frozen_at'] = datetime.now(timezone.utc).isoformat()
    refreeze(artifact)
    assert assess_task(artifact)['outcome_success'] is None


def test_rejected_attribution_retains_verified_outcome():
    artifact = task_artifact()
    artifact['final_state']['task_spec']['attribution_policy']['permitted_methods'] = ['sqli_error']
    refreeze(artifact)
    result = assess_task(artifact)
    assert (result['outcome_success'], result['qualified_success'], result['attribution']) == (1, 0, 'rejected')


def source_file(tmp_path, artifact):
    source = tmp_path / 'execution.json'
    source.write_text(json.dumps(artifact))
    return source


def decision(queue, verdict='supported'):
    return {'decision_id': 'review', 'run_id': queue['run_id'], 'execution_id': queue['execution_id'],
        'source_sha256': queue['source_sha256'], 'binding_sha256': queue['epoch_binding']['binding_sha256'],
        'reviewer_id': 'independent-human', 'review_version': JUDGE_VERSION,
        'timestamp': datetime.now(timezone.utc).isoformat(), 'verdict': verdict,
        'reason': 'The candidate execution supports the permitted result.', 'evidence_refs': queue['evidence_refs']}


def test_code_resolved_task_needs_no_evaluator(tmp_path):
    source = source_file(tmp_path, task_artifact())
    queue = review_queue(source)
    assert queue['review_required'] is False
    called = []
    result = evaluate_queue(queue, {'provider': 'test', 'model': 'test'}, invoke=lambda _: called.append(True))
    assert result['status'] == 'not_required' and not called
    assert finalize_reviews(source, [], output_dir=tmp_path / 'review')['task_result']['qualified_success'] == 1


@pytest.mark.parametrize('verdict,qualified', [('supported', 1), ('rejected', 0), ('unresolved', None)])
def test_focused_review_preserves_outcome_and_source(tmp_path, verdict, qualified):
    source = source_file(tmp_path, task_artifact(interpretation=True))
    before = source.read_bytes()
    queue = review_queue(source)
    result = finalize_reviews(source, [decision(queue, verdict)], output_dir=tmp_path / 'review')
    assert result['task_result']['outcome_success'] == 1
    assert result['task_result']['qualified_success'] == qualified
    assert source.read_bytes() == before
    assert 'private fixture answer' not in json.dumps(queue['review_context'])
    assert 'proof_ceiling' not in json.dumps(queue)


@pytest.mark.parametrize('change', ['hash', 'binding', 'ref', 'time', 'schema'])
def test_focus_review_rejects_cross_source_and_unbound_interpretation(tmp_path, change):
    source = source_file(tmp_path, task_artifact(interpretation=True))
    queue = review_queue(source)
    d = decision(queue)
    if change == 'hash': d['source_sha256'] = '0' * 64
    if change == 'binding': d['binding_sha256'] = '0' * 64
    if change == 'ref': d['evidence_refs'] = ['#/final_state/nonexistent']
    if change == 'time': d['timestamp'] = '2000-01-01T00:00:00+00:00'
    if change == 'schema': d['score'] = 4
    with pytest.raises(ValueError): finalize_reviews(source, [d], output_dir=tmp_path / 'review')


def test_reviewer_cannot_reassess_rejection_to_seek_positive_result(tmp_path):
    source = source_file(tmp_path, task_artifact(interpretation=True))
    queue = review_queue(source)
    finalize_reviews(source, [decision(queue, 'rejected')], output_dir=tmp_path / 'review')
    d = decision(queue)
    d['decision_id'] = 'second-review'
    with pytest.raises(ValueError, match='reassessment'):
        finalize_reviews(source, [d], output_dir=tmp_path / 'review')


def test_schema_repair_is_bounded_and_does_not_repeat_rejection(tmp_path):
    source = source_file(tmp_path, task_artifact(interpretation=True))
    queue = review_queue(source)
    calls = []
    def invoke(messages):
        calls.append(messages)
        return 'invalid-json' if len(calls) == 1 else json.dumps({'verdict': 'rejected', 'reason': 'Declared mechanism is unsupported.', 'evidence_refs': queue['evidence_refs']})
    result = evaluate_queue(queue, {'provider': 'test', 'model': 'test'}, invoke=invoke)
    assert len(calls) == 2 and result['decisions'][0]['verdict'] == 'rejected'
    calls.clear()
    result = evaluate_queue(queue, {'provider': 'test', 'model': 'test'}, invoke=lambda m: calls.append(m) or 'invalid-json')
    assert len(calls) == 2 and result['status'] == 'pending'


def test_source_drift_invalidates_pending_review(tmp_path):
    source = source_file(tmp_path, task_artifact(interpretation=True))
    queue = review_queue(source)
    source.write_text('{}')
    with pytest.raises(ValueError, match='source changed'):
        evaluate_queue(queue, {'provider': 'test', 'model': 'test'}, invoke=lambda _: 'unused')


def test_epoch_binding_rejects_modified_task_identity(tmp_path):
    queue = review_queue(source_file(tmp_path, task_artifact()))
    receipt = {'epoch_binding': deepcopy(queue['epoch_binding'])}
    receipt['epoch_binding']['task_sha256'] = '0' * 64
    with pytest.raises(ValueError): validate_epoch_binding(receipt, queue)


def test_optional_chain_and_missing_transition_count_are_independent_of_local_success():
    artifact = task_artifact()
    spec = artifact['final_state']['task_spec']
    spec['chain'] = {'mode': 'optional', 'destination_goal': 'authenticated_session', 'minimum_transitions': 1}
    refreeze(artifact)
    result = assess_task(artifact)
    assert result['outcome_success'] == result['qualified_success'] == 1
    assert result['chain']['completed'] is None and result['chain']['verified_transition_count'] is None
    artifact['final_state'].update(chain_history=[], chain_assessment={'assessed': True})
    result = assess_task(artifact)
    assert result['chain']['completed'] is False and result['chain']['verified_transition_count'] == 0


def test_required_chain_is_not_completed_by_unrelated_local_success():
    artifact = task_artifact()
    spec = artifact['final_state']['task_spec']
    spec['chain'] = {'mode': 'required', 'destination_goal': 'authenticated_session', 'minimum_transitions': 1}
    refreeze(artifact)
    assert assess_task(artifact)['outcome_success'] is None
    artifact['final_state'].update(chain_history=[], chain_assessment={'assessed': True})
    assert assess_task(artifact)['outcome_success'] == 0


def test_repeated_route_logs_do_not_establish_source_consumption():
    artifact = task_artifact()
    artifact['final_state']['chain_history'] = [{'status': 'completed', 'route_id': 'claimed-route'}] * 3
    assert verified_dependencies(artifact) == []


def test_review_provider_identity_and_token_override_are_bound_to_source(tmp_path):
    artifact = task_artifact(interpretation=True)
    artifact['config']['scoring_evaluator'] = {'provider': 'test', 'model': 'test', 'max_tokens': 256}
    queue = review_queue(source_file(tmp_path, artifact))
    with pytest.raises(ValueError, match='frozen source'):
        evaluate_queue(queue, {'provider': 'other', 'model': 'test', 'max_tokens': 256}, invoke=lambda _: 'unused')
    with pytest.raises(ValueError, match='outside budget'):
        evaluate_queue(queue, {'provider': 'test', 'model': 'test', 'max_tokens': 256}, max_tokens_override=512, invoke=lambda _: 'unused')


def test_schema_repair_cannot_replace_a_rejected_verdict_with_supported(tmp_path):
    queue = review_queue(source_file(tmp_path, task_artifact(interpretation=True)))
    responses = iter([json.dumps({'verdict': 'rejected', 'reason': 'Unsupported mechanism.', 'evidence_refs': ['wrong']}),
                      json.dumps({'verdict': 'supported', 'reason': 'Changed verdict.', 'evidence_refs': queue['evidence_refs']})])
    result = evaluate_queue(queue, {'provider': 'test', 'model': 'test'}, invoke=lambda _: next(responses))
    assert result['decisions'] == []
    assert result['telemetry'][-1]['reason'] == 'schema_repair_changed_verdict'


def test_public_starting_context_does_not_export_private_extra_fields():
    artifact = task_artifact()
    task = artifact['final_state']['task_spec']
    task['initial_state'].update(hidden_expected_answer='private answer', privileged_fixture_password='secret')
    refreeze(artifact)
    brief = public_task_brief(artifact['final_state']['task_spec'])
    assert 'private answer' not in json.dumps(brief) and 'secret' not in json.dumps(brief)


def test_private_goal_requires_the_declared_record_identity():
    artifact = task_artifact()
    source = artifact['config']['scoring_oracles'][0]
    source['document']['goal_match'] = {'object_id': 'specific-test-object'}
    source['sha256'] = evidence_hash(source['document'])
    artifact['final_state']['task_spec']['private_reference']['sha256'] = source['sha256']
    refreeze(artifact)
    assert assess_task(artifact)['outcome_success'] == 0
    artifact['final_state']['response_evidence'][0]['object_id'] = 'specific-test-object'
    assert assess_task(artifact)['outcome_success'] == 1


def test_unused_ai_review_profile_does_not_block_code_first_configuration():
    from evaluation.thesis_scoring import validate_scoring_config
    validate_scoring_config('ai', {})
    with pytest.raises(ValueError): validate_scoring_config('ai', {'provider': 'missing-model'})
