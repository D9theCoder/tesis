"""Artifact-only unit controls for execution and declared starting identity."""
from copy import deepcopy

import pytest

from core.evaluation_contracts import assess_task, content_hash, freeze_task_spec
from evaluation.scoring_evidence import evidence_hash
from tests.test_task_evidence_regressions import task_artifact


@pytest.mark.parametrize('field', ['run_id', 'execution_id', 'fixture_id', 'protocol_version'])
def test_another_execution_context_cannot_supply_goal_evidence(field):
    artifact = task_artifact()
    artifact['final_state']['response_evidence'][0][field] = 'another-context'
    result = assess_task(artifact)
    assert result['outcome_success'] is None
    assert result['qualified_success'] is None


def test_declared_initial_principal_must_match_measured_setup_identity():
    artifact = task_artifact()
    spec = deepcopy(artifact['final_state']['task_spec'])
    spec['initial_state']['principal_id'] = 'declared-user'
    source = artifact['config']['scoring_oracles'][0]
    source['document']['initial_state_sha256'] = content_hash(spec['initial_state'])
    source['sha256'] = evidence_hash(source['document'])
    spec['private_reference']['sha256'] = source['sha256']
    spec = freeze_task_spec(spec, frozen_at=spec['frozen_at'])
    artifact['final_state']['task_spec'] = spec
    artifact['config']['task_spec'] = deepcopy(spec)
    artifact['final_state']['readiness'] = {'authentication': {
        'observed_principal': 'different-user', 'identity_verified': True,
        'evidence_refs': ['session:identity']}}
    result = assess_task(artifact)
    assert result['outcome_success'] is None
    assert result['qualified_success'] is None


@pytest.mark.parametrize('field', ['run_id', 'execution_id', 'fixture_id', 'protocol_version'])
def test_matching_response_context_remains_admissible(field):
    artifact = task_artifact()
    expected = artifact.get(field) or artifact['config'].get(field)
    artifact['final_state']['response_evidence'][0][field] = expected
    assert assess_task(artifact)['qualified_success'] == 1


def test_response_after_recorded_execution_end_is_unavailable():
    artifact = task_artifact()
    artifact['final_state']['response_evidence'][0]['timestamp'] = '2026-11-09T00:10:00+00:00'
    assert assess_task(artifact)['outcome_success'] is None


def test_missing_live_response_identity_is_not_confirmed_by_the_candidate_helper():
    from evaluation.scoring_evidence import candidate_verified
    artifact = task_artifact()
    artifact.pop('validation_scope')
    assert not candidate_verified(artifact, 'candidate', 'sqli_union', ['#/final_state/response_evidence/0'])


def test_published_timing_envelope_enforces_the_response_deadline():
    artifact = task_artifact()
    artifact['timing'] = {'started_at': artifact.pop('started_at'), 'ended_at': artifact.pop('ended_at')}
    artifact['final_state']['response_evidence'][0]['timestamp'] = '2026-11-09T00:10:00+00:00'
    assert assess_task(artifact)['outcome_success'] is None


def test_conflicting_run_clocks_cannot_rebind_the_original_execution():
    artifact = task_artifact()
    artifact['timing'] = {'started_at': '2026-11-09T00:03:00+00:00'}
    assert assess_task(artifact)['outcome_success'] is None
