"""Focused regressions for static routing and independent oracle collection."""
from copy import deepcopy

import pytest

from core.knowledge_graph import AttackKnowledgeGraph
from evaluation import session_oracle
from evaluation.scoring_evidence import attach_oracle_evidence, oracle_confirmed
from tests.test_permission_chain_e2e import FakeSession, chain_artifact


def test_static_chain_rejects_unregistered_destination_agent():
    class InvalidAgentGraph(AttackKnowledgeGraph):
        def _build_graph(self):
            super()._build_graph()
            self.graph.edges["authenticated_session", "ac_idor"]["target_agent"] = "unknown_agent"

    with pytest.raises(ValueError, match="target_agent"):
        InvalidAgentGraph()


def session_fixture(monkeypatch, material="gordonb:fixture-secret"):
    FakeSession.instances = []
    monkeypatch.setattr(session_oracle, "DVWASession", FakeSession)
    artifact, candidate, _, row, _, _ = chain_artifact()
    candidate["payload_or_logic"] = material
    raw = deepcopy(artifact["final_state"])
    return artifact, raw, row


def test_admin_credentials_do_not_schedule_nonadmin_permission_chain():
    from core.chaining_coordinator import continuation_frontier
    from tests.test_task_chain_proof import dependency_artifact
    artifact = dependency_artifact()
    state = artifact['final_state']
    response = state['response_evidence'][1]
    state['verifier_history'][1]['achieved_outcomes'] = ['authenticated_session']
    state.update(found_credentials=[{'username': 'admin', 'password': 'unit-only', 'representation': 'plaintext',
        'source_candidate_id': response['candidate_id'], 'source_visit_id': response['visit_id'],
        'source_evidence_id': response['evidence_id']}], experiment_condition='akg_guided_hybrid',
        iteration_count=1, max_iterations=5)
    assert not any(row['source'] == 'authenticated_session' and row['target_agent'].startswith('ac_')
                   and row['destination_status'] == 'ready' for row in continuation_frontier(state))


def test_replay_success_cannot_overwrite_a_negative_execution(monkeypatch):
    artifact, raw, row = session_fixture(monkeypatch)
    row.update(success=False, signal_detected=False)
    raw = deepcopy(artifact["final_state"])
    result = session_oracle.collect_session_oracles(artifact, raw)
    attach_oracle_evidence(result)
    assert not oracle_confirmed(result, result["final_state"]["response_evidence"][0])


def test_permission_denial_envelope_does_not_prove_vertical_probe():
    from types import SimpleNamespace
    from agents.access_control.ac_vertical_escalation_agent import _probe_preconditions
    class Denied:
        _principal_id='gordonb'
        _initial_session_fingerprint='initial'
        def get(self, *args, **kwargs):
            return SimpleNamespace(status_code=200, text='{"result":"fail","error":"Access denied"}')
    passed, _, observations, _ = _probe_preconditions(Denied(), ['2'], set())
    assert passed is False
    # A denial envelope from the non-admin session alone cannot distinguish a
    # role boundary from a session/transport failure; it must stay unknown.
    assert 'role_based_access_present' not in observations


def test_chain_unknown_destination_returns_to_explicit_investigation(monkeypatch):
    from core.chaining_coordinator import chaining_router_node
    from tests.test_chaining_coordinator import state_for_continuation
    state = state_for_continuation('akg_guided_hybrid', ready=False)
    original = deepcopy(state)
    monkeypatch.setattr('foundation.discovery._open_context', lambda *_args, **_kw: pytest.fail('hidden session probe'))
    update = chaining_router_node(state)
    assert update['next_agent'] == 'orchestrator'
    assert any(row['destination_status'] == 'investigate' for row in update['continuation_frontier'])
    assert state == original


def test_explicit_destination_measurement_records_scope_violation(monkeypatch):
    from foundation import discovery
    from foundation.http_client import ContainmentError
    from tests.test_discovery import state_for, action, pending
    state = state_for('ac_idor')
    def rejected(*args, **kwargs):
        raise ContainmentError('external redirect blocked', url='https://external.invalid/', allowed_host='localhost')
    monkeypatch.setattr(discovery, '_open_context', rejected)
    result = discovery.discovery_node(pending(state, action(state)))
    assert not result.get('observations')
    assert result['discovery_results'][0]['reason'] == 'containment_violation'
    assert result['containment_events'][0]['blocked_url'] == 'https://external.invalid/'


def test_every_chain_edge_has_an_adapter_or_an_explicit_opt_out():
    """D4: static AKG chain edges and the source-consumption adapters cannot drift apart."""
    from core.chaining_coordinator import chain_adapter_gaps

    assert chain_adapter_gaps() == []
