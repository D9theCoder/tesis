"""Pure planning-context controls; no model, graph execution or target calls."""
import json

import pytest

from core.evaluation_contracts import default_task_spec
from core.knowledge_graph import get_attack_knowledge_graph
from llm.prompts.orchestrator_prompt import build_orchestrator_prompt


def task():
    return default_task_spec(surface='brute_force', fixture_id='unit', protocol_version='unit',
        target_url='http://localhost/dvwa')


def test_shared_prerequisite_names_keep_their_method_owned_measurements():
    rows = get_attack_knowledge_graph().goal_frontier(task(), {
        'bf_dictionary': {'no_rate_limit': True}, 'bf_spray': {'no_rate_limit': False}}, set())
    methods = {row['method']: row for row in rows}
    assert methods['bf_dictionary']['execution_eligible'] is True
    assert methods['bf_spray']['execution_eligible'] is False
    assert methods['bf_spray']['false_prerequisites'] == ['no_rate_limit']


@pytest.mark.parametrize('unmeasured', [None, 0, 1, 'unsupported assertion'])
def test_goal_guidance_does_not_promote_unmeasured_prerequisite_values(unmeasured):
    rows = get_attack_knowledge_graph().goal_frontier(task(), {
        'bf_dictionary': {'no_rate_limit': unmeasured}}, set())
    assert all(row['execution_eligible'] is False for row in rows)
    assert all(row['unknown_prerequisites'] == ['no_rate_limit'] for row in rows)


@pytest.mark.parametrize('condition', ['akg_guided_hybrid', 'linear_hybrid'])
def test_goal_frontier_reaches_only_the_graph_guided_planning_context(monkeypatch, condition):
    spec = task()
    spec['private_reference'] = {'hidden_answer': 'private-fixture-answer'}
    state = {'task_spec': spec, 'target_url': spec['scope']['target_url'],
        'current_surface': 'brute_force', 'security_level': 'low', 'experiment_condition': condition}
    def statuses(_state, method):
        return {'no_rate_limit': 'true' if method == 'bf_dictionary' else 'false'}
    monkeypatch.setattr('foundation.preconditions.statuses_snapshot', statuses)
    monkeypatch.setattr('foundation.discovery.statuses_snapshot', statuses)
    prompt = build_orchestrator_prompt(state=state)
    context = json.loads(prompt.split('Context: ', 1)[1])
    assert 'private-fixture-answer' not in prompt
    assert len(context['tools']) == 2
    if condition == 'akg_guided_hybrid':
        frontier = {row['method']: row for row in context['akg_frontier']}
        assert frontier['bf_dictionary']['execution_eligible'] is True
        assert frontier['bf_spray']['execution_eligible'] is False
    else:
        assert 'akg_frontier' not in context
